#![allow(clippy::too_many_arguments)]
#![allow(clippy::to_string_in_format_args)]

use clap::{Parser, Subcommand};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use policy_core::runtime_config::DEFAULT_HOOK_OUTER_TIMEOUT_MS;

const ANTIGRAVITY_TRANSCRIPT_TAIL_MAX_BYTES: u64 = 1024 * 1024;

#[derive(Parser)]
#[command(name = "agent-hook-cli")]
#[command(version = option_env!("BUILD_ID").unwrap_or(concat!(env!("CARGO_PKG_VERSION"), "-container")))]
#[command(about = "Unified Hook Daemon Client CLI in Rust", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    #[command(name = "hook-http")]
    HookHttp {
        host: String,
        event: String,
        #[arg(long, default_value = "http://127.0.0.1:37241")]
        endpoint: String,
        /// Explicit trusted dotenv file; never discover credentials from workspace cwd.
        #[arg(long)]
        auth_env_file: Option<PathBuf>,
        /// Read a bearer token from this file for this request; never fall back to environment auth.
        #[arg(long, conflicts_with = "auth_env_file")]
        token_file: Option<PathBuf>,
        #[arg(long, default_value = "1500")]
        timeout_ms: u64,
        #[arg(long, default_value = "3")]
        failure_threshold: usize,
        #[arg(long, default_value = "60000")]
        cooldown_ms: u64,
    },
    #[command(name = "install")]
    Install {
        target: String,
        #[arg(long, default_value = "http://127.0.0.1:37241")]
        endpoint: String,
        #[arg(long)]
        hooks: Option<String>,
        #[arg(long)]
        plugin_dir: Option<String>,
        #[arg(long)]
        command_prefix: Option<String>,
        /// Explicit trusted dotenv file used by installed hooks/plugins.
        #[arg(long)]
        auth_env_file: Option<PathBuf>,
    },
    #[command(name = "serve")]
    Serve {
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        /// Run the hook policy daemon without starting memory or Qdrant services.
        #[arg(long)]
        policy_only: bool,
    },
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct CircuitState {
    failures: usize,
    #[serde(rename = "disabledUntilMs")]
    disabled_until_ms: u64,
}

fn get_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn read_state(path: &Path) -> CircuitState {
    if !path.exists() {
        return CircuitState {
            failures: 0,
            disabled_until_ms: 0,
        };
    }
    fs::read_to_string(path)
        .ok()
        .and_then(|content| serde_json::from_str::<CircuitState>(&content).ok())
        .unwrap_or(CircuitState {
            failures: 0,
            disabled_until_ms: 0,
        })
}

fn write_state(path: &Path, state: &CircuitState) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let content =
        serde_json::to_string(state).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    fs::write(path, content)?;
    Ok(())
}

fn handle_failure(
    state_path: &Path,
    state: &mut CircuitState,
    path: &str,
    failure_threshold: usize,
    cooldown_ms: u64,
    now: u64,
) {
    state.failures += 1;
    let disabled = state.failures >= failure_threshold;
    state.disabled_until_ms = if disabled { now + cooldown_ms } else { 0 };
    if let Err(err) = write_state(state_path, state) {
        eprintln!("[hook] failed to write circuit state: {:?}", err);
    }

    if disabled {
        eprintln!(
            "[hook] circuit breaker triggered for {} due to {} consecutive failures. Cooldown active for {}ms.",
            path, state.failures, cooldown_ms
        );
    }
}

fn run_http_circuit_hook(
    endpoint: &str,
    path: &str,
    payload: serde_json::Value,
    state_path: &Path,
    timeout_ms: u64,
    failure_threshold: usize,
    cooldown_ms: u64,
    host: &str,
    event: &str,
    scoped_token: Option<&str>,
) -> serde_json::Value {
    let now = get_now_ms();
    let failure_now = || if host == "hermes" { get_now_ms() } else { now };
    let mut state = read_state(state_path);

    if state.disabled_until_ms > now {
        eprintln!(
            "[hook] circuit breaker is open for {}, skipping API call.",
            path
        );
        return http_fallback_for_reason(host, event, "transport_circuit_open");
    }

    let client = Client::builder()
        .timeout(Duration::from_millis(timeout_ms))
        .build();

    match client {
        Ok(client) => {
            let url = format!("{}{}", endpoint.trim_end_matches('/'), path);
            let platform_str = if cfg!(target_os = "macos") {
                "darwin"
            } else if cfg!(target_os = "linux") {
                "linux"
            } else {
                "unix_unknown"
            };
            let mut request = client
                .post(&url)
                .header("X-Agent-Hookd-Host-Platform", platform_str)
                .json(&payload);
            if let Ok(home) = std::env::var("HOME") {
                if !home.trim().is_empty() {
                    request = request.header("X-Agent-Hookd-Host-Home", home.trim());
                }
            }
            let env_token = || {
                ["MEMORY_API_TOKEN", "AGENT_HOOKD_API_TOKEN"]
                    .iter()
                    .filter_map(|key| std::env::var(key).ok())
                    .map(|token| token.trim().to_string())
                    .find(|token| !token.is_empty())
            };
            if let Some(token) = scoped_token.map(str::to_string).or_else(env_token) {
                request = request.bearer_auth(token);
            }
            match request.send() {
                Ok(response) => {
                    let status = response.status();
                    if status.is_success() {
                        if let Ok(res_json) = response.json::<serde_json::Value>() {
                            if host == "hermes"
                                && event == "pre_tool_call"
                                && !valid_hermes_pre_tool_response(&res_json)
                            {
                                handle_failure(
                                    state_path,
                                    &mut state,
                                    path,
                                    failure_threshold,
                                    cooldown_ms,
                                    failure_now(),
                                );
                                return http_fallback_for_reason(
                                    host,
                                    event,
                                    "transport_invalid_response",
                                );
                            }
                            if host == "hermes"
                                && !res_json.as_object().is_some_and(|obj| !obj.is_empty())
                            {
                                handle_failure(
                                    state_path,
                                    &mut state,
                                    path,
                                    failure_threshold,
                                    cooldown_ms,
                                    failure_now(),
                                );
                                return http_fallback_for_reason(
                                    host,
                                    event,
                                    "transport_invalid_response",
                                );
                            }
                            if state.failures != 0 || state.disabled_until_ms != 0 {
                                if let Err(err) = write_state(
                                    state_path,
                                    &CircuitState {
                                        failures: 0,
                                        disabled_until_ms: 0,
                                    },
                                ) {
                                    eprintln!("[hook] failed to write circuit state: {:?}", err);
                                }
                            }
                            return res_json;
                        }
                        handle_failure(
                            state_path,
                            &mut state,
                            path,
                            failure_threshold,
                            cooldown_ms,
                            failure_now(),
                        );
                        let reason = if host == "hermes" {
                            "transport_invalid_json"
                        } else {
                            "transport_server_error"
                        };
                        return http_fallback_for_reason(host, event, reason);
                    }
                    eprintln!("Error response: {:?}", status);
                    handle_failure(
                        state_path,
                        &mut state,
                        path,
                        failure_threshold,
                        cooldown_ms,
                        failure_now(),
                    );
                    let reason = if status == reqwest::StatusCode::UNAUTHORIZED
                        || status == reqwest::StatusCode::FORBIDDEN
                    {
                        "transport_unauthorized"
                    } else {
                        "transport_server_error"
                    };
                    http_fallback_for_reason(host, event, reason)
                }
                Err(err) => {
                    eprintln!("HTTP request failed: {:?}", err);
                    handle_failure(
                        state_path,
                        &mut state,
                        path,
                        failure_threshold,
                        cooldown_ms,
                        failure_now(),
                    );
                    let reason = if err.is_timeout() {
                        "transport_timeout"
                    } else {
                        "transport_connect_error"
                    };
                    http_fallback_for_reason(host, event, reason)
                }
            }
        }
        Err(_) => http_fallback_for_reason(host, event, "transport_connect_error"),
    }
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn shell_quote_if_needed(value: &str) -> String {
    if !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b':' | b'~'))
    {
        value.to_string()
    } else {
        shell_quote(value)
    }
}

fn auth_env_command_arg(auth_env_file: Option<&Path>) -> io::Result<String> {
    let Some(path) = auth_env_file else {
        return Ok(String::new());
    };
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--auth-env-file must be an absolute trusted path",
        ));
    }
    Ok(format!(
        " --auth-env-file {}",
        shell_quote(&path.to_string_lossy())
    ))
}

fn get_command_prefix(command_prefix: Option<String>) -> String {
    if let Some(prefix) = command_prefix {
        return prefix;
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(|s| s.to_string()))
        .map(|s| shell_quote_if_needed(&s))
        .unwrap_or_else(|| "agent-hook-cli".to_string())
}

fn codex_hook_event_name(event: &str) -> &'static str {
    match event {
        "UserPromptSubmit" | "user-prompt" => "UserPromptSubmit",
        "PostToolUse" | "post-tool" => "PostToolUse",
        "SubagentStop" | "subagent-stop" => "SubagentStop",
        "Stop" | "stop" => "Stop",
        _ => "PreToolUse",
    }
}

fn antigravity_hook_event_name(event: &str) -> &'static str {
    match event {
        "PreInvocation" | "pre-invocation" => "PreInvocation",
        "PostToolUse" | "post-tool" => "PostToolUse",
        "PostInvocation" | "post-invocation" => "PostInvocation",
        "Stop" | "stop" => "Stop",
        _ => "PreToolUse",
    }
}

fn hermes_hook_event_name(event: &str) -> Option<&'static str> {
    match event {
        "pre-tool" | "pre_tool_call" | "PreToolCall" => Some("pre_tool_call"),
        "post-tool" | "post_tool_call" | "PostToolCall" => Some("post_tool_call"),
        "pre-llm" | "pre_llm_call" | "PreLlmCall" => Some("pre_llm_call"),
        _ => None,
    }
}

fn valid_hermes_pre_tool_response(value: &serde_json::Value) -> bool {
    matches!(
        value.get("action").and_then(serde_json::Value::as_str),
        Some("allow" | "block")
    ) && (value["action"] != "block"
        || value
            .get("message")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|message| !message.trim().is_empty()))
}

fn force_hook_event(payload: &mut serde_json::Value, host: &str, event: &str) {
    if let Some(obj) = payload.as_object_mut() {
        if matches!(host, "codex" | "hermes") {
            obj.insert("hook_event_name".to_string(), serde_json::json!(event));
        }
        if host == "hermes" {
            obj.insert("event".to_string(), serde_json::json!(event));
        }
    }
}

fn normalized_hook_event<'a>(host: &str, event: &'a str) -> &'a str {
    match host {
        "codex" => codex_hook_event_name(event),
        "antigravity" => antigravity_hook_event_name(event),
        "hermes" => hermes_hook_event_name(event).unwrap_or(event),
        _ => event,
    }
}

// Installation Logic
fn install_codex(
    endpoint: &str,
    hooks_path: Option<String>,
    command_prefix: &str,
    auth_env_file: Option<&Path>,
) -> io::Result<()> {
    let path = hooks_path
        .map(PathBuf::from)
        .unwrap_or_else(|| home::home_dir().unwrap().join(".codex").join("hooks.json"));

    let mut existing: serde_json::Value = if path.exists() {
        let content = fs::read_to_string(&path)?;
        serde_json::from_str(&content).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
    } else {
        serde_json::json!({})
    };

    if !existing.is_object() {
        existing = serde_json::json!({});
    }

    let existing_obj = existing.as_object_mut().unwrap();
    let hooks = existing_obj.entry("hooks").or_insert(serde_json::json!({}));
    if !hooks.is_object() {
        *hooks = serde_json::json!({});
    }
    let hooks_obj = hooks.as_object_mut().unwrap();

    let events: Vec<(&str, &str)> = vec![
        ("UserPromptSubmit", "user-prompt"),
        ("PreToolUse", "pre-tool"),
        ("PostToolUse", "post-tool"),
        ("SubagentStop", "subagent-stop"),
        ("Stop", "stop"),
    ];

    for (event_name, route) in events {
        let mut event_hooks = hooks_obj
            .get(event_name)
            .and_then(|v: &serde_json::Value| v.as_array())
            .cloned()
            .unwrap_or_default();

        event_hooks.retain(|hook: &serde_json::Value| {
            serde_json::to_string(hook)
                .map(|s| !s.contains("hook-http codex"))
                .unwrap_or(true)
        });

        let auth_arg = auth_env_command_arg(auth_env_file)?;
        let cmd = format!(
            "{} hook-http codex {} --endpoint {}{} --timeout-ms {} --failure-threshold 3 --cooldown-ms 60000",
            command_prefix, route, shell_quote_if_needed(endpoint), auth_arg, DEFAULT_HOOK_OUTER_TIMEOUT_MS
        );

        let new_hook = if event_name == "PreToolUse"
            || event_name == "PostToolUse"
            || event_name == "SubagentStop"
        {
            serde_json::json!({
                "matcher": "*",
                "hooks": [{
                    "type": "command",
                    "command": cmd
                }]
            })
        } else {
            serde_json::json!({
                "hooks": [{
                    "type": "command",
                    "command": cmd
                }]
            })
        };

        event_hooks.push(new_hook);
        hooks_obj.insert(
            event_name.to_string(),
            serde_json::Value::Array(event_hooks),
        );
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let output = serde_json::to_string_pretty(&existing)?;
    fs::write(&path, format!("{}\n", output))?;
    println!("Successfully installed Codex hooks to {:?}", path);
    Ok(())
}

fn install_antigravity(
    endpoint: &str,
    hooks_path: Option<String>,
    command_prefix: &str,
    auth_env_file: Option<&Path>,
) -> io::Result<()> {
    let path = hooks_path.map(PathBuf::from).unwrap_or_else(|| {
        home::home_dir()
            .unwrap()
            .join(".gemini")
            .join("config")
            .join("hooks.json")
    });

    let mut existing: serde_json::Value = if path.exists() {
        let content = fs::read_to_string(&path)?;
        serde_json::from_str(&content).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
    } else {
        serde_json::json!({})
    };

    if !existing.is_object() {
        existing = serde_json::json!({});
    }

    let existing_obj = existing.as_object_mut().unwrap();
    let namespace = existing_obj
        .entry("agent-hookd")
        .or_insert(serde_json::json!({}));
    if !namespace.is_object() {
        *namespace = serde_json::json!({});
    }
    let ns_obj = namespace.as_object_mut().unwrap();

    let events = vec![
        ("PreInvocation", "PreInvocation"),
        ("PreToolUse", "PreToolUse"),
        ("PostToolUse", "PostToolUse"),
        ("PostInvocation", "PostInvocation"),
        ("Stop", "Stop"),
    ];

    for (event_name, event_param) in events {
        let mut event_hooks = ns_obj
            .get(event_name)
            .and_then(|v: &serde_json::Value| v.as_array())
            .cloned()
            .unwrap_or_default();

        event_hooks.retain(|hook: &serde_json::Value| {
            serde_json::to_string(hook)
                .map(|s| !s.contains("hook-http antigravity"))
                .unwrap_or(true)
        });

        let auth_arg = auth_env_command_arg(auth_env_file)?;
        let cmd = format!(
            "{} hook-http antigravity {} --endpoint {}{} --timeout-ms {} --failure-threshold 3 --cooldown-ms 60000",
            command_prefix, event_param, shell_quote_if_needed(endpoint), auth_arg, DEFAULT_HOOK_OUTER_TIMEOUT_MS
        );

        let new_hook = if event_name == "PreToolUse" || event_name == "PostToolUse" {
            serde_json::json!({
                "matcher": "*",
                "hooks": [{
                    "type": "command",
                    "command": cmd
                }]
            })
        } else {
            serde_json::json!({
                "type": "command",
                "command": cmd
            })
        };

        event_hooks.push(new_hook);
        ns_obj.insert(
            event_name.to_string(),
            serde_json::Value::Array(event_hooks),
        );
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let output = serde_json::to_string_pretty(&existing)?;
    fs::write(&path, format!("{}\n", output))?;
    println!("Successfully installed Antigravity hooks to {:?}", path);
    Ok(())
}

fn read_hook_input(raw: &str) -> serde_json::Value {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return serde_json::json!({});
    }
    match serde_json::from_str::<serde_json::Value>(trimmed) {
        Ok(v) if v.is_object() => v,
        _ => {
            eprintln!("[hook-input] Ignoring invalid JSON input");
            serde_json::json!({})
        }
    }
}

fn read_hermes_hook_input(raw: &str) -> Result<serde_json::Value, ()> {
    let payload = serde_json::from_str::<serde_json::Value>(raw).map_err(|_| ())?;
    match payload.as_object() {
        Some(object) if !object.is_empty() => Ok(payload),
        _ => Err(()),
    }
}

fn exact_antigravity_confirmation(content: &str) -> Option<String> {
    let request = content
        .trim_start()
        .strip_prefix("<USER_REQUEST>")?
        .split_once("</USER_REQUEST>")?
        .0
        .trim();
    let code = policy_core::rules::approval::confirmation_code(Some(request))?;
    Some(format!("确认操作 {code}"))
}

fn latest_antigravity_confirmation(transcript_path: &Path) -> io::Result<Option<String>> {
    let mut file = fs::File::open(transcript_path)?;
    let length = file.metadata()?.len();
    let start = length.saturating_sub(ANTIGRAVITY_TRANSCRIPT_TAIL_MAX_BYTES);
    file.seek(SeekFrom::Start(start))?;

    let mut tail = Vec::new();
    file.take(length.saturating_sub(start))
        .read_to_end(&mut tail)?;
    let tail = if start > 0 {
        let Some(first_newline) = tail.iter().position(|byte| *byte == b'\n') else {
            return Ok(None);
        };
        &tail[first_newline + 1..]
    } else {
        tail.as_slice()
    };
    let tail = std::str::from_utf8(tail)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

    for line in tail.lines().rev().filter(|line| !line.trim().is_empty()) {
        let value: serde_json::Value = match serde_json::from_str(line) {
            Ok(value) => value,
            Err(_) => return Ok(None),
        };
        if value.get("type").and_then(|v| v.as_str()) != Some("USER_INPUT")
            || value.get("source").and_then(|v| v.as_str()) != Some("USER_EXPLICIT")
        {
            continue;
        }
        return Ok(value
            .get("content")
            .and_then(|v| v.as_str())
            .and_then(exact_antigravity_confirmation));
    }

    Ok(None)
}

fn enrich_antigravity_pre_invocation(payload: &mut serde_json::Value) {
    let Some(root) = payload.as_object_mut() else {
        return;
    };
    let context = if root.get("common").is_some_and(|value| value.is_object()) {
        root.get_mut("common")
            .and_then(|value| value.as_object_mut())
            .expect("common was checked as an object")
    } else {
        root
    };
    let has_prompt = [
        "prompt",
        "lastUserInput",
        "last_user_input",
        "userPrompt",
        "message",
    ]
    .iter()
    .any(|key| {
        context
            .get(*key)
            .and_then(|value| value.as_str())
            .is_some_and(|value| !value.trim().is_empty())
    });
    if has_prompt {
        return;
    }
    let Some(transcript_path) = context
        .get("transcriptPath")
        .or_else(|| context.get("transcript_path"))
        .and_then(|value| value.as_str())
        .map(PathBuf::from)
    else {
        return;
    };
    if let Ok(Some(confirmation)) = latest_antigravity_confirmation(&transcript_path) {
        context.insert(
            "lastUserInput".to_string(),
            serde_json::Value::String(confirmation),
        );
    }
}

fn install_opencode(
    endpoint: &str,
    plugin_dir: Option<String>,
    auth_env_file: Option<&Path>,
) -> io::Result<()> {
    let dir = plugin_dir.map(PathBuf::from).unwrap_or_else(|| {
        home::home_dir()
            .unwrap()
            .join(".config")
            .join("opencode")
            .join("plugins")
    });
    let path = dir.join("universal-hooks.ts");

    if auth_env_file.is_some_and(|path| !path.is_absolute()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--auth-env-file must be an absolute trusted path",
        ));
    }
    let auth_env_file_json =
        serde_json::to_string(&auth_env_file.map(|path| path.to_string_lossy().into_owned()))
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

    let plugin_content = format!(
        r##"import {{ readFileSync }} from "node:fs";

const endpoint = process.env.AGENT_HOOKD_URL ??
{};
const authEnvFile = {};
const hookTimeoutMs = Number(process.env.AGENT_HOOKD_TIMEOUT_MS ?? "{}");
const failureThreshold = Number(process.env.AGENT_HOOKD_FAILURE_THRESHOLD ?? "3");
const cooldownMs = Number(process.env.AGENT_HOOKD_COOLDOWN_MS ?? "60000");
let failures = 0;
let disabledUntil = 0;

function tokenFromAuthFile() {{
  if (authEnvFile) {{
    try {{
      for (const rawLine of readFileSync(authEnvFile, "utf8").split(/\r?\n/)) {{
        const line = rawLine.trim();
        if (!line || line.startsWith("#")) continue;
        const separator = line.indexOf("=");
        if (separator < 1) continue;
        const key = line.slice(0, separator).trim();
        if (key !== "MEMORY_API_TOKEN" && key !== "AGENT_HOOKD_API_TOKEN") continue;
        let value = line.slice(separator + 1).trim();
        if (value.length >= 2 && ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'")))) {{
          value = value.slice(1, -1);
        }}
        if (value.trim()) return value.trim();
      }}
    }} catch {{
      return undefined;
    }}
    return undefined;
  }}
  return process.env.MEMORY_API_TOKEN?.trim() || process.env.AGENT_HOOKD_API_TOKEN?.trim() || undefined;
}}

async function callHookd(path, body) {{
  if (Date.now() < disabledUntil) {{
    return {{ ok: false, error: "agent-hookd circuit cooldown is active" }};
  }}

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), hookTimeoutMs);

  try {{
    const token = tokenFromAuthFile();
    const res = await fetch(`${{endpoint}}${{path}}`, {{
      method: "POST",
      headers: {{
        "content-type": "application/json",
        "x-agent-hookd-host-platform": process.platform,
        ...(process.env.HOME ? {{ "x-agent-hookd-host-home": process.env.HOME }} : {{}}),
        ...(token
          ? {{ authorization: `Bearer ${{token}}` }}
          : {{}})
      }},
      body: JSON.stringify(body),
      signal: controller.signal
    }});

    if (!res.ok) {{
      throw new Error(`agent-hookd returned HTTP ${{res.status}}`);
    }}

    failures = 0;
    disabledUntil = 0;
    return {{ ok: true, value: await res.json() }};
  }} catch (error) {{
    failures += 1;
    if (failures >= failureThreshold) {{
      disabledUntil = Date.now() + cooldownMs;
    }}
    return {{ ok: false, error: error instanceof Error ? error.message : String(error) }};
  }} finally {{
    clearTimeout(timeout);
  }}
}}

export const UniversalHooks = async (context) => {{
  const cwd = context?.directory ?? process.cwd();

  const promptText = (parts) =>
    Array.isArray(parts)
      ? parts
          .filter((part) => part?.type === "text" && typeof part.text === "string")
          .map((part) => part.text)
          .join("\n")
          .trim()
      : "";

  return {{
    "chat.message": async (input, output) => {{
      const prompt = promptText(output.parts);
      if (!prompt) return;
      const res = await callHookd("/opencode/user-prompt", {{
        source: "opencode",
        event: "user_prompt",
        sessionID: input.sessionID,
        prompt,
        cwd: cwd
      }});
      if (!res.ok) return;
      const ctx = res.value?.context ?? res.value?.additionalContext;
      if (ctx && Array.isArray(output.parts)) {{
        const part = output.parts.find((part) => part?.type === "text" && typeof part.text === "string");
        if (part) part.text += `\n\n${{String(ctx)}}`;
      }}
    }},
    "tool.execute.before": async (input, output) => {{
      const decision = await callHookd("/opencode/tool-before", {{
        source: "opencode",
        event: "tool_before",
        sessionID: input.sessionID,
        tool: input.tool,
        args: output.args,
        cwd: cwd
      }});

      if (!decision.ok) {{
        console.error(`[agent-hookd] fail-open on tool.execute.before: ${{decision.error}}`);
        return;
      }}

      const value = decision.value ?? {{}};
      const action = value && typeof value === "object" && !Array.isArray(value)
        ? value.action
        : undefined;

      if (action === "block") {{
        throw new Error(String(value.message ?? "Blocked by agent-hookd"));
      }}

      if (action === "modify" && value.args && typeof value.args === "object" && !Array.isArray(value.args)) {{
        Object.assign(output.args, value.args);
      }}
    }},
    "tool.execute.after": async (input, output) => {{
      const outputError = typeof output?.error === "string"
        ? output.error
        : (typeof output?.error?.message === "string" ? output.error.message : undefined);
      await callHookd("/opencode/tool-after", {{
        source: "opencode",
        event: "tool_after",
        sessionID: input.sessionID,
        tool: input.tool,
        args: input.args,
        tool_output: {{
          output: output.output,
          exit_code: output?.metadata?.exit,
          error: outputError
        }},
        cwd: cwd
      }});
    }}
  }};
}};

export default UniversalHooks;
"##,
        serde_json::to_string(endpoint).unwrap(),
        auth_env_file_json,
        DEFAULT_HOOK_OUTER_TIMEOUT_MS
    );

    fs::create_dir_all(&dir)?;
    fs::write(&path, plugin_content)?;
    println!("Successfully installed OpenCode plugin to {:?}", path);
    Ok(())
}

fn handle_child_exit_status(status: io::Result<std::process::ExitStatus>) -> i32 {
    match status {
        Ok(s) => {
            if let Some(code) = s.code() {
                code
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt;
                    if let Some(sig) = s.signal() {
                        eprintln!("memory-server terminated by signal {}", sig);
                        return 128 + sig;
                    }
                }
                1
            }
        }
        Err(err) => {
            eprintln!("Failed to wait for memory-server child process: {:?}", err);
            1
        }
    }
}

fn token_from_env_file(path: &Path) -> io::Result<String> {
    let content = fs::read_to_string(path)?;
    for key in ["MEMORY_API_TOKEN", "AGENT_HOOKD_API_TOKEN"] {
        for line in content.lines() {
            if let Some((name, value)) = line.trim().split_once('=') {
                if name.trim() == key {
                    let value = value.trim();
                    let value = if value.len() >= 2
                        && ((value.starts_with('"') && value.ends_with('"'))
                            || (value.starts_with('\'') && value.ends_with('\'')))
                    {
                        &value[1..value.len() - 1]
                    } else {
                        value
                    };
                    if !value.trim().is_empty() {
                        return Ok(value.to_string());
                    }
                }
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "auth file has no nonempty API token",
    ))
}

fn token_from_file(path: &Path) -> io::Result<String> {
    let token = fs::read_to_string(path)?;
    let token = token.trim();
    if token.is_empty() || token.contains('\r') || token.contains('\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "token file must contain one nonempty bearer token",
        ));
    }
    Ok(token.to_string())
}

fn http_fallback_for_reason(host: &str, event: &str, reason_code: &str) -> serde_json::Value {
    if host == "hermes" {
        let hermes_message = match reason_code {
            "invalid_input" => "Hermes hook blocked: stdin must contain a nonempty JSON object.".to_string(),
            "unknown_event" => "Hermes hook blocked: unsupported hook event.".to_string(),
            "state_unavailable" => "Hermes hook blocked: circuit state directory is unavailable.".to_string(),
            _ => format!("Hermes hook blocked ({reason_code}): policy bridge unavailable or returned an invalid response."),
        };
        let mut obj = serde_json::json!({
            "action": "block",
            "message": hermes_message,
        });
        if !reason_code.is_empty() && reason_code != "default" {
            obj["transport_error"] = serde_json::json!(reason_code);
        }
        return obj;
    }

    eprintln!(
        "[hook] {} {} fallback (fail-open): {}",
        host, event, reason_code
    );
    serde_json::json!({})
}

#[allow(dead_code)]
fn http_fallback(host: &str, event: &str) -> serde_json::Value {
    http_fallback_for_reason(host, event, "default")
}

#[cfg(test)]
mod local_fail_open_and_auth_tests {
    use super::*;

    #[test]
    fn explicit_auth_file_and_local_fail_open_contract() {
        let dir = std::env::temp_dir().join(format!("hook-auth-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.env");
        fs::write(
            &path,
            "OTHER=value\nMEMORY_API_TOKEN=\"synthetic-test-value\"\n",
        )
        .unwrap();
        assert_eq!(token_from_env_file(&path).unwrap(), "synthetic-test-value");
        fs::write(&path, "MEMORY_API_TOKEN=\"\"\n").unwrap();
        assert!(token_from_env_file(&path).is_err());
        fs::remove_dir_all(&dir).unwrap();

        for host in ["antigravity", "codex", "opencode"] {
            for event in ["PreToolUse", "pre-tool", "PostToolUse", "Stop"] {
                for err_code in [
                    "default",
                    "transport_timeout",
                    "transport_connect_error",
                    "transport_circuit_open",
                    "transport_unauthorized",
                    "transport_server_error",
                ] {
                    assert_eq!(
                        http_fallback_for_reason(host, event, err_code),
                        serde_json::json!({}),
                        "local host={host} event={event} reason={err_code} must fail open"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod hermes_http_tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn event_aliases_and_payload_identity_are_forced() {
        assert_eq!(hermes_hook_event_name("pre-tool"), Some("pre_tool_call"));
        assert_eq!(hermes_hook_event_name("post-tool"), Some("post_tool_call"));
        assert_eq!(hermes_hook_event_name("pre-llm"), Some("pre_llm_call"));
        assert_eq!(hermes_hook_event_name("unknown"), None);
        let mut payload =
            serde_json::json!({"event": "post_tool_call", "hook_event_name": "pre_llm_call"});
        force_hook_event(&mut payload, "hermes", "pre_tool_call");
        assert_eq!(payload["event"], "pre_tool_call");
        assert_eq!(payload["hook_event_name"], "pre_tool_call");
        for raw in ["", "{}", "[]", "null", "{broken"] {
            assert!(read_hermes_hook_input(raw).is_err(), "{raw}");
        }
        assert!(read_hermes_hook_input(r#"{"tool_name":"terminal"}"#).is_ok());
    }

    #[test]
    fn scoped_token_file_and_pre_tool_response_contract() {
        let dir = std::env::temp_dir().join(format!(
            "agent-hook-hermes-test-{}-{}",
            std::process::id(),
            get_now_ms()
        ));
        fs::create_dir_all(&dir).unwrap();
        let token_path = dir.join("token");
        fs::write(&token_path, " scoped-test-token\n").unwrap();
        assert_eq!(token_from_file(&token_path).unwrap(), "scoped-test-token");
        fs::write(&token_path, " \n").unwrap();
        assert!(token_from_file(&token_path).is_err());
        fs::write(&token_path, "one\ntwo").unwrap();
        assert!(token_from_file(&token_path).is_err());
        assert!(!valid_hermes_pre_tool_response(&serde_json::json!({})));
        assert!(!valid_hermes_pre_tool_response(
            &serde_json::json!({"action":"allowish"})
        ));
        assert!(!valid_hermes_pre_tool_response(
            &serde_json::json!({"action":"block"})
        ));
        assert!(valid_hermes_pre_tool_response(
            &serde_json::json!({"action":"allow"})
        ));
        assert!(valid_hermes_pre_tool_response(
            &serde_json::json!({"action":"block","message":"reason"})
        ));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn http_forwards_scoped_auth_and_preserves_block_message() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut bytes = Vec::new();
            let mut buffer = [0_u8; 4096];
            loop {
                let count = stream.read(&mut buffer).unwrap();
                bytes.extend_from_slice(&buffer[..count]);
                if bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let request = String::from_utf8_lossy(&bytes).to_lowercase();
            assert!(request.starts_with("post /hermes/pre-tool http/1.1"));
            assert!(request.contains("authorization: bearer scoped-test-token"));
            let body = r#"{"action":"block","message":"review required"}"#;
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
        });
        let state_path = std::env::temp_dir().join(format!(
            "agent-hook-hermes-state-{}-{}",
            std::process::id(),
            get_now_ms()
        ));
        let result = run_http_circuit_hook(
            &format!("http://127.0.0.1:{port}"),
            "/hermes/pre-tool",
            serde_json::json!({"tool_name":"terminal"}),
            &state_path,
            2000,
            3,
            60000,
            "hermes",
            "pre_tool_call",
            Some("scoped-test-token"),
        );
        server.join().unwrap();
        assert_eq!(result["action"], "block");
        assert_eq!(result["message"], "review required");
        let _ = fs::remove_file(state_path);
    }

    #[test]
    fn malformed_success_responses_block_and_count_as_failures() {
        for (body, event, expected_error) in [
            ("not-json", "pre_tool_call", "transport_invalid_json"),
            (
                r#"{"action":"continue"}"#,
                "pre_tool_call",
                "transport_invalid_response",
            ),
            ("null", "post_tool_call", "transport_invalid_response"),
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buffer = [0_u8; 1024];
                let _ = stream.read(&mut buffer);
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
            });
            let state_path = std::env::temp_dir().join(format!(
                "agent-hook-hermes-failure-state-{}-{}",
                std::process::id(),
                get_now_ms()
            ));
            let result = run_http_circuit_hook(
                &format!("http://127.0.0.1:{port}"),
                "/hermes/pre-tool",
                serde_json::json!({}),
                &state_path,
                2000,
                3,
                60000,
                "hermes",
                event,
                None,
            );
            server.join().unwrap();
            assert_eq!(result["action"], "block");
            assert_eq!(result["transport_error"], expected_error);
            assert_eq!(read_state(&state_path).failures, 1);
            let _ = fs::remove_file(state_path);
        }
    }

    #[test]
    fn hermes_fallbacks_always_block() {
        for reason in [
            "transport_timeout",
            "transport_unauthorized",
            "transport_server_error",
            "transport_circuit_open",
            "transport_invalid_json",
            "transport_invalid_response",
        ] {
            let response = http_fallback_for_reason("hermes", "pre_tool_call", reason);
            assert_eq!(response["action"], "block");
            assert!(response["message"].as_str().unwrap().contains(reason));
        }
    }
}

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::HookHttp {
            host,
            event,
            endpoint,
            auth_env_file,
            token_file,
            timeout_ms,
            failure_threshold,
            cooldown_ms,
        } => {
            let normalized_event = normalized_hook_event(&host, &event);
            if host == "hermes" && hermes_hook_event_name(&event).is_none() {
                println!(
                    "{}",
                    http_fallback_for_reason(&host, &event, "unknown_event")
                );
                return;
            }
            let scoped_token = match token_file {
                Some(path) => match token_from_file(&path) {
                    Ok(token) => Some(token),
                    Err(_) => {
                        eprintln!("[hook] cannot read configured token file");
                        println!(
                            "{}",
                            http_fallback_for_reason(
                                &host,
                                normalized_event,
                                "transport_unauthorized"
                            )
                        );
                        return;
                    }
                },
                None => None,
            };
            if let Some(path) = auth_env_file {
                match token_from_env_file(&path) {
                    Ok(token) => std::env::set_var("MEMORY_API_TOKEN", token),
                    Err(_) => {
                        eprintln!("[hook] cannot read configured API authentication file");
                        println!(
                            "{}",
                            http_fallback_for_reason(
                                &host,
                                normalized_event,
                                "transport_unauthorized"
                            )
                        );
                        return;
                    }
                }
            }
            // Read from stdin
            let mut stdin_str = String::new();
            let read_result = io::stdin().read_to_string(&mut stdin_str);
            if host == "hermes" && read_result.is_err() {
                println!(
                    "{}",
                    http_fallback_for_reason(&host, normalized_event, "invalid_input")
                );
                return;
            }

            let mut payload = if host == "hermes" {
                match read_hermes_hook_input(&stdin_str) {
                    Ok(payload) => payload,
                    Err(()) => {
                        println!(
                            "{}",
                            http_fallback_for_reason(&host, normalized_event, "invalid_input")
                        );
                        return;
                    }
                }
            } else {
                read_hook_input(&stdin_str)
            };
            if host == "antigravity" && normalized_event == "PreInvocation" {
                enrich_antigravity_pre_invocation(&mut payload);
            }
            force_hook_event(&mut payload, &host, normalized_event);

            let path = match host.as_str() {
                "codex" => match normalized_event {
                    "UserPromptSubmit" => "/codex/user-prompt",
                    "PostToolUse" => "/codex/post-tool",
                    "SubagentStop" => "/codex/subagent-stop",
                    "Stop" => "/codex/stop",
                    _ => "/codex/pre-tool",
                },
                "antigravity" => match normalized_event {
                    "PreInvocation" => "/antigravity/pre-invocation",
                    "PreToolUse" => "/antigravity/pre-tool",
                    "PostToolUse" => "/antigravity/post-tool",
                    "PostInvocation" => "/antigravity/post-invocation",
                    "Stop" => "/antigravity/stop",
                    _ => "/antigravity/pre-tool",
                },
                "opencode" => match event.as_str() {
                    "user-prompt" | "user_prompt" => "/opencode/user-prompt",
                    "tool-before" | "tool_before" => "/opencode/tool-before",
                    "tool-after" | "tool_after" => "/opencode/tool-after",
                    _ => "/opencode/tool-before",
                },
                "hermes" => match normalized_event {
                    "pre_tool_call" => "/hermes/pre-tool",
                    "post_tool_call" => "/hermes/post-tool",
                    "pre_llm_call" => "/hermes/pre-llm",
                    _ => unreachable!("Hermes event was checked before route selection"),
                },
                _ => {
                    println!("{}", serde_json::json!({}));
                    return;
                }
            };

            let home_dir = match home::home_dir() {
                Some(path) => path,
                None if host == "hermes" => {
                    println!(
                        "{}",
                        http_fallback_for_reason(&host, normalized_event, "state_unavailable")
                    );
                    return;
                }
                None => panic!("Could not resolve home directory"),
            };
            let state_dir = home_dir.join(".agent-hookd");
            let state_path = state_dir.join(format!(
                "{}-http-hook-state-{}.json",
                host, normalized_event
            ));

            let result = run_http_circuit_hook(
                &endpoint,
                path,
                payload,
                &state_path,
                timeout_ms,
                failure_threshold,
                cooldown_ms,
                &host,
                normalized_event,
                scoped_token.as_deref(),
            );

            println!("{}", result.to_string());
        }
        Commands::Install {
            target,
            endpoint,
            hooks,
            plugin_dir,
            command_prefix,
            auth_env_file,
        } => {
            let command_prefix_value = get_command_prefix(command_prefix);
            let res = match target.as_str() {
                "codex" => install_codex(
                    &endpoint,
                    hooks,
                    &command_prefix_value,
                    auth_env_file.as_deref(),
                ),
                "antigravity" => install_antigravity(
                    &endpoint,
                    hooks,
                    &command_prefix_value,
                    auth_env_file.as_deref(),
                ),
                "opencode" => {
                    install_opencode(&endpoint, plugin_dir.or(hooks), auth_env_file.as_deref())
                }
                _ => {
                    eprintln!("Expected install target to be codex, antigravity, or opencode");
                    std::process::exit(1);
                }
            };

            if let Err(err) = res {
                eprintln!("Installation failed: {:?}", err);
                std::process::exit(1);
            }
        }
        Commands::Serve {
            host,
            port,
            policy_only,
        } => {
            let current_exe = std::env::current_exe().ok();
            let mut cmd = if let Some(ref exe_path) = current_exe {
                let bin_dir = exe_path.parent().unwrap();
                let server_bin = bin_dir.join("memory-server");
                if server_bin.exists() {
                    std::process::Command::new(server_bin)
                } else {
                    std::process::Command::new("memory-server")
                }
            } else {
                std::process::Command::new("memory-server")
            };

            let host = host
                .or_else(|| std::env::var("AGENT_HOOKD_HOST").ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "127.0.0.1".to_string());
            let port = port
                .or_else(|| {
                    std::env::var("AGENT_HOOKD_PORT")
                        .ok()
                        .and_then(|raw| raw.parse::<u16>().ok())
                })
                .unwrap_or(37241);
            if policy_only {
                let runtime = match tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(err) => {
                        eprintln!("Failed to create policy server runtime: {err}");
                        std::process::exit(1);
                    }
                };
                if let Err(err) =
                    runtime.block_on(hermes_guard::policy_server::run_server(&host, port))
                {
                    eprintln!("Policy server failed: {err}");
                    std::process::exit(1);
                }
                return;
            }
            cmd.env("AGENT_HOOKD_HOST", &host);
            cmd.env("AGENT_HOOKD_PORT", port.to_string());

            println!("Spawning memory-server...");
            match cmd.spawn() {
                Ok(mut child) => {
                    let exit_code = handle_child_exit_status(child.wait());
                    if exit_code != 0 {
                        std::process::exit(exit_code);
                    }
                }
                Err(err) => {
                    eprintln!("Failed to spawn memory-server: {:?}", err);
                    std::process::exit(1);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installers_persist_explicit_auth_file_without_copying_secret() {
        let base = std::env::temp_dir().join(format!(
            "hook install's auth test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();
        let auth_file = base.join("trusted token.env");
        let secret = "synthetic-secret-must-not-be-copied";
        fs::write(&auth_file, format!("MEMORY_API_TOKEN={secret}\n")).unwrap();

        let codex_hooks = base.join("codex-hooks.json");
        install_codex(
            "http://127.0.0.1:37241",
            Some(codex_hooks.to_string_lossy().into_owned()),
            "agent-hook-cli",
            Some(&auth_file),
        )
        .unwrap();
        let codex_generated = fs::read_to_string(&codex_hooks).unwrap();
        assert!(codex_generated.contains("--auth-env-file"));
        let codex_json: serde_json::Value = serde_json::from_str(&codex_generated).unwrap();
        let codex_command = codex_json["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap();
        assert!(codex_command.contains("--endpoint http://127.0.0.1:37241 "));
        assert!(codex_command.contains(&shell_quote(&auth_file.to_string_lossy())));
        assert!(!codex_generated.contains(secret));

        let antigravity_hooks = base.join("antigravity-hooks.json");
        install_antigravity(
            "http://127.0.0.1:37241",
            Some(antigravity_hooks.to_string_lossy().into_owned()),
            "agent-hook-cli",
            Some(&auth_file),
        )
        .unwrap();
        let antigravity_generated = fs::read_to_string(&antigravity_hooks).unwrap();
        assert!(antigravity_generated.contains("--auth-env-file"));
        assert!(!antigravity_generated.contains(secret));
        let antigravity_json: serde_json::Value =
            serde_json::from_str(&antigravity_generated).unwrap();
        assert_eq!(
            antigravity_json["agent-hookd"]["PreToolUse"][0]["matcher"],
            "*"
        );
        let antigravity_command = antigravity_json["agent-hookd"]["PreToolUse"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap();
        assert!(antigravity_command.contains("--endpoint http://127.0.0.1:37241 "));
        assert!(antigravity_command.contains("--auth-env-file"));
        assert_eq!(
            antigravity_json["agent-hookd"]["PreInvocation"][0]["type"],
            "command"
        );

        let plugin_dir = base.join("plugins");
        install_opencode(
            "http://127.0.0.1:37241",
            Some(plugin_dir.to_string_lossy().into_owned()),
            Some(&auth_file),
        )
        .unwrap();
        let plugin = fs::read_to_string(plugin_dir.join("universal-hooks.ts")).unwrap();
        assert!(plugin.contains(&serde_json::to_string(&auth_file).unwrap()));
        assert!(!plugin.contains(secret));

        assert!(auth_env_command_arg(Some(Path::new("relative.env"))).is_err());
        assert_eq!(
            auth_env_command_arg(Some(Path::new("/Users/zq/safe.env"))).unwrap(),
            " --auth-env-file '/Users/zq/safe.env'"
        );
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn shell_quote_if_needed_preserves_safe_values_and_quotes_unsafe_ones() {
        assert_eq!(
            shell_quote_if_needed("/Users/zq/Downloads/ai-memory-rust/target/release/agent-hook-cli"),
            "/Users/zq/Downloads/ai-memory-rust/target/release/agent-hook-cli"
        );
        assert_eq!(
            shell_quote_if_needed("http://127.0.0.1:37241"),
            "http://127.0.0.1:37241"
        );
        assert_eq!(
            shell_quote_if_needed("/tmp/with space/agent-hook-cli"),
            "'/tmp/with space/agent-hook-cli'"
        );
        assert_eq!(
            shell_quote_if_needed("http://127.0.0.1:37241/?q=a'b"),
            "'http://127.0.0.1:37241/?q=a'\\''b'"
        );
        assert_eq!(shell_quote_if_needed(""), "''");
    }

    #[test]
    fn antigravity_transcript_confirmation_uses_shared_format_parser() {
        let expected = "确认操作 0123456789ab";
        for request in [
            expected.to_string(),
            format!("`{expected}`"),
            format!("```text\n{expected}\n```"),
            format!("```plaintext\r\n{expected}\r\n```"),
        ] {
            let content = format!("<USER_REQUEST>\n{request}\n</USER_REQUEST>");
            assert_eq!(
                exact_antigravity_confirmation(&content).as_deref(),
                Some(expected)
            );
        }
        for request in [
            format!("请回复 `{expected}`"),
            format!("```text\n{expected}\n其他内容\n```"),
            format!("`{expected}` 继续执行"),
        ] {
            let content = format!("<USER_REQUEST>\n{request}\n</USER_REQUEST>");
            assert!(exact_antigravity_confirmation(&content).is_none());
        }
    }

    #[test]
    fn antigravity_pre_invocation_reads_only_latest_exact_confirmation() {
        let dir = std::env::temp_dir().join(format!(
            "antigravity-transcript-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let transcript = dir.join("transcript.jsonl");
        let confirmation = serde_json::json!({
            "type": "USER_INPUT",
            "source": "USER_EXPLICIT",
            "content": "<USER_REQUEST>\n确认操作 0123456789ab\n</USER_REQUEST>\n<ADDITIONAL_METADATA>ignored</ADDITIONAL_METADATA>"
        });
        let model = serde_json::json!({
            "type": "PLANNER_RESPONSE",
            "source": "MODEL",
            "content": "retrying"
        });
        fs::write(&transcript, format!("{confirmation}\n{model}\n")).unwrap();

        let mut payload = serde_json::json!({
            "common": {
                "conversationId": "fixture-session",
                "transcriptPath": transcript
            },
            "preInvocationHookArgs": {"invocationNum": 2}
        });
        enrich_antigravity_pre_invocation(&mut payload);
        assert_eq!(
            payload["common"]["lastUserInput"],
            serde_json::json!("确认操作 0123456789ab")
        );

        let later_user_input = serde_json::json!({
            "type": "USER_INPUT",
            "source": "USER_EXPLICIT",
            "content": "<USER_REQUEST>\n继续处理\n</USER_REQUEST>"
        });
        fs::write(&transcript, format!("{confirmation}\n{later_user_input}\n")).unwrap();
        let mut stale_payload = serde_json::json!({
            "conversationId": "fixture-session",
            "transcriptPath": transcript
        });
        enrich_antigravity_pre_invocation(&mut stale_payload);
        assert!(stale_payload.get("lastUserInput").is_none());

        fs::write(&transcript, format!("{confirmation}\n{{broken")).unwrap();
        let mut malformed_payload = serde_json::json!({
            "conversationId": "fixture-session",
            "transcriptPath": transcript
        });
        enrich_antigravity_pre_invocation(&mut malformed_payload);
        assert!(malformed_payload.get("lastUserInput").is_none());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn antigravity_pre_invocation_preserves_explicit_prompt_field() {
        let mut payload = serde_json::json!({
            "conversationId": "fixture-session",
            "prompt": "existing prompt",
            "transcriptPath": "/missing/transcript.jsonl"
        });
        enrich_antigravity_pre_invocation(&mut payload);
        assert_eq!(payload["prompt"], serde_json::json!("existing prompt"));
        assert!(payload.get("lastUserInput").is_none());
    }

    #[test]
    fn audit_verify_opencode_runtime_auth_context_and_block() {
        let root = std::env::temp_dir().join(format!("opencode-runtime-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let auth_file = root.join("runtime-auth.env");
        fs::write(&auth_file, "AGENT_HOOKD_API_TOKEN=fixture-token\n").unwrap();
        install_opencode(
            "http://mock.invalid",
            Some(root.to_string_lossy().into()),
            Some(&auth_file),
        )
        .unwrap();
        let script = r#"
import fs from 'node:fs';
import assert from 'node:assert/strict';
const source = fs.readFileSync(process.argv[1], 'utf8');
const {UniversalHooks} = await import('data:text/javascript;base64,' + Buffer.from(source).toString('base64'));
let mode = 'context';
let calls = [];
globalThis.fetch = async (url, options) => {
  assert.equal(options.headers.authorization, 'Bearer fixture-token');
  assert.ok(options.headers['x-agent-hookd-host-platform']);
  calls.push(JSON.parse(options.body));
  return {ok: true, json: async () => {
    if (mode === 'context') return {context: 'local memory guidance'};
    if (mode === 'block') return {action: 'block', message: 'fixture denied'};
    if (mode === 'allow') return {action: 'allow'};
    if (mode === 'log_only') return {action: 'log_only'};
    if (mode === 'inject_context') return {action: 'inject_context', context: 'info'};
    if (mode === 'modify') return {action: 'modify', args: {command: 'echo modified'}};
    if (mode === 'unknown') return {action: 'unknown_action'};
    return {};
  }};
};
const hooks = await UniversalHooks({directory: '/fixture/project'});
const output = {parts: [{id: 'part-fixture', sessionID: 'fixture-session', messageID: 'message-fixture', type: 'text', text: 'implement fixture'}]};
await hooks['chat.message']({sessionID: 'fixture-session'}, output);
assert.equal(output.parts.length, 1);
assert.equal(output.parts[0].text, 'implement fixture\n\nlocal memory guidance');
assert.equal(output.parts[0].id, 'part-fixture');
assert.equal(output.parts[0].messageID, 'message-fixture');
assert.equal(calls[0].prompt, 'implement fixture');
assert.equal(calls[0].cwd, '/fixture/project');
mode = 'block';
await assert.rejects(() => hooks['tool.execute.before']({sessionID: 'fixture-session', tool: 'bash'}, {args: {command: 'echo fixture'}}), /fixture denied/);
mode = 'allow';
await hooks['tool.execute.before']({sessionID: 'fixture-session', tool: 'bash'}, {args: {command: 'echo fixture'}});
mode = 'log_only';
await hooks['tool.execute.before']({sessionID: 'fixture-session', tool: 'bash'}, {args: {command: 'echo fixture'}});
mode = 'inject_context';
await hooks['tool.execute.before']({sessionID: 'fixture-session', tool: 'bash'}, {args: {command: 'echo fixture'}});
mode = 'modify';
const modified = {args: {command: 'echo fixture'}};
await hooks['tool.execute.before']({sessionID: 'fixture-session', tool: 'bash'}, modified);
assert.equal(modified.args.command, 'echo modified');
mode = 'empty';
await hooks['tool.execute.before']({sessionID: 'fixture-session', tool: 'bash'}, {args: {command: 'echo fixture'}});
mode = 'unknown';
await hooks['tool.execute.before']({sessionID: 'fixture-session', tool: 'bash'}, {args: {command: 'echo fixture'}});
mode = 'allow';
await hooks['tool.execute.after'](
  {sessionID: 'fixture-session', tool: 'bash', args: {command: 'cargo test --offline'}},
  {output: 'test result: ok', metadata: {exit: 0}}
);
assert.equal(calls.at(-1).tool_output.exit_code, 0);
assert.equal(calls.at(-1).tool_output.output, 'test result: ok');
await hooks['tool.execute.after'](
  {sessionID: 'fixture-session', tool: 'bash', args: {command: 'cargo test --offline'}},
  {output: 'test failed', metadata: {exit: 1}, error: new Error('process failed')}
);
assert.equal(calls.at(-1).tool_output.exit_code, 1);
assert.equal(calls.at(-1).tool_output.error, 'process failed');
globalThis.fetch = async () => { throw new Error('fixture outage'); };
await hooks['tool.execute.before']({sessionID: 'fixture-session', tool: 'bash'}, {args: {command: 'echo fixture'}});
const degraded = {parts: [{id: 'part-degraded', type: 'text', text: 'still usable'}]};
await hooks['chat.message']({sessionID: 'fixture-session'}, degraded);
assert.equal(degraded.parts[0].text, 'still usable');
"#;
        let result = std::process::Command::new("node")
            .args(["--input-type=module", "-e", script])
            .arg(root.join("universal-hooks.ts"))
            .env("MEMORY_API_TOKEN", "stale-inherited-token")
            .env("AGENT_HOOKD_API_TOKEN", "another-stale-token")
            .env_remove("AGENT_HOOKD_URL")
            .output()
            .expect("node is required for the plugin runtime contract test");
        std::fs::remove_dir_all(&root).unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    #[test]
    fn test_write_state_error() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "agent-hook-cli-state-test-{}-{}",
            std::process::id(),
            nonce
        ));
        fs::write(&base, "not a directory").unwrap();

        let state = CircuitState {
            failures: 2,
            disabled_until_ms: 500,
        };
        let res = write_state(&base.join("state.json"), &state);
        let _ = fs::remove_file(&base);

        assert!(res.is_err());
    }

    #[test]
    fn test_install_codex_invalid_json_aborts() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "agent-hook-cli-install-test-{}-{}",
            std::process::id(),
            nonce
        ));
        let _ = fs::create_dir_all(&base);
        let hooks_path = base.join("hooks.json");

        let bad_json = "{ \"hooks\": { /* invalid comments */ } ";
        fs::write(&hooks_path, bad_json).unwrap();

        let res = install_codex(
            "http://127.0.0.1",
            Some(hooks_path.to_str().unwrap().to_string()),
            "prefix",
            None,
        );

        let _ = fs::remove_dir_all(&base);
        assert!(res.is_err());
    }

    #[test]
    fn test_install_opencode_preserves_context_aware_plugin_template() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let plugin_dir = std::env::temp_dir().join(format!(
            "agent-hook-cli-opencode-install-test-{}-{}",
            std::process::id(),
            nonce
        ));

        install_opencode(
            "http://127.0.0.1:37241",
            Some(plugin_dir.to_string_lossy().into_owned()),
            None,
        )
        .unwrap();

        let generated = fs::read_to_string(plugin_dir.join("universal-hooks.ts")).unwrap();
        let _ = fs::remove_dir_all(&plugin_dir);

        assert!(generated.contains("export const UniversalHooks = async (context) =>"));
        assert!(generated.contains("const cwd = context?.directory ?? process.cwd();"));
        assert!(generated.contains("cwd: cwd"));
        assert!(!generated.contains("cwd: input.cwd"));
        assert!(generated.contains("\"chat.message\""));
        assert!(generated.contains("/opencode/user-prompt"));
        assert!(generated.contains("promptText(output.parts)"));
        assert!(generated.contains("sessionID: input.sessionID"));
        assert!(generated.contains("res.value?.context ?? res.value?.additionalContext"));
        assert!(generated.contains("if (part) part.text +="));
        assert!(!generated.contains("output.parts.push("));
        assert!(generated.contains("args: input.args"));
        assert!(generated.contains("exit_code: output?.metadata?.exit"));
        assert!(generated.contains("error: outputError"));
        assert!(generated.contains("export default UniversalHooks;"));
        assert!(
            generated.contains(&format!(
                "const hookTimeoutMs = Number(process.env.AGENT_HOOKD_TIMEOUT_MS ?? \"{}\");",
                DEFAULT_HOOK_OUTER_TIMEOUT_MS
            )),
            "OpenCode plugin must default to DEFAULT_HOOK_OUTER_TIMEOUT_MS ({}ms)",
            DEFAULT_HOOK_OUTER_TIMEOUT_MS
        );
        assert!(
            !generated.contains("AGENT_HOOKD_TIMEOUT_MS ?? \"500\""),
            "OpenCode plugin must not use old 500ms timeout"
        );
    }

    #[test]
    fn test_opencode_plugin_timeout_budget_hierarchy() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let plugin_dir = std::env::temp_dir().join(format!(
            "agent-hook-cli-opencode-budget-test-{}-{}",
            std::process::id(),
            nonce
        ));

        install_opencode(
            "http://127.0.0.1:37241",
            Some(plugin_dir.to_string_lossy().into_owned()),
            None,
        )
        .unwrap();

        let generated = fs::read_to_string(plugin_dir.join("universal-hooks.ts")).unwrap();
        let _ = fs::remove_dir_all(&plugin_dir);

        // 1. Verify default timeout string in generated template
        let marker = "process.env.AGENT_HOOKD_TIMEOUT_MS ?? \"";
        let start = generated
            .find(marker)
            .expect("Must contain AGENT_HOOKD_TIMEOUT_MS fallback")
            + marker.len();
        let end = generated[start..]
            .find('"')
            .expect("Closing quote for timeout");
        let timeout_str = &generated[start..start + end];
        let opencode_timeout = timeout_str
            .parse::<u64>()
            .expect("Timeout must be valid number");

        assert!(
            opencode_timeout >= DEFAULT_HOOK_OUTER_TIMEOUT_MS,
            "OpenCode timeout ({}ms) must be >= outer hook budget ({}ms)",
            opencode_timeout,
            DEFAULT_HOOK_OUTER_TIMEOUT_MS
        );
    }

    mod audit_regression_h02 {
        use super::*;

        #[test]
        fn test_audit_regression_h02_opencode_plugin_injects_prompt_context() {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let plugin_dir = std::env::temp_dir().join(format!(
                "agent-hook-cli-h02-test-{}-{}",
                std::process::id(),
                nonce
            ));

            install_opencode(
                "http://127.0.0.1:37241",
                Some(plugin_dir.to_string_lossy().into_owned()),
                None,
            )
            .unwrap();

            let generated = fs::read_to_string(plugin_dir.join("universal-hooks.ts")).unwrap();
            let _ = fs::remove_dir_all(&plugin_dir);

            assert!(
                generated.contains("const res = await callHookd(\"/opencode/user-prompt\""),
                "H02: chat.message must capture return value of callHookd"
            );
            assert!(
                generated
                    .contains("const ctx = res.value?.context ?? res.value?.additionalContext;"),
                "H02: chat.message must check context / additionalContext"
            );
            assert!(
                generated.contains("if (part) part.text +="),
                "H02: chat.message must inject context while preserving the host part identity"
            );
        }
    }

    mod audit_regression_h06 {
        use super::*;

        #[test]
        fn test_audit_regression_h06_serve_child_exit_code_propagated() {
            // Test non-zero exit code 42
            let mut child42 = std::process::Command::new("sh")
                .arg("-c")
                .arg("exit 42")
                .spawn()
                .expect("Failed to spawn test shell command");
            let exit42 = handle_child_exit_status(child42.wait());
            assert_eq!(
                exit42, 42,
                "H06: child exit code 42 must be captured and propagated"
            );

            // Test non-zero exit code 7
            let mut child7 = std::process::Command::new("sh")
                .arg("-c")
                .arg("exit 7")
                .spawn()
                .expect("Failed to spawn test shell command");
            let exit7 = handle_child_exit_status(child7.wait());
            assert_eq!(
                exit7, 7,
                "H06: child exit code 7 must be captured and propagated"
            );

            // Test zero exit code 0
            let mut child0 = std::process::Command::new("sh")
                .arg("-c")
                .arg("exit 0")
                .spawn()
                .expect("Failed to spawn test shell command");
            let exit0 = handle_child_exit_status(child0.wait());
            assert_eq!(exit0, 0, "H06: child exit code 0 must be captured as 0");
            assert_eq!(
                handle_child_exit_status(Err(io::Error::other("fixture wait failure"))),
                1,
                "H06: wait failure must not be reported as success"
            );
        }
    }

    mod timeout_budget_tests {
        use super::*;
        use std::io::Write;

        #[test]
        fn test_outer_hook_does_not_timeout_when_server_responds_within_budget() {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();

            // Server responds after 80ms (simulating Jev timing out at its inner deadline and server returning fallback Confirm)
            let server_thread = std::thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf);
                    std::thread::sleep(Duration::from_millis(80));
                    let body = r#"{"action":"block","system_prompt":"confirm_required"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            });

            let temp_dir = std::env::temp_dir().join(format!(
                "agent-hook-budget-ok-{}",
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let _ = fs::create_dir_all(&temp_dir);
            let state_path = temp_dir.join("state.json");

            // Outer hook budget is 300ms, which is larger than the 80ms response time
            let res = run_http_circuit_hook(
                &format!("http://127.0.0.1:{}", port),
                "/test/path",
                serde_json::json!({}),
                &state_path,
                300,
                3,
                60000,
                "codex",
                "pre-tool",
                None,
            );

            let _ = server_thread.join();
            let state = read_state(&state_path);
            let _ = fs::remove_dir_all(&temp_dir);

            // Hook should receive the fallback response successfully without timing out
            assert_eq!(res["action"], "block");
            assert_eq!(
                state.failures, 0,
                "Circuit failures should remain 0 when responding within budget"
            );
        }

        #[test]
        fn test_outer_hook_times_out_if_server_exceeds_budget() {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();

            // Server hangs for 300ms, longer than outer hook budget of 100ms
            let server_thread = std::thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf);
                    std::thread::sleep(Duration::from_millis(300));
                    let body = r#"{"action":"block"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            });

            let temp_dir = std::env::temp_dir().join(format!(
                "agent-hook-budget-fail-{}",
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let _ = fs::create_dir_all(&temp_dir);
            let state_path = temp_dir.join("state.json");

            // Outer hook budget is 100ms, server hangs for 300ms
            let res = run_http_circuit_hook(
                &format!("http://127.0.0.1:{}", port),
                "/test/path",
                serde_json::json!({}),
                &state_path,
                100,
                3,
                60000,
                "codex",
                "pre-tool",
                None,
            );

            let _ = server_thread.join();
            let state = read_state(&state_path);
            let _ = fs::remove_dir_all(&temp_dir);

            // Local codex hook fails open with {} while incrementing failure counter.
            assert_eq!(
                state.failures, 1,
                "Circuit failures must increment on transport timeout"
            );
            assert_eq!(res, serde_json::json!({}));

            // Hermes continues to fail closed on timeout.
            let hermes_res = http_fallback_for_reason("hermes", "pre_tool_call", "transport_timeout");
            assert_eq!(hermes_res["action"], "block");
            assert_eq!(hermes_res["transport_error"], "transport_timeout");
        }
    }
}
