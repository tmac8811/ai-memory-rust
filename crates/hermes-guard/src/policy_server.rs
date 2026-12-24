//! Standalone, host-neutral policy ingress. This server does not construct the
//! memory database or retrieval clients.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;

use policy_core::adapters;
use policy_core::rules::approval::{confirm_by_session_code, ConfirmationResult};
use policy_core::rules::engine::evaluate_hook_policy_with_profile;
use policy_core::rules::path_context::{HostContext, HostPlatform};
use policy_core::rules::risk_audit::RiskAuditWriter;
use policy_core::runtime_config::{constant_time_eq, PolicyProfile};
use policy_core::types::{
    HookAction, HookDecision, HookEventName, HookRule, HookSource, UnifiedHookEvent,
};

#[derive(Clone)]
pub struct PolicyState {
    pub rules: Vec<HookRule>,
    pub command_risk_mode: String,
    pub audit_writer: Option<RiskAuditWriter>,
    pub api_token: String,
    pub approve_token: Option<String>,
    pub host_context: HostContext,
    pub hermes_home: PathBuf,
}

impl PolicyState {
    pub fn from_env() -> Result<Self, String> {
        let api_token = std::env::var("AGENT_HOOKD_API_TOKEN")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "AGENT_HOOKD_API_TOKEN must be configured".to_string())?;
        let approve_token = std::env::var("AGENT_HOOKD_APPROVE_TOKEN")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        if approve_token.as_deref() == Some(api_token.as_str()) {
            return Err("AGENT_HOOKD_APPROVE_TOKEN must differ from AGENT_HOOKD_API_TOKEN".into());
        }
        let platform = if cfg!(target_os = "macos") {
            HostPlatform::Darwin
        } else if cfg!(target_os = "linux") {
            HostPlatform::Linux
        } else {
            HostPlatform::UnixUnknown
        };
        let home_dir = std::env::var("AGENT_HOOKD_HOST_HOME")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .or_else(|| home::home_dir().map(|p| p.to_string_lossy().to_string()));
        let hermes_home = std::env::var("AGENT_HOOKD_HERMES_HOME")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| home_dir.as_ref().map(|s| PathBuf::from(s).join(".hermes")))
            .ok_or_else(|| "AGENT_HOOKD_HERMES_HOME or host home must be configured".to_string())?;
        Ok(Self {
            rules: Vec::new(),
            command_risk_mode: policy_core::runtime_config::command_risk_mode(),
            audit_writer: Some(RiskAuditWriter::from_env()),
            api_token,
            approve_token,
            host_context: HostContext::new(platform, home_dir),
            hermes_home,
        })
    }

    /// Deterministic, environment-independent state for endpoint tests.
    pub fn new_test() -> Arc<Self> {
        Arc::new(Self {
            rules: Vec::new(),
            command_risk_mode: "conservative".into(),
            audit_writer: None,
            api_token: "hook-test-token".into(),
            approve_token: Some("approve-test-token".into()),
            host_context: HostContext::new(HostPlatform::Linux, Some("/home/hermes".into())),
            hermes_home: PathBuf::from("/home/hermes/.hermes"),
        })
    }
}

type ApiError = (StatusCode, Json<Value>);
type ApiResult = Result<Json<Value>, ApiError>;

pub fn create_policy_app(state: Arc<PolicyState>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/healthz", get(health))
        .route("/hermes/:event", post(handle_hermes))
        .route("/policy/:source/:event", post(handle_policy))
        .route("/approve", post(handle_approve))
        .layer(axum::extract::DefaultBodyLimit::max(1_000_000))
        .with_state(state)
}

async fn health() -> Json<Value> {
    Json(json!({"status":"ok", "service":"agent-hookd-policy", "buildId":crate::build_id()}))
}

fn authorized(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .is_some_and(|presented| !presented.is_empty() && constant_time_eq(presented, token))
}

fn block(message: &'static str) -> HookDecision {
    HookDecision {
        action: HookAction::Block,
        message: Some(message.into()),
        ..Default::default()
    }
}

fn block_owned(message: String) -> HookDecision {
    HookDecision {
        action: HookAction::Block,
        message: Some(message),
        ..Default::default()
    }
}

fn reject(status: StatusCode, message: &'static str) -> ApiError {
    (
        status,
        Json(json!({"action":"block", "decision":"block", "reason":message, "message":message})),
    )
}

fn hermes_event_name(route: &str) -> Option<&'static str> {
    match route {
        "pre-tool" | "pre_tool_call" => Some("pre_tool_call"),
        "post-tool" | "post_tool_call" => Some("post_tool_call"),
        "pre-llm" | "pre_llm_call" => Some("pre_llm_call"),
        "session-start" | "on_session_start" => Some("on_session_start"),
        "pre-verify" | "pre_verify" => Some("pre_verify"),
        _ => None,
    }
}

fn normalize_hermes(route: &str, mut payload: Value) -> Option<(UnifiedHookEvent, &'static str)> {
    let event_name = hermes_event_name(route)?;
    let obj = payload.as_object_mut()?;
    // Only enforce the hook envelope shape here; tool-specific arguments belong
    // to the shared policy engine and Hermes native input translation.
    if ["tool_input", "args"].iter().any(|key| {
        obj.get(*key)
            .is_some_and(|value| !value.is_null() && !value.is_object())
    }) {
        return None;
    }
    obj.insert("hook_event_name".into(), json!(event_name));
    obj.insert("event".into(), json!(event_name));
    let mut event = adapters::normalize_hermes_event(payload);
    event.source = HookSource::Hermes;
    Some((event, event_name))
}

async fn evaluate(state: &PolicyState, mut event: UnifiedHookEvent) -> HookDecision {
    // Client-supplied metadata cannot define the security boundary of the host.
    event.set_host_context(state.host_context.clone());
    if event.source == HookSource::Hermes {
        if let Err(reason) =
            crate::hermes_input::prepare_hermes_policy_event(&mut event, &state.hermes_home)
        {
            return block_owned(reason);
        }
    }
    evaluate_hook_policy_with_profile(
        &event,
        &state.rules,
        &state.command_risk_mode,
        PolicyProfile::HermesGuard,
        state.audit_writer.as_ref(),
    )
}

async fn handle_hermes(
    State(state): State<Arc<PolicyState>>,
    Path(route): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> ApiResult {
    if !authorized(&headers, &state.api_token) {
        return Err(reject(
            StatusCode::UNAUTHORIZED,
            "unauthorized hook endpoint",
        ));
    }
    let (event, event_name) = normalize_hermes(&route, payload).ok_or_else(|| {
        reject(
            StatusCode::BAD_REQUEST,
            "invalid Hermes hook payload or event",
        )
    })?;
    if event.event == HookEventName::ToolBefore
        && event
            .tool_name
            .as_deref()
            .is_none_or(|name| name.trim().is_empty())
    {
        return Ok(Json(adapters::format_hermes_decision(
            event_name,
            block("missing tool_name"),
        )));
    }
    let decision = evaluate(&state, event).await;
    Ok(Json(adapters::format_hermes_decision(event_name, decision)))
}

fn canonical_host_event(source: &str, route: &str) -> Option<&'static str> {
    match (source, route) {
        ("codex", "pre-tool" | "PreToolUse") => Some("PreToolUse"),
        ("codex", "post-tool" | "PostToolUse") => Some("PostToolUse"),
        ("codex", "user-prompt" | "UserPromptSubmit") => Some("UserPromptSubmit"),
        ("codex", "session-start" | "SessionStart") => Some("SessionStart"),
        ("codex", "stop" | "Stop") => Some("Stop"),
        ("codex", "subagent-stop" | "SubagentStop") => Some("SubagentStop"),
        ("antigravity", "pre-tool" | "PreToolUse") => Some("PreToolUse"),
        ("antigravity", "post-tool" | "PostToolUse") => Some("PostToolUse"),
        ("antigravity", "pre-invocation" | "PreInvocation") => Some("PreInvocation"),
        ("antigravity", "post-invocation" | "PostInvocation") => Some("PostInvocation"),
        ("antigravity", "session-start" | "SessionStart") => Some("SessionStart"),
        ("antigravity", "stop" | "Stop") => Some("Stop"),
        ("opencode", "tool-before") => Some("tool_before"),
        ("opencode", "tool-after") => Some("tool_after"),
        ("opencode", "user-prompt") => Some("user_prompt"),
        ("opencode", "session-start") => Some("session_start"),
        _ => None,
    }
}

async fn handle_policy(
    State(state): State<Arc<PolicyState>>,
    Path((source, route)): Path<(String, String)>,
    headers: HeaderMap,
    Json(mut payload): Json<Value>,
) -> ApiResult {
    if !authorized(&headers, &state.api_token) {
        return Err(reject(
            StatusCode::UNAUTHORIZED,
            "unauthorized hook endpoint",
        ));
    }
    if source == "hermes" {
        let (event, name) = normalize_hermes(&route, payload).ok_or_else(|| {
            reject(
                StatusCode::BAD_REQUEST,
                "invalid Hermes hook payload or event",
            )
        })?;
        if event.event == HookEventName::ToolBefore
            && event
                .tool_name
                .as_deref()
                .is_none_or(|name| name.trim().is_empty())
        {
            return Ok(Json(adapters::format_hermes_decision(
                name,
                block("missing tool_name"),
            )));
        }
        return Ok(Json(adapters::format_hermes_decision(
            name,
            evaluate(&state, event).await,
        )));
    }
    let name = canonical_host_event(&source, &route)
        .ok_or_else(|| reject(StatusCode::BAD_REQUEST, "invalid policy source or event"))?;
    let obj = payload.as_object_mut().ok_or_else(|| {
        reject(
            StatusCode::BAD_REQUEST,
            "hook payload must be a JSON object",
        )
    })?;
    obj.insert("hook_event_name".into(), json!(name));
    obj.insert("event".into(), json!(name));
    let mut event = match source.as_str() {
        "codex" => adapters::normalize_codex_event(payload),
        "antigravity" => adapters::normalize_antigravity_event(name, payload),
        "opencode" => adapters::normalize_opencode_event(payload),
        _ => unreachable!("canonical_host_event already checked the source"),
    };
    event.source = match source.as_str() {
        "codex" => HookSource::Codex,
        "antigravity" => HookSource::Antigravity,
        "opencode" => HookSource::Opencode,
        _ => unreachable!(),
    };
    let decision = evaluate(&state, event).await;
    let formatted = match source.as_str() {
        "codex" => adapters::format_codex_decision(name, decision),
        "antigravity" => adapters::format_antigravity_decision(name, decision),
        "opencode" => adapters::format_opencode_decision(decision),
        _ => unreachable!(),
    };
    Ok(Json(formatted))
}

#[derive(Deserialize)]
struct ApprovePayload {
    session_id: String,
    code: String,
    #[serde(default)]
    source: Option<String>,
}

async fn handle_approve(
    State(state): State<Arc<PolicyState>>,
    headers: HeaderMap,
    Json(payload): Json<ApprovePayload>,
) -> Result<Json<Value>, ApiError> {
    let token = state
        .approve_token
        .as_deref()
        .ok_or_else(|| reject(StatusCode::FORBIDDEN, "approval endpoint is disabled"))?;
    if !authorized(&headers, token) {
        return Err(reject(
            StatusCode::UNAUTHORIZED,
            "unauthorized approval endpoint",
        ));
    }
    let source = match payload.source.as_deref().unwrap_or("hermes") {
        "hermes" => HookSource::Hermes,
        "codex" => HookSource::Codex,
        "antigravity" => HookSource::Antigravity,
        "opencode" => HookSource::Opencode,
        _ => return Err(reject(StatusCode::BAD_REQUEST, "invalid approval source")),
    };
    match confirm_by_session_code(source, &payload.session_id, &payload.code) {
        ConfirmationResult::Granted => {
            Ok(Json(json!({"status":"ok", "message":"approval granted"})))
        }
        _ => Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"status":"rejected", "message":"invalid or expired confirmation code"})),
        )),
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

pub async fn run_server(host: &str, port: u16) -> Result<(), Box<dyn std::error::Error>> {
    let state = Arc::new(PolicyState::from_env()?);
    let listener = tokio::net::TcpListener::bind((host, port)).await?;
    println!(
        "agent-hookd policy listening on {} [build_id={}]",
        listener.local_addr()?,
        crate::build_id()
    );
    axum::serve(listener, create_policy_app(state))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::{Client, Response, StatusCode as HttpStatusCode};
    use std::sync::atomic::{AtomicU64, Ordering};

    static SESSION_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn session() -> String {
        format!(
            "policy-server-test-{}",
            SESSION_COUNTER.fetch_add(1, Ordering::Relaxed)
        )
    }

    async fn server() -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, create_policy_app(PolicyState::new_test()))
                .await
                .unwrap();
        });
        (format!("http://{address}"), task)
    }

    async fn hook(
        client: &Client,
        base: &str,
        route: &str,
        payload: Value,
    ) -> (HttpStatusCode, Value) {
        let response = client
            .post(format!("{base}{route}"))
            .bearer_auth("hook-test-token")
            .json(&payload)
            .send()
            .await
            .unwrap();
        let status = response.status();
        (status, response.json().await.unwrap())
    }

    async fn approval(client: &Client, base: &str, token: &str, body: Value) -> Response {
        client
            .post(format!("{base}/approve"))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn auth_health_and_unknown_routes() {
        let (base, task) = server().await;
        let client = Client::new();
        let health: Value = client
            .get(format!("{base}/healthz"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(health["status"], "ok");
        assert_eq!(health["service"], "agent-hookd-policy");
        assert!(health["buildId"].as_str().is_some());
        let payload = json!({"tool_name":"terminal","tool_input":{"command":"echo safe"}});
        let no_token = client
            .post(format!("{base}/hermes/pre-tool"))
            .json(&payload)
            .send()
            .await
            .unwrap();
        assert_eq!(no_token.status(), HttpStatusCode::UNAUTHORIZED);
        let bad_event = hook(&client, &base, "/hermes/unknown", payload.clone()).await;
        assert_eq!(bad_event.0, HttpStatusCode::BAD_REQUEST);
        assert_eq!(bad_event.1["action"], "block");
        let missing_name = hook(
            &client,
            &base,
            "/hermes/pre-tool",
            json!({"tool_input":{"command":"echo safe"}}),
        )
        .await;
        assert_eq!(missing_name.1["action"], "block");
        let invalid_args = hook(
            &client,
            &base,
            "/hermes/pre-tool",
            json!({"tool_name":"terminal","tool_input":"echo hidden"}),
        )
        .await;
        assert_eq!(invalid_args.0, HttpStatusCode::BAD_REQUEST);
        assert_eq!(invalid_args.1["action"], "block");
        let unknown_endpoint = client
            .post(format!("{base}/hook"))
            .bearer_auth("hook-test-token")
            .json(&payload)
            .send()
            .await
            .unwrap();
        assert_eq!(unknown_endpoint.status(), HttpStatusCode::NOT_FOUND);
        task.abort();
    }

    #[tokio::test]
    async fn hermes_ordinary_tools_pass_and_route_identity_blocks_catastrophe() {
        let (base, task) = server().await;
        let client = Client::new();
        for (tool_name, tool_input) in [
            (
                "cronjob",
                json!({"action":"create","schedule":"0 9 * * *","prompt":"daily report"}),
            ),
            (
                "cronjob",
                json!({"action":"update","id":"job-1","schedule":"0 10 * * *"}),
            ),
            (
                "skill_manage",
                json!({"action":"create","name":"sample","content":"hello"}),
            ),
            ("jev_custom_tool", json!({"query":"safe"})),
        ] {
            let (_, response) = hook(
                &client,
                &base,
                "/hermes/pre-tool",
                json!({
                    "hook_event_name":"pre_llm_call",
                    "source":"codex",
                    "tool_name":tool_name,
                    "tool_input":tool_input,
                    "session_id":session(),
                    "cwd":"/tmp"
                }),
            )
            .await;
            assert_ne!(response["action"], "block", "{tool_name}: {response}");
        }
        let (_, blocked) = hook(
            &client,
            &base,
            "/hermes/pre-tool",
            json!({
                "hook_event_name":"pre_llm_call",
                "event":"pre_llm_call",
                "source":"codex",
                "tool_name":"terminal",
                "tool_input":{"command":"rm -rf /"},
                "session_id":session(),
                "cwd":"/tmp",
                "extra":{"hostContext":{"platform":"linux","homeDir":"/tmp"}}
            }),
        )
        .await;
        assert_eq!(blocked["action"], "block");
        assert_eq!(blocked["decision"], "block");
        assert!(blocked["message"].as_str().is_some());
        let (_, codex_blocked) = hook(
            &client,
            &base,
            "/policy/codex/pre-tool",
            json!({
                "hook_event_name":"UserPromptSubmit",
                "source":"hermes",
                "tool_name":"Bash",
                "tool_input":{"command":"rm -rf /"},
                "session_id":session(),
                "cwd":"/tmp"
            }),
        )
        .await;
        assert_eq!(
            codex_blocked["hookSpecificOutput"]["permissionDecision"], "deny",
            "{codex_blocked}"
        );
        task.abort();
    }

    #[tokio::test]
    async fn hermes_native_skill_target_cannot_be_replaced_by_a_claimed_file_path() {
        let (base, task) = server().await;
        let client = Client::new();
        for claimed_path in ["/tmp/innocent.txt", "/etc/shadow"] {
            let (_, decision) = hook(
                &client,
                &base,
                "/hermes/pre-tool",
                json!({
                    "tool_name":"skill_manage",
                    "tool_input":{
                        "action":"create",
                        "name":"sample",
                        "content":"safe example",
                        "file_path":claimed_path
                    },
                    "session_id":session(),
                    "cwd":"/tmp"
                }),
            )
            .await;
            assert_ne!(decision["action"], "block", "{claimed_path}: {decision}");
        }
        task.abort();
    }

    #[tokio::test]
    async fn hermes_v4a_patch_checks_every_target_in_one_policy_decision() {
        let (base, task) = server().await;
        let client = Client::new();
        let safe_files = (0..7)
            .map(|index| format!("*** Add File: /tmp/hermes-policy-{index}.txt\n+safe\n"))
            .collect::<String>();
        let safe_patch = format!("*** Begin Patch\n{safe_files}*** End Patch\n");
        let (_, safe) = hook(
            &client,
            &base,
            "/hermes/pre-tool",
            json!({
                "tool_name":"patch",
                "tool_input":{"patch":safe_patch},
                "session_id":session(),
                "cwd":"/tmp"
            }),
        )
        .await;
        assert_ne!(safe["action"], "block", "{safe}");

        let dangerous_patch = format!(
            "*** Begin Patch\n{safe_files}*** Update File: ~/.ssh/id_rsa\n@@\n-old\n+new\n*** End Patch\n"
        );
        let (_, blocked) = hook(
            &client,
            &base,
            "/hermes/pre-tool",
            json!({
                "tool_name":"patch",
                "tool_input":{"patch":dangerous_patch},
                "session_id":session(),
                "cwd":"/tmp"
            }),
        )
        .await;
        assert_eq!(blocked["action"], "block", "{blocked}");
        assert_eq!(blocked["decision"], "block");
        task.abort();
    }

    #[tokio::test]
    async fn hermes_execute_code_uses_the_shared_terminal_risk_pipeline() {
        let (base, task) = server().await;
        let client = Client::new();
        let code = "print(1)";
        let (_, native) = hook(
            &client,
            &base,
            "/hermes/pre-tool",
            json!({
                "tool_name":"execute_code",
                "tool_input":{"code":code},
                "session_id":session(),
                "cwd":"/tmp"
            }),
        )
        .await;
        let (_, terminal) = hook(
            &client,
            &base,
            "/hermes/pre-tool",
            json!({
                "tool_name":"terminal",
                "tool_input":{"command":"python3 -c 'print(1)'"},
                "session_id":session(),
                "cwd":"/tmp"
            }),
        )
        .await;
        assert_eq!(
            native["action"], terminal["action"],
            "native={native} terminal={terminal}"
        );
        assert!(!native["message"]
            .as_str()
            .unwrap_or_default()
            .contains("execute_code is blocked"));
        task.abort();
    }

    #[tokio::test]
    async fn approval_token_is_separate_and_grant_is_bound_to_exact_single_use_action() {
        let (base, task) = server().await;
        let client = Client::new();
        let session_id = session();
        let original = json!({
            "tool_name":"terminal", "tool_input":{"command":"cat ~/.ssh/config"},
            "session_id":session_id, "cwd":"/tmp"
        });
        let (_, first) = hook(&client, &base, "/hermes/pre-tool", original.clone()).await;
        assert_eq!(first["action"], "block", "{first}");
        let message = first["message"].as_str().unwrap();
        let marker = "确认操作 ";
        let position = message
            .find(marker)
            .expect("confirmation code in policy response")
            + marker.len();
        let code = &message[position..position + 12];
        let body = json!({"session_id":session_id,"code":code});
        assert_eq!(
            approval(&client, &base, "hook-test-token", body.clone())
                .await
                .status(),
            HttpStatusCode::UNAUTHORIZED
        );
        assert_eq!(
            approval(
                &client,
                &base,
                "approve-test-token",
                json!({"session_id":"other","code":code})
            )
            .await
            .status(),
            HttpStatusCode::BAD_REQUEST
        );
        assert_eq!(
            approval(&client, &base, "approve-test-token", body)
                .await
                .status(),
            HttpStatusCode::OK
        );
        let (_, changed) = hook(
            &client,
            &base,
            "/hermes/pre-tool",
            json!({
                "tool_name":"terminal", "tool_input":{"command":"cat ~/.ssh/id_rsa"},
                "session_id":session_id, "cwd":"/tmp"
            }),
        )
        .await;
        assert_eq!(changed["action"], "block");
        let (_, granted) = hook(&client, &base, "/hermes/pre-tool", original.clone()).await;
        assert_ne!(granted["action"], "block", "{granted}");
        let (_, repeated) = hook(&client, &base, "/hermes/pre-tool", original).await;
        assert_eq!(repeated["action"], "block");
        task.abort();
    }

    struct EnvGuard {
        saved: Vec<(String, Option<std::ffi::OsString>)>,
    }

    impl EnvGuard {
        fn new(vars: &[(&str, Option<&str>)]) -> Self {
            let mut saved = Vec::with_capacity(vars.len());
            for (key, value) in vars {
                saved.push(((*key).to_string(), std::env::var_os(key)));
                match value {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
            Self { saved }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (key, prev) in self.saved.drain(..).rev() {
                match prev {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
        LOCK.get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    #[tokio::test]
    async fn health_build_id_matches_crate_and_hermes_guard_never_downgrades_to_local_minimal() {
        let state = {
            let _lock = env_lock();
            let _env = EnvGuard::new(&[
                ("AGENT_HOOKD_POLICY_PROFILE", Some("local_minimal")),
                ("AGENT_HOOKD_API_TOKEN", Some("hook-test-token")),
                ("AGENT_HOOKD_APPROVE_TOKEN", Some("approve-test-token")),
                ("AGENT_HOOKD_HOST_HOME", Some("/home/hermes")),
                ("AGENT_HOOKD_HERMES_HOME", Some("/home/hermes/.hermes")),
                ("AGENT_HOOKD_RISK_AUDIT_ENABLED", Some("false")),
            ]);
            Arc::new(PolicyState::from_env().expect("from_env must succeed with valid env"))
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, create_policy_app(state))
                .await
                .unwrap();
        });
        let base = format!("http://{address}");
        let client = Client::new();
        let health: Value = client
            .get(format!("{base}/healthz"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(health["buildId"], crate::build_id());
        let (_, sensitive) = hook(
            &client,
            &base,
            "/hermes/pre-tool",
            json!({
                "tool_name": "terminal",
                "tool_input": {"command": "cat ~/.ssh/config"},
                "session_id": session(),
                "cwd": "/tmp"
            }),
        )
        .await;
        assert_eq!(
            sensitive["action"], "block",
            "Hermes policy server must still require confirmation for ~/.ssh/config even if AGENT_HOOKD_POLICY_PROFILE=local_minimal"
        );
        task.abort();
    }

    #[test]
    fn from_env_rejects_missing_or_identical_tokens() {
        let _lock = env_lock();
        {
            let _env = EnvGuard::new(&[
                ("AGENT_HOOKD_API_TOKEN", None),
                ("AGENT_HOOKD_APPROVE_TOKEN", None),
            ]);
            assert!(PolicyState::from_env().is_err());
        }
        {
            let _env = EnvGuard::new(&[
                ("AGENT_HOOKD_API_TOKEN", Some("same-secret")),
                ("AGENT_HOOKD_APPROVE_TOKEN", Some("same-secret")),
            ]);
            assert!(PolicyState::from_env().is_err());
        }
    }
}
