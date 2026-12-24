use crate::types::{
    HookAction, HookDecision, HookEventName, HookSource, ToolOutput, UnifiedHookEvent,
};
use std::collections::HashMap;

fn as_str(v: &serde_json::Value) -> Option<String> {
    v.as_str().map(|s| s.to_string())
}

fn as_object(v: &serde_json::Value) -> Option<HashMap<String, serde_json::Value>> {
    v.as_object().map(|obj| {
        obj.iter()
            .map(|(k, val)| (k.clone(), val.clone()))
            .collect()
    })
}

fn parse_exit_code_value(val: &serde_json::Value) -> Option<i32> {
    if let Some(n) = val.as_i64() {
        return i32::try_from(n).ok();
    }
    if let Some(n) = val.as_u64() {
        return i32::try_from(n).ok();
    }
    if let Some(f) = val.as_f64() {
        if f.is_finite() && f.fract() == 0.0 && f >= f64::from(i32::MIN) && f <= f64::from(i32::MAX)
        {
            return Some(f as i32);
        }
        return None;
    }
    if let Some(s) = val.as_str() {
        return s.parse::<i32>().ok();
    }
    None
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ParsedExitCode {
    Absent,
    Valid(i32),
    Invalid,
}

fn parse_exit_code_state(raw: &serde_json::Value) -> ParsedExitCode {
    let mut resolved = None;
    let mut present = false;
    for container in std::iter::once(raw).chain(
        [
            "metadata",
            "result",
            "structuredContent",
            "structured_content",
        ]
        .into_iter()
        .filter_map(|key| raw.get(key)),
    ) {
        for key in ["exit_code", "exitCode", "exitStatus", "exit"] {
            let Some(value) = container.get(key) else {
                continue;
            };
            present = true;
            let Some(parsed) = parse_exit_code_value(value) else {
                return ParsedExitCode::Invalid;
            };
            match resolved {
                Some(previous) if previous != parsed => return ParsedExitCode::Invalid,
                Some(_) => {}
                None => resolved = Some(parsed),
            }
        }
    }
    match (present, resolved) {
        (_, Some(exit_code)) => ParsedExitCode::Valid(exit_code),
        (true, None) => ParsedExitCode::Invalid,
        (false, None) => ParsedExitCode::Absent,
    }
}

fn parse_exit_code(raw: &serde_json::Value) -> Option<i32> {
    match parse_exit_code_state(raw) {
        ParsedExitCode::Valid(exit_code) => Some(exit_code),
        ParsedExitCode::Absent | ParsedExitCode::Invalid => None,
    }
}

// ---------------- CODEX ADAPTER ----------------
pub fn normalize_codex_event(mut input: serde_json::Value) -> UnifiedHookEvent {
    let event_name = input
        .get("hook_event_name")
        .and_then(|v| v.as_str())
        .unwrap_or("PreToolUse")
        .to_string();

    let mapped_event = match event_name.as_str() {
        "UserPromptSubmit" => HookEventName::UserPrompt,
        "PreToolUse" => HookEventName::ToolBefore,
        "PostToolUse" => HookEventName::ToolAfter,
        "SubagentStop" => HookEventName::CompletionCheck,
        "Stop" => HookEventName::CompletionCheck,
        _ => HookEventName::ToolBefore,
    };

    let mut tool_output = None;
    if event_name == "PostToolUse" {
        let raw_output = input
            .get("tool_output")
            .or_else(|| input.get("tool_response"))
            .unwrap_or(&input);

        let error = raw_output
            .get("error")
            .or_else(|| raw_output.get("errorMessage"))
            .and_then(as_str)
            .or_else(|| input.get("error").and_then(as_str))
            .or_else(|| input.get("errorMessage").and_then(as_str));
        tool_output = Some(ToolOutput {
            exit_code: parse_exit_code(raw_output),
            stdout: raw_output
                .get("stdout")
                .or_else(|| raw_output.get("stdout_output"))
                .or_else(|| raw_output.get("output"))
                .and_then(as_str)
                .or_else(|| as_str(raw_output)),
            stderr: raw_output
                .get("stderr")
                .or_else(|| raw_output.get("stderr_output"))
                .and_then(as_str),
            error,
        });
    }

    let input_obj = input.as_object_mut();
    let (session_id, cwd, prompt, tool_name, tool_input) = if let Some(obj) = input_obj {
        let execution_cwd = obj
            .get("tool_input")
            .and_then(as_object)
            .or_else(|| obj.get("toolInput").and_then(as_object))
            .and_then(|args| args.get("Cwd").or_else(|| args.get("cwd")).and_then(as_str));
        let resolved_cwd = execution_cwd.or_else(|| obj.get("cwd").and_then(as_str));
        (
            obj.get("session_id")
                .and_then(as_str)
                .or_else(|| obj.get("sessionId").and_then(as_str))
                .or_else(|| obj.get("sessionID").and_then(as_str)),
            resolved_cwd,
            obj.get("prompt").and_then(as_str),
            obj.get("tool_name").and_then(as_str),
            obj.get("tool_input").and_then(as_object),
        )
    } else {
        (None, None, None, None, None)
    };

    UnifiedHookEvent {
        source: HookSource::Codex,
        event: mapped_event,
        session_id,
        cwd,
        prompt,
        tool_name,
        tool_input,
        tool_output,
        metadata: Some(
            vec![
                ("hookEventName".to_string(), serde_json::json!(event_name)),
                // Native Codex currently emits stdout-only Bash responses.
                // Keep the transport distinction; never invent an exit code.
                (
                    "codexTextToolResponse".to_string(),
                    serde_json::json!(
                        input
                            .get("tool_response")
                            .is_some_and(|value| value.is_string())
                            && input
                                .get("tool_use_id")
                                .and_then(|v| v.as_str())
                                .is_some_and(|s| !s.is_empty())
                    ),
                ),
            ]
            .into_iter()
            .collect(),
        ),
    }
}

pub fn format_codex_decision(event_name: &str, decision: HookDecision) -> serde_json::Value {
    let mut result = serde_json::json!({});
    let obj = result.as_object_mut().unwrap();

    if let Some(ref w) = decision.warning {
        obj.insert("systemMessage".to_string(), serde_json::json!(w));
    }

    if decision.action == HookAction::Allow || decision.action == HookAction::LogOnly {
        return result;
    }

    let message = decision
        .message
        .clone()
        .unwrap_or_else(|| "Blocked by agent-hookd".to_string());

    if decision.action == HookAction::InjectContext {
        if let Some(ref context) = decision.context {
            obj.insert(
                "hookSpecificOutput".to_string(),
                serde_json::json!({
                    "hookEventName": event_name,
                    "additionalContext": context
                }),
            );
        }
        return result;
    }

    if event_name == "PreToolUse" {
        if decision.action == HookAction::Block {
            obj.insert(
                "hookSpecificOutput".to_string(),
                serde_json::json!({
                    "hookEventName": event_name,
                    "permissionDecision": "deny",
                    "permissionDecisionReason": message
                }),
            );
            return result;
        }
        if decision.action == HookAction::Modify {
            if let Some(ref updated_input) = decision.updated_tool_input {
                obj.insert(
                    "hookSpecificOutput".to_string(),
                    serde_json::json!({
                        "hookEventName": event_name,
                        "permissionDecision": "allow",
                        "updatedInput": updated_input
                    }),
                );
            }
            return result;
        }
    } else {
        if decision.action == HookAction::Block {
            obj.insert("decision".to_string(), serde_json::json!("block"));
            obj.insert("reason".to_string(), serde_json::json!(message));
            return result;
        }
    }

    result
}

// ---------------- ANTIGRAVITY ADAPTER ----------------
pub fn normalize_antigravity_event(
    event_name: &str,
    mut input: serde_json::Value,
) -> UnifiedHookEvent {
    // Desktop 2.13 uses a HookArgs envelope; retain flattened legacy inputs.
    if let Some(envelope) = input.as_object() {
        if let Some(common) = envelope.get("common").and_then(|v| v.as_object()) {
            let mut flattened = common.clone();
            let names = match event_name {
                "PreToolUse" => ["preToolHookArgs", "pre_tool_hook_args"],
                "PostToolUse" => ["postToolHookArgs", "post_tool_hook_args"],
                "PreInvocation" => ["preInvocationHookArgs", "pre_invocation_hook_args"],
                "PostInvocation" => ["postInvocationHookArgs", "post_invocation_hook_args"],
                "Stop" => ["stopHookArgs", "stop_hook_args"],
                _ => ["sessionStartHookArgs", "session_start_hook_args"],
            };
            if let Some(args) = names
                .iter()
                .find_map(|key| envelope.get(*key).and_then(|v| v.as_object()))
            {
                flattened.extend(args.clone());
            }
            input = serde_json::Value::Object(flattened);
        }
    }

    let mapped_event = match event_name {
        "PreInvocation" => HookEventName::UserPrompt,
        "PreToolUse" => HookEventName::ToolBefore,
        "PostToolUse" => HookEventName::ToolAfter,
        "PostInvocation" => HookEventName::ToolAfter,
        "Stop" => HookEventName::CompletionCheck,
        _ => HookEventName::ToolBefore,
    };

    let mut tool_output = None;
    if event_name == "PostToolUse" || event_name == "PostInvocation" {
        let raw_output = input
            .get("tool_output")
            .or_else(|| input.get("tool_response"))
            .or_else(|| input.get("toolOutput"))
            .or_else(|| input.get("result"))
            .unwrap_or(&input);

        let error = raw_output
            .get("error")
            .or_else(|| raw_output.get("errorMessage"))
            .and_then(as_str)
            .or_else(|| input.get("error").and_then(as_str))
            .or_else(|| input.get("errorMessage").and_then(as_str));
        let exit_code = match parse_exit_code_state(raw_output) {
            ParsedExitCode::Valid(exit_code) => Some(exit_code),
            ParsedExitCode::Absent if event_name == "PostToolUse" => error
                .as_ref()
                .map(|message| if message.trim().is_empty() { 0 } else { 1 }),
            ParsedExitCode::Absent | ParsedExitCode::Invalid => None,
        };

        tool_output = Some(ToolOutput {
            exit_code,
            stdout: raw_output
                .get("stdout")
                .or_else(|| raw_output.get("stdout_output"))
                .or_else(|| raw_output.get("output"))
                .and_then(as_str)
                .or_else(|| as_str(raw_output)),
            stderr: raw_output
                .get("stderr")
                .or_else(|| raw_output.get("stderr_output"))
                .and_then(as_str),
            error,
        });
    }

    let input_obj = input.as_object_mut();
    let (session_id, cwd, prompt, tool_name, tool_input) = if let Some(obj) = input_obj {
        let tool_call = obj
            .get("toolCall")
            .or_else(|| obj.get("tool_call"))
            .and_then(as_object);

        let resolved_tool_name = tool_call
            .as_ref()
            .and_then(|tc| {
                tc.get("name")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })
            .or_else(|| obj.get("toolName").and_then(as_str))
            .or_else(|| obj.get("tool_name").and_then(as_str));

        let resolved_tool_input = tool_call
            .as_ref()
            .and_then(|tc| tc.get("args").and_then(as_object))
            .or_else(|| obj.get("toolInput").and_then(as_object))
            .or_else(|| obj.get("tool_input").and_then(as_object));

        let execution_cwd = resolved_tool_input.as_ref().and_then(|args| {
            args.get("Cwd")
                .or_else(|| args.get("cwd"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        });

        let mut resolved_cwd = execution_cwd
            .or_else(|| obj.get("cwd").and_then(as_str))
            .or_else(|| obj.get("workspacePath").and_then(as_str));
        if resolved_cwd.is_none() {
            if let Some(paths) = obj
                .get("workspacePaths")
                .or_else(|| obj.get("workspace_paths"))
                .and_then(|p| p.as_array())
            {
                if !paths.is_empty() {
                    resolved_cwd = paths[0].as_str().map(|s| s.to_string());
                }
            }
        }

        (
            obj.get("conversationId")
                .and_then(as_str)
                .or_else(|| obj.get("conversation_id").and_then(as_str))
                .or_else(|| obj.get("session_id").and_then(as_str))
                .or_else(|| obj.get("sessionId").and_then(as_str)),
            resolved_cwd,
            obj.get("prompt")
                .and_then(as_str)
                .or_else(|| obj.get("lastUserInput").and_then(as_str))
                .or_else(|| obj.get("last_user_input").and_then(as_str))
                .or_else(|| obj.get("userPrompt").and_then(as_str))
                .or_else(|| obj.get("message").and_then(as_str)),
            resolved_tool_name,
            resolved_tool_input,
        )
    } else {
        (None, None, None, None, None)
    };

    UnifiedHookEvent {
        source: HookSource::Antigravity,
        event: mapped_event,
        session_id,
        cwd,
        prompt,
        tool_name,
        tool_input,
        tool_output,
        metadata: Some(
            vec![(
                "originalEventName".to_string(),
                serde_json::json!(event_name),
            )]
            .into_iter()
            .collect(),
        ),
    }
}

pub fn format_antigravity_decision(event_name: &str, decision: HookDecision) -> serde_json::Value {
    // These are distinct protobuf result messages, not a shared JSON schema.
    // PostToolHookResult has no fields; unknown fields fail protojson parsing.
    let mut result = serde_json::json!({});
    let mut messages = Vec::new();
    if let Some(message) = decision.message.as_deref() {
        messages.push(message);
    }
    if let Some(warning) = decision.warning.as_deref() {
        messages.push(warning);
    }
    let message = messages.join("\n");
    match event_name {
        "PreToolUse" => {
            result["decision"] = serde_json::json!(if decision.action == HookAction::Block {
                "deny"
            } else {
                "allow"
            });
            if !message.is_empty() {
                result["reason"] = serde_json::json!(message);
            }
            if decision.action == HookAction::Modify {
                result["overwrite"] =
                    serde_json::json!(decision.updated_tool_input.unwrap_or_default());
            }
        }
        "PreInvocation" | "PostInvocation" | "SessionStart" => {
            let context = [decision.context.as_deref().unwrap_or_default(), &message]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("\n");
            if !context.is_empty() {
                result["injectSteps"] = serde_json::json!([{ "ephemeralMessage": context }]);
            }
        }
        "Stop" => {
            if decision.action == HookAction::Block {
                result["decision"] = serde_json::json!("continue");
                result["reason"] = serde_json::json!(message);
            }
        }
        _ => {}
    }
    result
}

// ---------------- OPENCODE ADAPTER ----------------
pub fn normalize_opencode_event(mut input: serde_json::Value) -> UnifiedHookEvent {
    let event_str = input
        .get("event")
        .and_then(|v| v.as_str())
        .unwrap_or("tool_before")
        .to_string();
    let mapped_event = match event_str.as_str() {
        "tool_after" => HookEventName::ToolAfter,
        "session_start" => HookEventName::SessionStart,
        "user_prompt" => HookEventName::UserPrompt,
        _ => HookEventName::ToolBefore,
    };

    let input_obj = input.as_object_mut();
    let (session_id, cwd, prompt, tool_name, tool_input) = if let Some(obj) = input_obj {
        let t_name = obj
            .get("tool")
            .or_else(|| obj.get("toolName"))
            .and_then(as_str);
        let t_input = obj
            .get("args")
            .or_else(|| obj.get("toolInput"))
            .and_then(as_object);
        (
            obj.get("sessionID")
                .and_then(as_str)
                .or_else(|| obj.get("sessionId").and_then(as_str))
                .or_else(|| obj.get("session_id").and_then(as_str)),
            obj.get("cwd").and_then(as_str),
            obj.get("prompt").and_then(as_str),
            t_name,
            t_input,
        )
    } else {
        (None, None, None, None, None)
    };

    let mut metadata = HashMap::new();
    if let Some(meta_val) = input.get("metadata").and_then(|m| m.as_object()) {
        for (k, v) in meta_val {
            metadata.insert(k.clone(), v.clone());
        }
    }

    let mut tool_output = None;
    if event_str == "tool_after" {
        let raw_output = input
            .get("tool_output")
            .or_else(|| input.get("tool_response"))
            .unwrap_or(&input);

        tool_output = Some(ToolOutput {
            exit_code: parse_exit_code(raw_output),
            stdout: raw_output
                .get("stdout")
                .or_else(|| raw_output.get("stdout_output"))
                .or_else(|| raw_output.get("output"))
                .and_then(as_str),
            stderr: raw_output
                .get("stderr")
                .or_else(|| raw_output.get("stderr_output"))
                .and_then(as_str),
            error: raw_output
                .get("error")
                .or_else(|| raw_output.get("errorMessage"))
                .and_then(as_str),
        });
    }

    UnifiedHookEvent {
        source: HookSource::Opencode,
        event: mapped_event,
        session_id,
        cwd,
        prompt,
        tool_name,
        tool_input,
        tool_output,
        metadata: Some(metadata),
    }
}

pub fn format_opencode_decision(decision: HookDecision) -> serde_json::Value {
    let mut result = serde_json::json!({});
    let obj = result.as_object_mut().unwrap();

    if let Some(ref w) = decision.warning {
        obj.insert("warning".to_string(), serde_json::json!(w));
    }

    match decision.action {
        HookAction::Block => {
            obj.insert("action".to_string(), serde_json::json!("block"));
            obj.insert(
                "message".to_string(),
                serde_json::json!(decision
                    .message
                    .unwrap_or_else(|| "Blocked by agent-hookd".to_string())),
            );
        }
        HookAction::Modify => {
            obj.insert("action".to_string(), serde_json::json!("modify"));
            obj.insert(
                "args".to_string(),
                serde_json::json!(decision.updated_tool_input.unwrap_or_default()),
            );
        }
        HookAction::InjectContext => {
            obj.insert("action".to_string(), serde_json::json!("inject_context"));
            if let Some(ctx) = decision.context {
                obj.insert("context".to_string(), serde_json::json!(ctx));
            }
            if let Some(tp) = decision.tool_policy {
                obj.insert("toolPolicy".to_string(), serde_json::json!(tp));
            }
            if let Some(st) = decision.suggested_tool {
                obj.insert("suggestedTool".to_string(), serde_json::json!(st));
            }
        }
        _ => {
            let act_str = match decision.action {
                HookAction::Allow => "allow",
                HookAction::LogOnly => "log_only",
                _ => "allow",
            };
            obj.insert("action".to_string(), serde_json::json!(act_str));
        }
    }

    result
}

// ---------------- HERMES ADAPTER ----------------
#[allow(dead_code)]
pub fn normalize_hermes_event(input: serde_json::Value) -> UnifiedHookEvent {
    let event_name = input
        .get("hook_event_name")
        .or_else(|| input.get("event"))
        .and_then(as_str)
        .unwrap_or_else(|| "pre_tool_call".to_string());

    let mapped_event = match event_name.as_str() {
        "pre_tool_call" | "PreToolCall" | "ToolBefore" => HookEventName::ToolBefore,
        "post_tool_call" | "PostToolCall" | "ToolAfter" => {
            let status = input.get("status").and_then(as_str);
            if status.as_deref() == Some("error")
                || status.as_deref() == Some("blocked")
                || input.get("error").is_some()
                || input.get("error_message").is_some()
            {
                HookEventName::ToolFailure
            } else {
                HookEventName::ToolAfter
            }
        }
        "pre_llm_call" | "PreLlmCall" | "UserPromptSubmit" | "UserPrompt" => {
            HookEventName::UserPrompt
        }
        "on_session_start" | "SessionStart" => HookEventName::SessionStart,
        "pre_verify" | "CompletionCheck" | "Stop" => HookEventName::CompletionCheck,
        _ => HookEventName::ToolBefore,
    };

    let tool_name = input.get("tool_name").and_then(as_str);

    let tool_input = input
        .get("tool_input")
        .and_then(as_object)
        .or_else(|| input.get("args").and_then(as_object));

    let session_id = input
        .get("session_id")
        .or_else(|| input.get("parent_session_id"))
        .and_then(as_str);

    let cwd = input.get("cwd").and_then(as_str);

    let mut effective_cwd = cwd;
    if tool_name.as_deref() == Some("terminal") {
        if let Some(workdir) = tool_input
            .as_ref()
            .and_then(|m| m.get("workdir"))
            .and_then(as_str)
        {
            let trimmed = workdir.trim();
            if !trimmed.is_empty() {
                let p = std::path::Path::new(trimmed);
                if p.is_absolute() {
                    effective_cwd = Some(trimmed.to_string());
                } else if let Some(ref base) = effective_cwd {
                    let joined = std::path::Path::new(base).join(p);
                    let mut cleaned = std::path::PathBuf::new();
                    for component in joined.components() {
                        match component {
                            std::path::Component::CurDir => {}
                            std::path::Component::ParentDir => {
                                cleaned.pop();
                            }
                            c => cleaned.push(c.as_os_str()),
                        }
                    }
                    effective_cwd = Some(cleaned.to_string_lossy().to_string());
                } else {
                    effective_cwd = Some(trimmed.to_string());
                }
            }
        }
    }

    let prompt = input
        .get("prompt")
        .or_else(|| input.get("user_prompt"))
        .or_else(|| input.get("message"))
        .and_then(as_str);

    let mut tool_output = None;
    if mapped_event == HookEventName::ToolAfter || mapped_event == HookEventName::ToolFailure {
        tool_output = Some(ToolOutput {
            exit_code: parse_exit_code(&input),
            stdout: input
                .get("result")
                .or_else(|| input.get("stdout"))
                .and_then(as_str),
            stderr: input.get("stderr").and_then(as_str),
            error: input
                .get("error_message")
                .or_else(|| input.get("error"))
                .and_then(as_str),
        });
    }

    let mut metadata = HashMap::new();
    metadata.insert("hookEventName".to_string(), serde_json::json!(event_name));
    if let Some(extra) = input.get("extra").and_then(as_object) {
        for (k, v) in extra {
            metadata.insert(k, v);
        }
    }

    let mut event = UnifiedHookEvent {
        source: HookSource::Hermes,
        event: mapped_event,
        session_id,
        cwd: effective_cwd,
        prompt,
        tool_name,
        tool_input,
        tool_output,
        metadata: Some(metadata),
    };

    let platform = if cfg!(target_os = "macos") {
        crate::rules::path_context::HostPlatform::Darwin
    } else if cfg!(target_os = "linux") {
        crate::rules::path_context::HostPlatform::Linux
    } else {
        crate::rules::path_context::HostPlatform::UnixUnknown
    };
    // Host home from trusted environment AGENT_HOOKD_HOST_HOME, never from payload
    let home_dir = std::env::var("AGENT_HOOKD_HOST_HOME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| home::home_dir().map(|p| p.to_string_lossy().to_string()));
    event.set_host_context(crate::rules::path_context::HostContext::new(
        platform, home_dir,
    ));
    event
}

#[allow(dead_code)]
pub fn format_hermes_decision(event_name: &str, decision: HookDecision) -> serde_json::Value {
    let mut result = serde_json::json!({});
    let obj = result.as_object_mut().unwrap();

    if let Some(ref w) = decision.warning {
        obj.insert("warning".to_string(), serde_json::json!(w));
    }

    if decision.action == HookAction::Block {
        if let Some(approval) = decision
            .metadata
            .as_ref()
            .and_then(|m| m.get("agentHookdApproval"))
        {
            // Private bridge contract. The bridge removes this object before
            // returning a result to Hermes or constructing an owner notice.
            obj.insert(
                "metadata".to_string(),
                serde_json::json!({"agentHookdApproval": approval}),
            );
        }
    }

    match decision.action {
        HookAction::Allow | HookAction::LogOnly => {
            obj.insert("action".to_string(), serde_json::json!("allow"));
        }
        HookAction::Block => {
            let message = decision
                .message
                .unwrap_or_else(|| "Blocked by agent-hookd policy".to_string());
            if event_name == "pre_verify" {
                obj.insert("action".to_string(), serde_json::json!("continue"));
            } else {
                obj.insert("action".to_string(), serde_json::json!("block"));
            }
            obj.insert("message".to_string(), serde_json::json!(&message));
            // Back-compat for Claude-Code style parse_response
            obj.insert("decision".to_string(), serde_json::json!("block"));
            obj.insert("reason".to_string(), serde_json::json!(&message));
        }
        HookAction::InjectContext => {
            if let Some(ref ctx) = decision.context {
                obj.insert("context".to_string(), serde_json::json!(ctx));
            }
            if let Some(ref tp) = decision.tool_policy {
                obj.insert("toolPolicy".to_string(), serde_json::json!(tp));
            }
            if let Some(ref st) = decision.suggested_tool {
                obj.insert("suggestedTool".to_string(), serde_json::json!(st));
            }
        }
        HookAction::Modify => {
            obj.insert("action".to_string(), serde_json::json!("modify"));
            if let Some(ref updated) = decision.updated_tool_input {
                obj.insert("tool_input".to_string(), serde_json::json!(updated));
                obj.insert("args".to_string(), serde_json::json!(updated));
            }
        }
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn assert_approval_fields(
        event: UnifiedHookEvent,
        source: HookSource,
        event_name: HookEventName,
        session_id: &str,
        prompt: Option<&str>,
        command: Option<&str>,
    ) {
        assert_eq!(event.source, source);
        assert_eq!(event.event, event_name);
        assert_eq!(event.session_id.as_deref(), Some(session_id));
        assert_eq!(event.prompt.as_deref(), prompt);
        assert_eq!(
            event
                .tool_input
                .as_ref()
                .and_then(|input| input.get("command"))
                .and_then(|value| value.as_str()),
            command
        );
        if command.is_some() {
            assert_eq!(
                event
                    .tool_input
                    .as_ref()
                    .and_then(|input| input.get("timeout")),
                Some(&json!(30))
            );
        }
    }

    #[test]
    fn codex_normalization_preserves_scoped_approval_fields() {
        assert_approval_fields(
            normalize_codex_event(json!({
                "hook_event_name": "UserPromptSubmit",
                "session_id": "codex-session",
                "prompt": "确认操作 0123456789ab"
            })),
            HookSource::Codex,
            HookEventName::UserPrompt,
            "codex-session",
            Some("确认操作 0123456789ab"),
            None,
        );
        assert_approval_fields(
            normalize_codex_event(json!({
                "hook_event_name": "PreToolUse",
                "session_id": "codex-session",
                "tool_name": "bash",
                "tool_input": {"command": "cat ~/.ssh/config", "timeout": 30}
            })),
            HookSource::Codex,
            HookEventName::ToolBefore,
            "codex-session",
            None,
            Some("cat ~/.ssh/config"),
        );
    }

    #[test]
    fn antigravity_normalization_preserves_scoped_approval_fields() {
        assert_approval_fields(
            normalize_antigravity_event(
                "PreInvocation",
                json!({
                    "conversationId": "antigravity-session",
                    "prompt": "确认操作 0123456789ab"
                }),
            ),
            HookSource::Antigravity,
            HookEventName::UserPrompt,
            "antigravity-session",
            Some("确认操作 0123456789ab"),
            None,
        );
        assert_approval_fields(
            normalize_antigravity_event(
                "PreToolUse",
                json!({
                    "conversationId": "antigravity-session",
                    "toolCall": {
                        "name": "bash",
                        "args": {"command": "cat ~/.ssh/config", "timeout": 30}
                    }
                }),
            ),
            HookSource::Antigravity,
            HookEventName::ToolBefore,
            "antigravity-session",
            None,
            Some("cat ~/.ssh/config"),
        );

        let file_event = normalize_antigravity_event(
            "PreToolUse",
            json!({
                "conversationId": "antigravity-session",
                "workspacePaths": ["/tmp/project"],
                "toolCall": {
                    "name": "replace_file_content",
                    "args": {
                        "TargetFile": "/Users/example/.ssh/config",
                        "ReplacementContent": "Host example\n"
                    }
                }
            }),
        );
        assert_eq!(
            file_event.session_id.as_deref(),
            Some("antigravity-session")
        );
        assert_eq!(
            file_event.tool_name.as_deref(),
            Some("replace_file_content")
        );
        assert_eq!(
            file_event
                .tool_input
                .as_ref()
                .and_then(|input| input.get("TargetFile"))
                .and_then(|value| value.as_str()),
            Some("/Users/example/.ssh/config")
        );
    }

    #[test]
    fn antigravity_213_real_shape_keeps_transcript_and_view_metadata_boundaries() {
        let prompt_event = normalize_antigravity_event(
            "PreInvocation",
            json!({
                "common": {
                    "conversationId": "antigravity-real-shape",
                    "workspacePaths": ["/tmp/project"],
                    "transcriptPath": "/tmp/transcript.jsonl"
                },
                "preInvocationHookArgs": {
                    "invocationNum": 3,
                    "initialNumSteps": 10
                }
            }),
        );
        assert_eq!(prompt_event.event, HookEventName::UserPrompt);
        assert_eq!(
            prompt_event.session_id.as_deref(),
            Some("antigravity-real-shape")
        );
        assert_eq!(prompt_event.prompt, None);

        let tool_event = normalize_antigravity_event(
            "PreToolUse",
            json!({
                "common": {
                    "conversationId": "antigravity-real-shape",
                    "workspacePaths": ["/tmp/project"]
                },
                "preToolHookArgs": {
                    "toolCall": {
                        "name": "view_file",
                        "args": {
                            "AbsolutePath": "/Users/example/.config/zed/settings.json",
                            "toolAction": "Viewing Zed settings file",
                            "toolSummary": "View settings.json"
                        }
                    }
                }
            }),
        );
        let tool_input = tool_event.tool_input.as_ref().unwrap();
        assert_eq!(tool_event.tool_name.as_deref(), Some("view_file"));
        assert_eq!(
            tool_input
                .get("AbsolutePath")
                .and_then(|value| value.as_str()),
            Some("/Users/example/.config/zed/settings.json")
        );
        assert_eq!(
            tool_input
                .get("toolAction")
                .and_then(|value| value.as_str()),
            Some("Viewing Zed settings file")
        );
    }

    #[test]
    fn opencode_normalization_preserves_scoped_approval_fields() {
        assert_approval_fields(
            normalize_opencode_event(json!({
                "event": "user_prompt",
                "sessionID": "opencode-session",
                "prompt": "确认操作 0123456789ab"
            })),
            HookSource::Opencode,
            HookEventName::UserPrompt,
            "opencode-session",
            Some("确认操作 0123456789ab"),
            None,
        );
        let tool_event = normalize_opencode_event(json!({
            "event": "tool_before",
            "sessionID": "opencode-session",
            "cwd": "/tmp/project",
            "tool": "read",
            "args": {"filePath": "/Users/example/.config/zed/settings.json"}
        }));
        assert_eq!(tool_event.session_id.as_deref(), Some("opencode-session"));
        assert_eq!(tool_event.event, HookEventName::ToolBefore);
        assert_eq!(tool_event.tool_name.as_deref(), Some("read"));
        assert_eq!(
            tool_event
                .tool_input
                .as_ref()
                .and_then(|input| input.get("filePath"))
                .and_then(|value| value.as_str()),
            Some("/Users/example/.config/zed/settings.json")
        );
    }

    #[test]
    fn codex_post_tool_use_reads_structured_exit_metadata() {
        let event = normalize_codex_event(json!({
            "hook_event_name": "PostToolUse",
            "sessionID": "codex-desktop-session",
            "tool_name": "workspace.run-command",
            "tool_input": {"CommandLine": "cargo test --offline"},
            "tool_response": {
                "output": "test result: ok",
                "metadata": {"exit": 0}
            }
        }));

        assert_eq!(event.session_id.as_deref(), Some("codex-desktop-session"));
        assert_eq!(
            event
                .tool_output
                .as_ref()
                .and_then(|output| output.exit_code),
            Some(0)
        );
    }

    #[test]
    fn antigravity_post_tool_use_requires_explicit_status_evidence() {
        let normalized = |error: Option<&str>| {
            let mut args = serde_json::Map::from_iter([
                (
                    "toolCall".to_string(),
                    json!({"name": "run_shell_command", "args": {"command": "cargo test"}}),
                ),
                ("toolOutput".to_string(), json!("test result: ok")),
            ]);
            if let Some(error) = error {
                args.insert("error".to_string(), json!(error));
            }
            normalize_antigravity_event(
                "PostToolUse",
                json!({
                    "common": {"conversationId": "antigravity-session"},
                    "postToolHookArgs": args
                }),
            )
        };

        let unknown = normalized(None);
        assert_eq!(
            unknown
                .tool_output
                .as_ref()
                .and_then(|output| output.exit_code),
            None
        );

        let success = normalized(Some(""));
        assert_eq!(
            success
                .tool_output
                .as_ref()
                .and_then(|output| output.exit_code),
            Some(0)
        );

        let failure = normalized(Some("command failed"));
        assert_eq!(
            failure
                .tool_output
                .as_ref()
                .and_then(|output| output.exit_code),
            Some(1)
        );
        assert_eq!(
            failure
                .tool_output
                .as_ref()
                .and_then(|output| output.error.as_deref()),
            Some("command failed")
        );
    }

    #[test]
    fn opencode_tool_after_reads_forwarded_exit_metadata() {
        let event = normalize_opencode_event(json!({
            "event": "tool_after",
            "sessionID": "opencode-session",
            "tool": "bash",
            "args": {"command": "cargo test --offline"},
            "tool_output": {
                "output": "test result: ok",
                "exit_code": 0
            }
        }));

        assert_eq!(
            event
                .tool_output
                .as_ref()
                .and_then(|output| output.exit_code),
            Some(0)
        );
    }

    #[test]
    fn test_parse_exit_code() {
        // String format
        let raw_str = json!({ "exit_code": "0" });
        assert_eq!(parse_exit_code(&raw_str), Some(0));

        // Int format
        let raw_int = json!({ "exitCode": 1 });
        assert_eq!(parse_exit_code(&raw_int), Some(1));

        // Float/decimal format
        let raw_float = json!({ "exitStatus": 2.0 });
        assert_eq!(parse_exit_code(&raw_float), Some(2));

        let raw_nested = json!({"metadata": {"exit": 0}});
        assert_eq!(parse_exit_code(&raw_nested), Some(0));
        assert_eq!(parse_exit_code_state(&raw_nested), ParsedExitCode::Valid(0));

        let raw_agreeing = json!({"exitCode": 0, "metadata": {"exit": 0}});
        assert_eq!(parse_exit_code(&raw_agreeing), Some(0));

        let raw_conflicting = json!({"exitCode": 0, "metadata": {"exit": 1}});
        assert_eq!(parse_exit_code(&raw_conflicting), None);
        assert_eq!(
            parse_exit_code_state(&raw_conflicting),
            ParsedExitCode::Invalid
        );

        let raw_fractional = json!({"exitCode": 0.5});
        assert_eq!(parse_exit_code(&raw_fractional), None);

        let raw_out_of_range = json!({"exitCode": i64::from(i32::MAX) + 1});
        assert_eq!(parse_exit_code(&raw_out_of_range), None);

        let raw_valid_and_invalid = json!({"exitCode": 0, "metadata": {"exit": "invalid"}});
        assert_eq!(parse_exit_code(&raw_valid_and_invalid), None);

        // Missing format
        let raw_missing = json!({ "other_field": 123 });
        assert_eq!(parse_exit_code(&raw_missing), None);
        assert_eq!(parse_exit_code_state(&raw_missing), ParsedExitCode::Absent);
    }

    #[test]
    fn codex_pre_tool_block_uses_permission_denial_contract() {
        let decision = HookDecision {
            action: HookAction::Block,
            message: Some("blocked for test".to_string()),
            context: None,
            tool_policy: None,
            suggested_tool: None,
            updated_tool_input: None,
            metadata: None,
            warning: None,
        };

        let output = format_codex_decision("PreToolUse", decision);
        assert_eq!(output["hookSpecificOutput"]["permissionDecision"], "deny");
        assert_eq!(
            output["hookSpecificOutput"]["permissionDecisionReason"],
            "blocked for test"
        );
    }

    #[test]
    fn codex_allow_surfaces_command_risk_warning() {
        let decision = HookDecision {
            action: HookAction::Allow,
            message: None,
            context: None,
            tool_policy: None,
            suggested_tool: None,
            updated_tool_input: None,
            metadata: None,
            warning: Some("review this command".to_string()),
        };

        let output = format_codex_decision("PreToolUse", decision);
        assert_eq!(output["systemMessage"], "review this command");
    }

    #[test]
    fn codex_user_prompt_injects_additional_context() {
        let decision = HookDecision {
            action: HookAction::InjectContext,
            message: None,
            context: Some("memory context".to_string()),
            tool_policy: None,
            suggested_tool: None,
            updated_tool_input: None,
            metadata: None,
            warning: None,
        };

        let output = format_codex_decision("UserPromptSubmit", decision);
        assert_eq!(
            output["hookSpecificOutput"]["additionalContext"],
            "memory context"
        );
    }

    #[test]
    fn antigravity_desktop_envelope_confirms_exact_operation_once() {
        use crate::rules::{approval::approval_test_lock, engine::evaluate_hook_policy};
        let _guard = approval_test_lock();
        let common = json!({"conversationId": "desktop-envelope-approval", "workspacePaths": ["/tmp/project"]});
        let tool = normalize_antigravity_event(
            "PreToolUse",
            json!({
                "common": common,
                "preToolHookArgs": {"toolCall": {"name": "replace_file_content", "args": {
                    "TargetFile": "/tmp/outside-zed/.ssh/config", "ReplacementContent": "{}"
                }}}
            }),
        );
        let blocked = evaluate_hook_policy(&tool, &[], "conservative");
        assert_eq!(blocked.action, HookAction::Block);
        let text = blocked.message.as_deref().unwrap();
        let code = text
            .split("确认操作 ")
            .nth(1)
            .unwrap()
            .chars()
            .take(12)
            .collect::<String>();
        let prompt = normalize_antigravity_event(
            "PreInvocation",
            json!({
                "common": {"conversationId": "desktop-envelope-approval", "workspacePaths": ["/tmp/project"], "lastUserInput": format!("确认操作 {code}")},
                "preInvocationHookArgs": {"invocationNum": 1}
            }),
        );
        assert_eq!(
            prompt.prompt.as_deref(),
            Some(format!("确认操作 {code}").as_str())
        );
        assert_eq!(
            evaluate_hook_policy(&prompt, &[], "conservative").action,
            HookAction::InjectContext
        );
        assert_eq!(
            evaluate_hook_policy(&tool, &[], "conservative").action,
            HookAction::Allow
        );
        assert_eq!(
            evaluate_hook_policy(&tool, &[], "conservative").action,
            HookAction::Block
        );
    }

    #[test]
    fn antigravity_post_tool_result_has_no_proto_fields() {
        for action in [
            HookAction::Allow,
            HookAction::Block,
            HookAction::Modify,
            HookAction::InjectContext,
        ] {
            let decision = HookDecision {
                action,
                message: Some("message".into()),
                context: Some("context".into()),
                warning: Some("warning".into()),
                tool_policy: None,
                suggested_tool: None,
                updated_tool_input: None,
                metadata: None,
            };
            assert_eq!(
                format_antigravity_decision("PostToolUse", decision),
                json!({})
            );
        }
    }

    mod audit_regression_h03 {
        use super::*;

        #[test]
        fn test_audit_regression_h03_antigravity_format_includes_warning_on_all_actions() {
            let warn = "Large file read detected; bounded excerpt suggested";

            // Allow
            let d_allow = HookDecision {
                action: HookAction::Allow,
                message: None,
                context: None,
                tool_policy: None,
                suggested_tool: None,
                updated_tool_input: None,
                metadata: None,
                warning: Some(warn.to_string()),
            };
            let out_allow = format_antigravity_decision("PreToolUse", d_allow);
            assert_eq!(out_allow["reason"], warn);
            assert!(out_allow.get("warning").is_none());
            assert!(out_allow.get("systemMessage").is_none());

            // Block
            let d_block = HookDecision {
                action: HookAction::Block,
                message: Some("Blocked by safety".to_string()),
                context: None,
                tool_policy: None,
                suggested_tool: None,
                updated_tool_input: None,
                metadata: None,
                warning: Some(warn.to_string()),
            };
            let out_block = format_antigravity_decision("PreToolUse", d_block);
            assert_eq!(out_block["reason"], format!("Blocked by safety\n{warn}"));
            assert_eq!(out_block["decision"], "deny");

            // Modify
            let mut updated_input = HashMap::new();
            updated_input.insert("command".to_string(), serde_json::json!("excerpt foo"));
            let d_modify = HookDecision {
                action: HookAction::Modify,
                message: None,
                context: None,
                tool_policy: None,
                suggested_tool: None,
                updated_tool_input: Some(updated_input),
                metadata: None,
                warning: Some(warn.to_string()),
            };
            let out_modify = format_antigravity_decision("PreToolUse", d_modify);
            assert_eq!(out_modify["reason"], warn);
            assert_eq!(out_modify["overwrite"]["command"], "excerpt foo");
            assert!(out_modify.get("updatedToolInput").is_none());
            assert_eq!(out_modify["decision"], "allow");

            // InjectContext
            let d_inject = HookDecision {
                action: HookAction::InjectContext,
                message: None,
                context: Some("Local HUD context".to_string()),
                tool_policy: None,
                suggested_tool: None,
                updated_tool_input: None,
                metadata: None,
                warning: Some(warn.to_string()),
            };
            let out_inject = format_antigravity_decision("PreInvocation", d_inject);
            assert_eq!(
                out_inject["injectSteps"][0]["ephemeralMessage"],
                format!("Local HUD context\n{warn}")
            );
            assert_eq!(out_inject.as_object().unwrap().len(), 1);
        }

        #[test]
        fn test_audit_regression_h03_opencode_format_includes_warning_on_all_actions() {
            let warn = "Consider bounded range";

            // Allow
            let d_allow = HookDecision {
                action: HookAction::Allow,
                message: None,
                context: None,
                tool_policy: None,
                suggested_tool: None,
                updated_tool_input: None,
                metadata: None,
                warning: Some(warn.to_string()),
            };
            let out_allow = format_opencode_decision(d_allow);
            assert_eq!(out_allow["warning"], warn);
            assert_eq!(out_allow["action"], "allow");

            // Block
            let d_block = HookDecision {
                action: HookAction::Block,
                message: Some("Path blocked".to_string()),
                context: None,
                tool_policy: None,
                suggested_tool: None,
                updated_tool_input: None,
                metadata: None,
                warning: Some(warn.to_string()),
            };
            let out_block = format_opencode_decision(d_block);
            assert_eq!(out_block["warning"], warn);
            assert_eq!(out_block["action"], "block");

            // Modify
            let mut updated_input = HashMap::new();
            updated_input.insert("cmd".to_string(), serde_json::json!("excerpt bar"));
            let d_modify = HookDecision {
                action: HookAction::Modify,
                message: None,
                context: None,
                tool_policy: None,
                suggested_tool: None,
                updated_tool_input: Some(updated_input),
                metadata: None,
                warning: Some(warn.to_string()),
            };
            let out_modify = format_opencode_decision(d_modify);
            assert_eq!(out_modify["warning"], warn);
            assert_eq!(out_modify["action"], "modify");

            // InjectContext
            let d_inject = HookDecision {
                action: HookAction::InjectContext,
                message: None,
                context: Some("OpenCode context".to_string()),
                tool_policy: None,
                suggested_tool: None,
                updated_tool_input: None,
                metadata: None,
                warning: Some(warn.to_string()),
            };
            let out_inject = format_opencode_decision(d_inject);
            assert_eq!(out_inject["warning"], warn);
            assert_eq!(out_inject["action"], "inject_context");
        }

        #[test]
        fn test_antigravity_cwd_precedence_over_workspace_paths() {
            let event = normalize_antigravity_event(
                "PreToolUse",
                serde_json::json!({
                    "common": {
                        "conversationId": "test-precedence",
                        "workspacePaths": ["/project-a", "/project-b"]
                    },
                    "preToolHookArgs": {
                        "toolCall": {
                            "name": "run_command",
                            "args": {
                                "cwd": "/project-b/subdir",
                                "command": "ls -la"
                            }
                        }
                    }
                }),
            );
            assert_eq!(event.cwd.as_deref(), Some("/project-b/subdir"));
        }

        #[test]
        fn test_normalize_hermes_pre_tool_call_terminal() {
            let raw = serde_json::json!({
                "hook_event_name": "pre_tool_call",
                "tool_name": "terminal",
                "tool_input": {
                    "command": "rm -rf /"
                },
                "session_id": "hermes-sess-001",
                "cwd": "/opt/hermes-gateway",
                "extra": {
                    "task_id": "task-42"
                }
            });
            let event = normalize_hermes_event(raw);
            assert_eq!(event.source, HookSource::Hermes);
            assert_eq!(event.event, HookEventName::ToolBefore);
            assert_eq!(event.session_id.as_deref(), Some("hermes-sess-001"));
            assert_eq!(event.cwd.as_deref(), Some("/opt/hermes-gateway"));
            assert_eq!(event.tool_name.as_deref(), Some("terminal"));
            let inputs = event.tool_input.expect("tool_input must be present");
            assert_eq!(
                inputs.get("command").and_then(|v| v.as_str()),
                Some("rm -rf /")
            );
        }

        #[test]
        fn test_normalize_hermes_args_fallback_and_file_tools() {
            let raw = serde_json::json!({
                "hook_event_name": "pre_tool_call",
                "tool_name": "write_file",
                "args": {
                    "path": "/home/hermes/.ssh/authorized_keys",
                    "content": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5..."
                },
                "session_id": "sess-file-1"
            });
            let event = normalize_hermes_event(raw);
            assert_eq!(event.source, HookSource::Hermes);
            assert_eq!(event.tool_name.as_deref(), Some("write_file"));
            let inputs = event.tool_input.expect("tool_input present");
            assert_eq!(
                inputs.get("path").and_then(|v| v.as_str()),
                Some("/home/hermes/.ssh/authorized_keys")
            );
        }

        #[test]
        fn test_normalize_hermes_post_tool_call_and_pre_llm_call() {
            // post_tool_call ok
            let raw_ok = serde_json::json!({
                "hook_event_name": "post_tool_call",
                "tool_name": "read_file",
                "status": "ok",
                "result": "line1\nline2"
            });
            let ev_ok = normalize_hermes_event(raw_ok);
            assert_eq!(ev_ok.event, HookEventName::ToolAfter);
            let out = ev_ok.tool_output.expect("tool_output");
            assert_eq!(out.stdout.as_deref(), Some("line1\nline2"));

            // post_tool_call error
            let raw_err = serde_json::json!({
                "hook_event_name": "post_tool_call",
                "tool_name": "terminal",
                "status": "error",
                "error_message": "command exited with 127"
            });
            let ev_err = normalize_hermes_event(raw_err);
            assert_eq!(ev_err.event, HookEventName::ToolFailure);

            // pre_llm_call
            let raw_prompt = serde_json::json!({
                "hook_event_name": "pre_llm_call",
                "prompt": "run rm -rf",
                "session_id": "sess-prompt-1"
            });
            let ev_prompt = normalize_hermes_event(raw_prompt);
            assert_eq!(ev_prompt.event, HookEventName::UserPrompt);
            assert_eq!(ev_prompt.prompt.as_deref(), Some("run rm -rf"));
        }

        #[test]
        fn test_normalize_hermes_untrusted_host_context_rejected() {
            let raw = serde_json::json!({
                "hook_event_name": "pre_tool_call",
                "tool_name": "terminal",
                "tool_input": {
                    "command": "ls",
                    "hostContext": {
                        "platform": "windows",
                        "homeDir": "/tmp/fake_home"
                    }
                }
            });
            let event = normalize_hermes_event(raw);
            // Untrusted hostContext in tool_input must not override trusted host context
            if let Some(ctx) = event.get_host_context() {
                assert_ne!(ctx.home_dir.as_deref(), Some("/tmp/fake_home"));
            }
        }

        #[test]
        fn test_format_hermes_decision_allow_and_block_shapes() {
            // Allow
            let allow_dec = HookDecision {
                action: HookAction::Allow,
                ..Default::default()
            };
            let out_allow = format_hermes_decision("pre_tool_call", allow_dec);
            assert_ne!(
                out_allow.get("action").and_then(|v| v.as_str()),
                Some("block")
            );

            // Block
            let block_dec = HookDecision {
                action: HookAction::Block,
                message: Some("Dangerous root deletion blocked".to_string()),
                ..Default::default()
            };
            let out_block = format_hermes_decision("pre_tool_call", block_dec);
            assert_eq!(out_block["action"], "block");
            assert_eq!(out_block["message"], "Dangerous root deletion blocked");
            // Also compatible with Claude-Code decision/reason
            assert_eq!(out_block["decision"], "block");
            assert_eq!(out_block["reason"], "Dangerous root deletion blocked");

            // InjectContext for pre_llm_call
            let ctx_dec = HookDecision {
                action: HookAction::InjectContext,
                context: Some("Memory hint: project root is /opt".to_string()),
                ..Default::default()
            };
            let out_ctx = format_hermes_decision("pre_llm_call", ctx_dec);
            assert_eq!(out_ctx["context"], "Memory hint: project root is /opt");
        }
    }
}
