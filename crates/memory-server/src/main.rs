#![allow(clippy::too_many_arguments)]
#![allow(clippy::collapsible_if)]

use axum::{
    body::{to_bytes, Body},
    extract::{Path as AxumPath, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use memory_server::{consolidation, lifecycle, ollama, qdrant, sanitize, sync};
use policy_core::{
    adapters, rules, runtime_config,
    types::{HookAction, HookDecision, HookEventName, UnifiedHookEvent},
};
use std::env;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn build_id() -> &'static str {
    option_env!("BUILD_ID")
        .or(option_env!("GIT_COMMIT"))
        .unwrap_or(concat!(env!("CARGO_PKG_VERSION"), "-container"))
}

fn parse_bool(value: Option<String>) -> bool {
    matches!(
        value.as_deref().map(str::trim),
        Some("1" | "true" | "yes" | "TRUE" | "YES")
    )
}

fn parse_number<T>(value: Option<String>, fallback: T, min: T, max: T) -> T
where
    T: std::str::FromStr + Ord + Copy,
{
    value
        .and_then(|raw| raw.trim().parse::<T>().ok())
        .map(|parsed| parsed.clamp(min, max))
        .unwrap_or(fallback)
}

fn parse_f32(value: Option<String>, fallback: f32, min: f32, max: f32) -> f32 {
    value
        .filter(|raw| !raw.trim().is_empty())
        .and_then(|raw| raw.trim().parse::<f32>().ok())
        .filter(|parsed| parsed.is_finite())
        .map(|parsed| parsed.clamp(min, max))
        .unwrap_or(fallback)
}

fn is_loopback_host(host: &str) -> bool {
    matches!(
        host.trim().to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1"
    )
}

#[derive(Clone)]
struct AppState {
    policy_profile: runtime_config::PolicyProfile,
    command_risk_mode: String,
    ollama_client: ollama::OllamaClient,
    qdrant_client: qdrant::QdrantClient,
    output_dir: String,
    sync_state_path: String,
    min_score: f32,
    memory_retrieval_candidates: usize,
    memory_semantic_dup_threshold: f32,
    api_token: String,
    risk_audit_writer: Arc<rules::risk_audit::RiskAuditWriter>,
}

type ApiResult = Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)>;

fn api_error(
    status: StatusCode,
    message: impl Into<String>,
) -> (StatusCode, Json<serde_json::Value>) {
    (status, Json(serde_json::json!({ "error": message.into() })))
}

async fn read_json_body(body: Body) -> Result<serde_json::Value, (StatusCode, Json<serde_json::Value>)> {
    let bytes = to_bytes(body, 1_000_000)
        .await
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid JSON payload"))?;
    if bytes.is_empty() {
        return Ok(serde_json::json!({}));
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid JSON payload"))
}

fn require_record_body(
    body: &serde_json::Value,
) -> Result<&serde_json::Map<String, serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    body.as_object()
        .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "request body must be a JSON object"))
}

fn require_string<'a>(
    body: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<&'a str, (StatusCode, Json<serde_json::Value>)> {
    let raw = body
        .get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, format!("{key} is required")))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(api_error(StatusCode::BAD_REQUEST, format!("{key} must not be empty")));
    }
    Ok(trimmed)
}

fn optional_string(
    body: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<String>, (StatusCode, Json<serde_json::Value>)> {
    match body.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => value
            .as_str()
            .map(|s| {
                let t = s.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_string())
                }
            })
            .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, format!("{key} must be a string"))),
    }
}

fn optional_boolean(
    body: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    fallback: bool,
) -> Result<bool, (StatusCode, Json<serde_json::Value>)> {
    match body.get(key) {
        None | Some(serde_json::Value::Null) => Ok(fallback),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, format!("{key} must be a boolean"))),
    }
}

fn clamp_limit(value: Option<&serde_json::Value>) -> usize {
    match value {
        Some(serde_json::Value::Number(number)) => number
            .as_f64()
            .filter(|value| value.is_finite())
            .map(|value| value.trunc().clamp(1.0, 8.0) as usize)
            .unwrap_or(5),
        Some(serde_json::Value::String(value)) => value
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|value| value.is_finite())
            .map(|value| value.trunc().clamp(1.0, 8.0) as usize)
            .unwrap_or(5),
        _ => 5,
    }
}

async fn healthz(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "ok": true,
        "build_id": build_id(),
        "command_risk_mode": state.command_risk_mode,
        "policy_profile": state.policy_profile.as_str(),
        "version": env!("CARGO_PKG_VERSION")
    }))
}

fn check_auth(headers: &HeaderMap, expected_token: &str) -> bool {
    if expected_token.trim().is_empty() {
        return true;
    }
    if let Some(auth_val) = headers.get("authorization").and_then(|h| h.to_str().ok()) {
        if let Some(bearer) = auth_val.strip_prefix("Bearer ") {
            if runtime_config::constant_time_eq(bearer.trim(), expected_token) {
                return true;
            }
        }
    }
    if let Some(key_val) = headers.get("x-memory-api-key").and_then(|h| h.to_str().ok()) {
        if runtime_config::constant_time_eq(key_val.trim(), expected_token) {
            return true;
        }
    }
    false
}

pub fn extract_host_context(headers: &HeaderMap) -> rules::path_context::HostContext {
    let platform = headers
        .get("x-agent-hookd-host-platform")
        .and_then(|v| v.to_str().ok())
        .map(rules::path_context::HostPlatform::from_str)
        .unwrap_or(rules::path_context::HostPlatform::UnixUnknown);

    let home_dir = headers
        .get("x-agent-hookd-host-home")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    rules::path_context::HostContext::new(platform, home_dir)
}

pub fn attach_host_context(event: &mut UnifiedHookEvent, headers: &HeaderMap) {
    let ctx = extract_host_context(headers);
    event.set_host_context(ctx);
}

fn apply_route_event_identity(event: &mut UnifiedHookEvent, event_name: &str) {
    event.event = match event_name {
        "UserPromptSubmit" | "PreInvocation" => HookEventName::UserPrompt,
        "SessionStart" => HookEventName::SessionStart,
        "PostToolUse" | "PostInvocation" => HookEventName::ToolAfter,
        "PostToolUseFailure" => HookEventName::ToolFailure,
        "Stop" | "SubagentStop" => HookEventName::CompletionCheck,
        _ => HookEventName::ToolBefore,
    };
    event
        .metadata
        .get_or_insert_with(Default::default)
        .insert("hookEventName".to_string(), serde_json::json!(event_name));
}

fn log_decision_event(event: &UnifiedHookEvent, decision: &HookDecision) {
    let reason = decision
        .metadata
        .as_ref()
        .and_then(|m| m.get("agentHookdReason"))
        .and_then(|v| v.as_str())
        .unwrap_or("none");
    let warning = decision.warning.as_deref().unwrap_or("");
    eprintln!(
        "[agent_hookd] source={} event={:?} action={:?} reason={} tool={}{}",
        event.source.as_str(),
        event.event,
        decision.action,
        reason,
        event.tool_name.as_deref().unwrap_or("none"),
        if warning.is_empty() {
            String::new()
        } else {
            format!(" warning={}", warning)
        }
    );
}

async fn execute_hook_pipeline(
    state: &AppState,
    headers: &HeaderMap,
    mut event: UnifiedHookEvent,
) -> HookDecision {
    attach_host_context(&mut event, headers);
    let static_decision = rules::engine::evaluate_hook_policy_with_profile(
        &event,
        &[],
        &state.command_risk_mode,
        state.policy_profile,
        Some(&state.risk_audit_writer),
    );

    let decision = match event.event {
        HookEventName::UserPrompt => {
            lifecycle::handle_user_prompt(
                &event,
                &state.ollama_client,
                &state.qdrant_client,
                &static_decision,
                &state.output_dir,
                &state.sync_state_path,
                state.min_score,
                state.memory_semantic_dup_threshold,
                state.memory_retrieval_candidates,
            )
            .await
        }
        HookEventName::ToolBefore => lifecycle::handle_pre_tool(&event, &static_decision),
        HookEventName::ToolAfter => lifecycle::handle_post_tool(&event, &static_decision),
        HookEventName::ToolFailure => {
            lifecycle::handle_post_tool_failure(&event, &static_decision)
        }
        HookEventName::CompletionCheck | HookEventName::SessionStart => {
            lifecycle::handle_stop(&event, &static_decision)
        }
    };

    if decision.action != HookAction::Allow || decision.warning.is_some() {
        log_decision_event(&event, &decision);
    }
    decision
}

fn route_to_codex_event(route: &str) -> &str {
    match route {
        "user-prompt" | "UserPromptSubmit" => "UserPromptSubmit",
        "post-tool" | "PostToolUse" => "PostToolUse",
        "subagent-stop" | "SubagentStop" => "SubagentStop",
        "stop" | "Stop" => "Stop",
        _ => "PreToolUse",
    }
}

async fn handle_codex(
    headers: HeaderMap,
    AxumPath(event_route): AxumPath<String>,
    State(state): State<Arc<AppState>>,
    Json(payload): Json<serde_json::Value>,
) -> ApiResult {
    if !check_auth(&headers, &state.api_token) {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    let event_name = route_to_codex_event(&event_route);
    let mut normalized = adapters::normalize_codex_event(payload);
    apply_route_event_identity(&mut normalized, event_name);
    let decision = execute_hook_pipeline(&state, &headers, normalized).await;
    Ok(Json(adapters::format_codex_decision(event_name, decision)))
}

fn route_to_antigravity_event(route: &str) -> &str {
    match route {
        "pre-invocation" | "PreInvocation" => "PreInvocation",
        "post-tool" | "PostToolUse" => "PostToolUse",
        "post-invocation" | "PostInvocation" => "PostInvocation",
        "stop" | "Stop" => "Stop",
        _ => "PreToolUse",
    }
}

async fn handle_antigravity(
    headers: HeaderMap,
    AxumPath(event_route): AxumPath<String>,
    State(state): State<Arc<AppState>>,
    Json(payload): Json<serde_json::Value>,
) -> ApiResult {
    if !check_auth(&headers, &state.api_token) {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    let event_name = route_to_antigravity_event(&event_route);
    let mut normalized = adapters::normalize_antigravity_event(event_name, payload);
    apply_route_event_identity(&mut normalized, event_name);
    let decision = execute_hook_pipeline(&state, &headers, normalized).await;
    Ok(Json(adapters::format_antigravity_decision(
        event_name, decision,
    )))
}

async fn handle_opencode_route(
    headers: &HeaderMap,
    state: &AppState,
    payload: serde_json::Value,
    forced_event: HookEventName,
) -> ApiResult {
    if !check_auth(headers, &state.api_token) {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    let mut normalized = adapters::normalize_opencode_event(payload);
    normalized.event = forced_event;
    let decision = execute_hook_pipeline(state, headers, normalized).await;
    Ok(Json(adapters::format_opencode_decision(decision)))
}

async fn handle_opencode_user_prompt(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Json(payload): Json<serde_json::Value>,
) -> ApiResult {
    handle_opencode_route(&headers, &state, payload, HookEventName::UserPrompt).await
}

async fn handle_opencode_before(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Json(payload): Json<serde_json::Value>,
) -> ApiResult {
    handle_opencode_route(&headers, &state, payload, HookEventName::ToolBefore).await
}

async fn handle_opencode_after(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Json(payload): Json<serde_json::Value>,
) -> ApiResult {
    handle_opencode_route(&headers, &state, payload, HookEventName::ToolAfter).await
}

// ---------------- MEMORY-API ENDPOINTS ----------------

async fn handle_search(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    body: Body,
) -> ApiResult {
    if !check_auth(&headers, &state.api_token) {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    }

    let body = read_json_body(body).await?;
    let body = require_record_body(&body)?;
    let query = require_string(body, "query")?;
    let limit = clamp_limit(body.get("limit"));

    match consolidation::search_global_memories(
        &state.output_dir,
        query,
        limit,
        state.min_score,
        state.memory_retrieval_candidates.max(limit),
        &state.ollama_client,
        &state.qdrant_client,
    )
    .await
    {
        Ok(res) => serde_json::to_value(res)
            .map(Json)
            .map_err(|e| api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
        Err(err) => Err(api_error(StatusCode::INTERNAL_SERVER_ERROR, err)),
    }
}

async fn handle_add(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    body: Body,
) -> ApiResult {
    if !check_auth(&headers, &state.api_token) {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    }

    let body = read_json_body(body).await?;
    let body = require_record_body(&body)?;
    let text = require_string(body, "text")?;
    let section = optional_string(body, "section")?;

    if sanitize::contains_likely_secret(text) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "refusing to store likely secret",
        ));
    }

    match consolidation::add_global_memory(
        &state.output_dir,
        &state.sync_state_path,
        text,
        section.as_deref(),
        state.memory_semantic_dup_threshold,
        &state.ollama_client,
        &state.qdrant_client,
    )
    .await
    {
        Ok(res) => serde_json::to_value(res)
            .map(Json)
            .map_err(|e| api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
        Err(err) if err.to_ascii_lowercase().contains("secret") => {
            Err(api_error(StatusCode::BAD_REQUEST, err))
        }
        Err(err) => Err(api_error(StatusCode::INTERNAL_SERVER_ERROR, err)),
    }
}

async fn handle_consolidate(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    body: Body,
) -> ApiResult {
    if !check_auth(&headers, &state.api_token) {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    }

    let body = read_json_body(body).await?;
    let body = require_record_body(&body)?;
    let dry_run = optional_boolean(body, "dryRun", true)?;

    match consolidation::consolidate_global_memory(
        &state.output_dir,
        &state.sync_state_path,
        dry_run,
        &state.ollama_client,
        &state.qdrant_client,
    )
    .await
    {
        Ok(res) => serde_json::to_value(res)
            .map(Json)
            .map_err(|e| api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
        Err(err) => Err(api_error(StatusCode::INTERNAL_SERVER_ERROR, err)),
    }
}

fn health_response_is_ok(response: &[u8]) -> bool {
    response.starts_with(b"HTTP/1.1 200 ") || response.starts_with(b"HTTP/1.0 200 ")
}

fn run_healthcheck(port: u16) -> Result<(), String> {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let timeout = Duration::from_secs(2);
    let mut stream = TcpStream::connect_timeout(&address, timeout)
        .map_err(|error| format!("connect failed: {error}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|error| format!("read timeout failed: {error}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|error| format!("write timeout failed: {error}"))?;
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .map_err(|error| format!("request failed: {error}"))?;

    let mut response = [0u8; 64];
    let read = stream
        .read(&mut response)
        .map_err(|error| format!("response failed: {error}"))?;
    if health_response_is_ok(&response[..read]) {
        Ok(())
    } else {
        Err("health endpoint did not return HTTP 200".to_string())
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

fn build_app(shared_state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/health", get(healthz))
        .route("/codex/:event", post(handle_codex))
        .route("/antigravity/:event", post(handle_antigravity))
        .route("/opencode/user-prompt", post(handle_opencode_user_prompt))
        .route("/opencode/tool-before", post(handle_opencode_before))
        .route("/opencode/tool-after", post(handle_opencode_after))
        .route("/search", post(handle_search))
        .route("/memory/add", post(handle_add))
        .route("/memory/consolidate", post(handle_consolidate))
        .layer(axum::extract::DefaultBodyLimit::max(1_000_000))
        .with_state(shared_state)
}

#[tokio::main]
async fn main() {
    if env::args().any(|arg| arg == "--version" || arg == "-V") {
        println!("memory-server {}", build_id());
        return;
    }

    runtime_config::load_dotenv_from(Path::new(".env"));

    let host = env::var("AGENT_HOOKD_HOST")
        .or_else(|_| env::var("HOST"))
        .unwrap_or_else(|_| "127.0.0.1".to_string());
    let port = env::var("AGENT_HOOKD_PORT")
        .ok()
        .or_else(|| env::var("PORT").ok())
        .and_then(|raw| raw.parse::<u16>().ok())
        .unwrap_or(37241);

    if env::args()
        .nth(1)
        .is_some_and(|arg| arg == "--healthcheck" || arg == "healthcheck")
    {
        if let Err(message) = run_healthcheck(port) {
            eprintln!("memory-server healthcheck failed: {message}");
            std::process::exit(1);
        }
        return;
    }

    let api_token = env::var("MEMORY_API_TOKEN")
        .or_else(|_| env::var("AGENT_HOOKD_API_TOKEN"))
        .unwrap_or_default()
        .trim()
        .to_string();

    if !is_loopback_host(&host)
        && api_token.is_empty()
        && !parse_bool(env::var("ALLOW_INSECURE_LOCAL_NO_AUTH").ok())
    {
        eprintln!(
            "[server] Refusing to bind non-loopback host '{host}' without MEMORY_API_TOKEN (set ALLOW_INSECURE_LOCAL_NO_AUTH=true to override)."
        );
        std::process::exit(1);
    }

    let policy_profile = runtime_config::policy_profile(runtime_config::PolicyProfile::LocalMinimal);
    let command_risk_mode = runtime_config::command_risk_mode();

    let ollama_base_url =
        env::var("OLLAMA_BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:11434".to_string());
    let qdrant_url = env::var("QDRANT_URL").unwrap_or_else(|_| "http://127.0.0.1:6333".to_string());
    let embed_model = env::var("EMBED_MODEL").unwrap_or_else(|_| "bge-m3".to_string());
    let collection = env::var("COLLECTION").unwrap_or_else(|_| "ai_memory".to_string());
    let vector_size = parse_number(env::var("VECTOR_SIZE").ok(), 1024usize, 1, 100_000);

    let output_dir = env::var("SYNC_OUTPUT_DIR").unwrap_or_else(|_| "/memory-sync/out".to_string());
    let sync_state_path =
        env::var("SYNC_STATE_PATH").unwrap_or_else(|_| "/memory-sync/state.json".to_string());

    let min_score = parse_f32(env::var("MEMORY_MIN_SCORE").ok(), 0.45, 0.0, 1.0);
    let memory_retrieval_candidates =
        parse_number(env::var("MEMORY_RETRIEVAL_CANDIDATES").ok(), 12usize, 4, 32);
    let memory_semantic_dup_threshold = parse_f32(
        env::var("MEMORY_SEMANTIC_DUPLICATE_THRESHOLD").ok(),
        0.88,
        0.5,
        0.99,
    );

    let ollama_client =
        ollama::OllamaClient::new(ollama_base_url, embed_model, Duration::from_secs(30));
    let qdrant_client =
        qdrant::QdrantClient::new(qdrant_url, collection, vector_size, Duration::from_secs(15));

    if parse_bool(env::var("SYNC_ENABLED").ok()) {
        let interval_ms = parse_number(env::var("SYNC_INTERVAL_MS").ok(), 60_000u64, 10_000, 3_600_000);
        let sync_config = sync::SyncConfig {
            state_path: sync_state_path.clone(),
            output_dir: output_dir.clone(),
            interval_ms,
        };
        sync::start_sync_loop(sync_config, ollama_client.clone(), qdrant_client.clone()).await;
    }

    let shared_state = Arc::new(AppState {
        policy_profile,
        command_risk_mode: command_risk_mode.clone(),
        ollama_client,
        qdrant_client,
        output_dir,
        sync_state_path,
        min_score,
        memory_retrieval_candidates,
        memory_semantic_dup_threshold,
        api_token,
        risk_audit_writer: Arc::new(rules::risk_audit::RiskAuditWriter::from_env()),
    });

    let app = build_app(shared_state);
    let addr = format!("{}:{}", host, port);
    println!(
        "memory-server listening on http://{} [build_id={}, profile={}, command_risk_mode={}]",
        addr,
        build_id(),
        policy_profile.as_str(),
        command_risk_mode
    );

    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .unwrap_or_else(|e| panic!("failed to bind {addr}: {e}"));
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "memory-server-main-{label}-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_state(
        dir: &Path,
        profile: runtime_config::PolicyProfile,
        mode: &str,
        token: &str,
    ) -> Arc<AppState> {
        let out_dir = dir.join("out");
        std::fs::create_dir_all(&out_dir).unwrap();
        Arc::new(AppState {
            policy_profile: profile,
            command_risk_mode: mode.to_string(),
            ollama_client: ollama::OllamaClient::new(
                "http://127.0.0.1:1".into(),
                "mock".into(),
                Duration::from_millis(50),
            ),
            qdrant_client: qdrant::QdrantClient::new(
                "http://127.0.0.1:1".into(),
                "ai_memory".into(),
                2,
                Duration::from_millis(50),
            ),
            output_dir: out_dir.to_string_lossy().to_string(),
            sync_state_path: dir.join("state.json").to_string_lossy().to_string(),
            min_score: 0.45,
            memory_retrieval_candidates: 12,
            memory_semantic_dup_threshold: 0.88,
            api_token: token.to_string(),
            risk_audit_writer: Arc::new(rules::risk_audit::RiskAuditWriter::disabled()),
        })
    }

    async fn post_json(
        app: &Router,
        uri: &str,
        token: Option<&str>,
        payload: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = app.clone();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let client = reqwest::Client::new();
        let mut req = client
            .post(format!("http://{addr}{uri}"))
            .json(&payload);
        if let Some(tok) = token {
            req = req.header("authorization", format!("Bearer {tok}"));
        }
        let resp = req.send().await.unwrap();
        let status = StatusCode::from_u16(resp.status().as_u16()).unwrap();
        let text = resp.text().await.unwrap_or_default();
        handle.abort();
        let json = if text.is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_str(&text).unwrap_or(serde_json::json!({}))
        };
        (status, json)
    }

    #[tokio::test]
    async fn auth_checks_bearer_and_api_key_headers() {
        let dir = temp_dir("auth");
        let app = build_app(test_state(
            &dir,
            runtime_config::PolicyProfile::LocalMinimal,
            "conservative",
            "secret-tok",
        ));

        let (status, _) = post_json(&app, "/search", None, serde_json::json!({"query":"test"})).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status_bad, _) = post_json(
            &app,
            "/search",
            Some("wrong"),
            serde_json::json!({"query":"test"}),
        )
        .await;
        assert_eq!(status_bad, StatusCode::UNAUTHORIZED);

        let (status_ok, body) = post_json(
            &app,
            "/search",
            Some("secret-tok"),
            serde_json::json!({"query":"test"}),
        )
        .await;
        assert_eq!(status_ok, StatusCode::OK);
        assert_eq!(body["degraded"], true);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn legacy_routes_are_removed_and_return_404() {
        let dir = temp_dir("dead-routes");
        let app = build_app(test_state(
            &dir,
            runtime_config::PolicyProfile::LocalMinimal,
            "conservative",
            "",
        ));

        for uri in [
            "/claude/pre-tool",
            "/gemini/before-tool",
            "/desktop/before-send",
            "/events",
            "/ingest/remember",
        ] {
            let (status, _) = post_json(&app, uri, None, serde_json::json!({})).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "uri={uri}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn local_minimal_blocks_catastrophe_allows_normal_dev_and_respects_off() {
        let dir = temp_dir("local-minimal");
        let app = build_app(test_state(
            &dir,
            runtime_config::PolicyProfile::LocalMinimal,
            "conservative",
            "",
        ));

        // Blocks catastrophic rm -rf /
        let (status, body) = post_json(
            &app,
            "/codex/pre-tool",
            None,
            serde_json::json!({
                "session_id": "s1",
                "cwd": "/tmp",
                "tool_name": "Bash",
                "tool_input": {"command": "rm -rf /"}
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["hookSpecificOutput"]["permissionDecision"], "deny");

        // Allows cat ~/.ssh/config and .env in LocalMinimal
        for cmd in ["cat ~/.ssh/config", "cat .env", "git reset --hard HEAD~1"] {
            let (st, res) = post_json(
                &app,
                "/codex/pre-tool",
                None,
                serde_json::json!({
                    "session_id": "s1",
                    "cwd": "/tmp",
                    "tool_name": "Bash",
                    "tool_input": {"command": cmd}
                }),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "cmd={cmd}");
            assert_eq!(res, serde_json::json!({}), "LocalMinimal should allow {cmd}");
        }

        // OpenCode pre-tool allow returns {action: "allow"}
        let (st_oc, res_oc) = post_json(
            &app,
            "/opencode/tool-before",
            None,
            serde_json::json!({
                "source": "opencode",
                "event": "tool_before",
                "sessionID": "s1",
                "tool": "bash",
                "args": {"command": "cat .env"},
                "cwd": "/tmp"
            }),
        )
        .await;
        assert_eq!(st_oc, StatusCode::OK);
        assert_eq!(res_oc["action"], "allow");

        // mode=off disables even rm -rf /
        let app_off = build_app(test_state(
            &dir,
            runtime_config::PolicyProfile::LocalMinimal,
            "off",
            "",
        ));
        let (st_off, res_off) = post_json(
            &app_off,
            "/codex/pre-tool",
            None,
            serde_json::json!({
                "session_id": "s1",
                "cwd": "/tmp",
                "tool_name": "Bash",
                "tool_input": {"command": "rm -rf /"}
            }),
        )
        .await;
        assert_eq!(st_off, StatusCode::OK);
        assert_eq!(res_off, serde_json::json!({}));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn memory_add_and_search_work_offline_and_tolerate_legacy_project() {
        let dir = temp_dir("memory-api");
        let app = build_app(test_state(
            &dir,
            runtime_config::PolicyProfile::LocalMinimal,
            "conservative",
            "",
        ));

        let (status, added) = post_json(
            &app,
            "/memory/add",
            None,
            serde_json::json!({
                "text": "Prefer concise Rust tests before commit",
                "project": "ignored-legacy"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(added["ok"], true);
        assert_eq!(added["added"], true);

        let (status_s, searched) = post_json(
            &app,
            "/search",
            None,
            serde_json::json!({"query": "concise Rust tests", "limit": 4}),
        )
        .await;
        assert_eq!(status_s, StatusCode::OK);
        assert_eq!(searched["degraded"], true);
        assert!(!searched["matches"].as_array().unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_context_headers_propagate() {
        let mut headers = HeaderMap::new();
        headers.insert("x-agent-hookd-host-platform", "darwin".parse().unwrap());
        headers.insert("x-agent-hookd-host-home", "/Users/developer".parse().unwrap());

        let ctx = extract_host_context(&headers);
        assert_eq!(ctx.platform, rules::path_context::HostPlatform::Darwin);
        assert_eq!(ctx.home_dir.as_deref(), Some("/Users/developer"));
    }
}
