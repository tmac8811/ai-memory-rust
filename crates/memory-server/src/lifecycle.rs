use std::sync::OnceLock;
use std::time::Duration;

use regex::Regex;

use crate::consolidation::{
    add_global_memory, lexical_fallback_search, search_global_memories,
};
use crate::intelligence::bare_fact_text;
use crate::ollama::OllamaClient;
use crate::qdrant::QdrantClient;
use policy_core::types::{HookAction, HookDecision, UnifiedHookEvent};

const DEFAULT_PROMPT_RETRIEVAL_TIMEOUT_MS: u64 = 500;
const MIN_RECALL_SCORE: f32 = 0.55;
const MAX_RECALL_ITEMS: usize = 4;

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in text.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

pub fn extract_explicit_memory(prompt: &str) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r"(?ims)^\s*(?:(?:请)?记住|以后都这样|我的偏好是|偏好是|remember|always)\s*[：:]\s*(.+)\s*$",
        )
        .unwrap()
    });
    re.captures(prompt)
        .and_then(|caps| caps.get(1))
        .map(|value| value.as_str().trim().to_string())
        .filter(|value| !value.is_empty())
}

fn is_consolidation_command(prompt: &str) -> bool {
    let compact: String = prompt.chars().filter(|c| !c.is_whitespace()).collect();
    compact == "整理记忆"
}

fn should_skip_prompt_recall(prompt: &str) -> bool {
    let trimmed = prompt.trim();
    if trimmed.chars().count() < 4 {
        return true;
    }
    let normalized = trimmed
        .trim_end_matches(['.', '!', '?', '。', '！', '？'])
        .to_ascii_lowercase();
    matches!(
        normalized.as_str(),
        "ok" | "okay"
            | "yes"
            | "no"
            | "y"
            | "n"
            | "go"
            | "continue"
            | "thanks"
            | "thank you"
            | "好的"
            | "好"
            | "继续"
            | "开始"
            | "确认"
            | "谢谢"
            | "整理记忆"
    )
}

fn merge_injected_context(static_decision: &HookDecision, extra_context: &str) -> HookDecision {
    let trimmed = extra_context.trim();
    if trimmed.is_empty() {
        return static_decision.clone();
    }

    let mut decision = static_decision.clone();
    if decision.action == HookAction::Allow {
        decision.action = HookAction::InjectContext;
    }
    decision.context = match decision.context.take() {
        Some(existing) if !existing.trim().is_empty() => {
            Some(format!("{}\n\n{}", existing.trim_end(), trimmed))
        }
        _ => Some(trimmed.to_string()),
    };
    decision
}

fn prompt_retrieval_timeout_ms() -> u64 {
    std::env::var("PROMPT_RETRIEVAL_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|ms| *ms > 0)
        .unwrap_or(DEFAULT_PROMPT_RETRIEVAL_TIMEOUT_MS)
}

fn format_global_memory_context(matches: &[crate::qdrant::MemoryMatch]) -> Option<String> {
    let lines: Vec<String> = matches
        .iter()
        .take(MAX_RECALL_ITEMS)
        .filter_map(|m| {
            let fact = bare_fact_text(&m.text);
            let compact = if fact.is_empty() {
                m.text.trim()
            } else {
                fact.trim()
            };
            if compact.is_empty() {
                None
            } else {
                Some(format!("- {}", truncate_chars(compact, 300)))
            }
        })
        .collect();

    if lines.is_empty() {
        None
    } else {
        Some(format!("### Global Memory Context\n{}", lines.join("\n")))
    }
}

pub async fn handle_user_prompt(
    event: &UnifiedHookEvent,
    ollama_client: &OllamaClient,
    qdrant_client: &QdrantClient,
    static_decision: &HookDecision,
    output_dir: &str,
    state_path: &str,
    min_score: f32,
    semantic_dup_threshold: f32,
    memory_retrieval_candidates: usize,
) -> HookDecision {
    if static_decision.action != HookAction::Allow {
        return static_decision.clone();
    }

    let prompt = event.prompt.as_deref().unwrap_or("").trim();
    if prompt.is_empty() {
        return static_decision.clone();
    }

    if let Some(explicit) = extract_explicit_memory(prompt) {
        let msg = match add_global_memory(
            output_dir,
            state_path,
            &explicit,
            None,
            semantic_dup_threshold,
            ollama_client,
            qdrant_client,
        )
        .await
        {
            Ok(res) if res.duplicate => {
                "Memory already recorded in core/current.md.".to_string()
            }
            Ok(res) if res.added && res.degraded => format!(
                "Memory saved to core/current.md ({}).",
                res.degradation_reason
                    .unwrap_or_else(|| "vector index pending".to_string())
            ),
            Ok(res) if res.added => "Memory saved to core/current.md.".to_string(),
            Ok(_) => "Memory processed.".to_string(),
            Err(err) if err.to_ascii_lowercase().contains("secret") => {
                "Memory not stored: the requested memory looks like a secret.".to_string()
            }
            Err(err) => {
                eprintln!("[lifecycle] Failed to save explicit memory: {err}");
                return static_decision.clone();
            }
        };
        return merge_injected_context(static_decision, &msg);
    }

    if is_consolidation_command(prompt) {
        return merge_injected_context(
            static_decision,
            "Call `memory_consolidate` with `dryRun: false` to sync or consolidate `core/current.md`.",
        );
    }

    if should_skip_prompt_recall(prompt) {
        return static_decision.clone();
    }

    let effective_min_score = min_score.max(MIN_RECALL_SCORE);
    let candidates = memory_retrieval_candidates.max(8);
    let timeout_ms = prompt_retrieval_timeout_ms();

    let matches = match tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        search_global_memories(
            output_dir,
            prompt,
            MAX_RECALL_ITEMS,
            effective_min_score,
            candidates,
            ollama_client,
            qdrant_client,
        ),
    )
    .await
    {
        Ok(Ok(res)) => res.matches,
        Ok(Err(err)) => {
            eprintln!("[lifecycle] Global memory search failed: {err}");
            lexical_fallback_search(output_dir, prompt, MAX_RECALL_ITEMS)
        }
        Err(_) => {
            eprintln!(
                "[lifecycle] Prompt recall timed out after {}ms; using lexical fallback",
                timeout_ms
            );
            lexical_fallback_search(output_dir, prompt, MAX_RECALL_ITEMS)
        }
    };

    match format_global_memory_context(&matches) {
        Some(ctx) => merge_injected_context(static_decision, &ctx),
        None => static_decision.clone(),
    }
}

pub fn handle_pre_tool(_event: &UnifiedHookEvent, static_decision: &HookDecision) -> HookDecision {
    static_decision.clone()
}

pub fn handle_post_tool(_event: &UnifiedHookEvent, static_decision: &HookDecision) -> HookDecision {
    static_decision.clone()
}

pub fn handle_post_tool_failure(
    _event: &UnifiedHookEvent,
    static_decision: &HookDecision,
) -> HookDecision {
    static_decision.clone()
}

pub fn handle_stop(_event: &UnifiedHookEvent, static_decision: &HookDecision) -> HookDecision {
    static_decision.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use policy_core::types::{HookEventName, HookSource};
    use std::fs;
    use std::path::PathBuf;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ai-memory-lifecycle-{label}-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn user_prompt_event(prompt: &str) -> UnifiedHookEvent {
        UnifiedHookEvent {
            source: HookSource::Codex,
            event: HookEventName::UserPrompt,
            session_id: Some("lifecycle-test".to_string()),
            cwd: Some("/tmp".to_string()),
            prompt: Some(prompt.to_string()),
            tool_name: None,
            tool_input: None,
            tool_output: None,
            metadata: None,
        }
    }

    #[tokio::test]
    async fn short_and_control_prompts_return_allow_without_bloat() {
        let dir = temp_dir("skip-short");
        let output_dir = dir.join("out");
        let state_path = dir.join("state.json");
        fs::create_dir_all(&output_dir).unwrap();

        let offline_ollama =
            OllamaClient::new("http://127.0.0.1:1".into(), "mock".into(), Duration::from_millis(50));
        let offline_qdrant =
            QdrantClient::new("http://127.0.0.1:1".into(), "ai_memory".into(), 2, Duration::from_millis(50));

        for prompt in ["ok", "好的", "继续", "开始", "确认", "谢谢", "hi"] {
            let decision = handle_user_prompt(
                &user_prompt_event(prompt),
                &offline_ollama,
                &offline_qdrant,
                &HookDecision::default(),
                output_dir.to_str().unwrap(),
                state_path.to_str().unwrap(),
                0.35,
                0.88,
                12,
            )
            .await;
            assert_eq!(decision.action, HookAction::Allow, "prompt={prompt}");
            assert!(decision.context.is_none(), "prompt={prompt}");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn explicit_remember_saves_immediately_to_core_current_md() {
        let dir = temp_dir("explicit-save");
        let output_dir = dir.join("out");
        let state_path = dir.join("state.json");
        fs::create_dir_all(&output_dir).unwrap();

        let offline_ollama =
            OllamaClient::new("http://127.0.0.1:1".into(), "mock".into(), Duration::from_millis(50));
        let offline_qdrant =
            QdrantClient::new("http://127.0.0.1:1".into(), "ai_memory".into(), 2, Duration::from_millis(50));

        let decision = handle_user_prompt(
            &user_prompt_event("记住：本地开发优先使用 cargo test --workspace 验证"),
            &offline_ollama,
            &offline_qdrant,
            &HookDecision::default(),
            output_dir.to_str().unwrap(),
            state_path.to_str().unwrap(),
            0.35,
            0.88,
            12,
        )
        .await;

        assert_eq!(decision.action, HookAction::InjectContext);
        let ctx = decision.context.unwrap();
        assert!(ctx.contains("Memory saved to core/current.md"));

        let core = fs::read_to_string(output_dir.join("core/current.md")).unwrap();
        assert!(core.contains("本地开发优先使用 cargo test --workspace 验证"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn prompt_recall_uses_clean_global_header_via_lexical_fallback() {
        let dir = temp_dir("recall-clean");
        let output_dir = dir.join("out");
        let state_path = dir.join("state.json");
        fs::create_dir_all(output_dir.join("core")).unwrap();
        fs::write(
            output_dir.join("core/current.md"),
            "# Global Preferences\n\n## Workflow\n- Always verify Rust changes with cargo test before commit\n",
        )
        .unwrap();

        let offline_ollama =
            OllamaClient::new("http://127.0.0.1:1".into(), "mock".into(), Duration::from_millis(50));
        let offline_qdrant =
            QdrantClient::new("http://127.0.0.1:1".into(), "ai_memory".into(), 2, Duration::from_millis(50));

        let decision = handle_user_prompt(
            &user_prompt_event("How should we verify Rust changes before commit?"),
            &offline_ollama,
            &offline_qdrant,
            &HookDecision::default(),
            output_dir.to_str().unwrap(),
            state_path.to_str().unwrap(),
            0.35,
            0.88,
            12,
        )
        .await;

        assert_eq!(decision.action, HookAction::InjectContext);
        let ctx = decision.context.unwrap();
        assert!(ctx.contains("### Global Memory Context"));
        assert!(ctx.contains("cargo test before commit"));
        assert!(!ctx.contains("SESSION CHECKPOINT"));
        assert!(!ctx.contains("Quality Control Context"));
        assert!(!ctx.contains("Repository Map Context"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_prompt_hooks_pass_static_decision_without_nagging() {
        let event = user_prompt_event("hi");
        let allow = HookDecision::default();
        assert_eq!(handle_pre_tool(&event, &allow).action, HookAction::Allow);
        assert_eq!(handle_post_tool(&event, &allow).action, HookAction::Allow);
        assert_eq!(
            handle_post_tool_failure(&event, &allow).action,
            HookAction::Allow
        );
        assert_eq!(handle_stop(&event, &allow).action, HookAction::Allow);
    }
}
