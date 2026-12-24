use crate::rules::path_safety::{is_tool_file_path_key, normalize_path_for_approval};
use crate::types::{HookSource, UnifiedHookEvent};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const APPROVAL_TTL_MS: u64 = 5 * 60 * 1000;
const APPROVAL_STORE_CAPACITY: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
enum ApprovalStatus {
    Pending,
    Granted,
}

#[derive(Debug, Clone)]
struct ApprovalRecord {
    code: String,
    expires_at_ms: u64,
    status: ApprovalStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct ApprovalKey {
    source_session: String,
    fingerprint: String,
}

type ApprovalStore = HashMap<ApprovalKey, ApprovalRecord>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmationResult {
    NotAConfirmation,
    Granted,
    Rejected,
}

static APPROVAL_STORE: OnceLock<Mutex<ApprovalStore>> = OnceLock::new();

fn approval_store() -> &'static Mutex<ApprovalStore> {
    APPROVAL_STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn recover_approval_lock(store: &Mutex<ApprovalStore>) -> MutexGuard<'_, ApprovalStore> {
    match store.lock() {
        Ok(store) => store,
        Err(poisoned) => {
            let mut store = poisoned.into_inner();
            store.clear();
            store
        }
    }
}

fn lock_approval_store() -> MutexGuard<'static, ApprovalStore> {
    recover_approval_lock(approval_store())
}

fn purge_expired(store: &mut ApprovalStore, now: u64) {
    store.retain(|_, record| record.expires_at_ms > now);
}

fn evict_for_insert(store: &mut ApprovalStore, key: &ApprovalKey) {
    if store.contains_key(key) || store.len() < APPROVAL_STORE_CAPACITY {
        return;
    }
    if let Some(evicted_key) = store
        .iter()
        .min_by(|(left_key, left), (right_key, right)| {
            left.expires_at_ms
                .cmp(&right.expires_at_ms)
                .then_with(|| left_key.cmp(right_key))
        })
        .map(|(key, _)| key.clone())
    {
        store.remove(&evicted_key);
    }
}

#[cfg(test)]
static TEST_CLOCK_OFFSET_MS: OnceLock<Mutex<u64>> = OnceLock::new();

#[cfg(test)]
pub(crate) static APPROVAL_TEST_MUTEX: Mutex<()> = Mutex::new(());

#[cfg(test)]
pub(crate) fn approval_test_lock() -> MutexGuard<'static, ()> {
    APPROVAL_TEST_MUTEX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn now_ms() -> u64 {
    let current = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or_default();
    #[cfg(test)]
    {
        return current.saturating_add(
            *TEST_CLOCK_OFFSET_MS
                .get_or_init(|| Mutex::new(0))
                .lock()
                .unwrap(),
        );
    }
    #[cfg(not(test))]
    current
}

fn source_session_key(event: &UnifiedHookEvent) -> Option<String> {
    let session_id = event.session_id.as_deref()?;
    if session_id.trim().is_empty() {
        return None;
    }
    Some(format!("{:?}\0{session_id}", event.source))
}

#[allow(dead_code)]
pub fn has_approval_identity(event: &UnifiedHookEvent) -> bool {
    source_session_key(event).is_some()
}

fn normalized_paths(paths: &[String]) -> Vec<String> {
    let mut paths = paths
        .iter()
        .map(|path| normalize_path_for_approval(path))
        .collect::<Vec<_>>();
    paths.sort();
    paths.dedup();
    paths
}

fn canonical_json(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Array(values) => {
            serde_json::Value::Array(values.iter().map(canonical_json).collect())
        }
        serde_json::Value::Object(values) => {
            let sorted = values
                .iter()
                .map(|(key, value)| (key.clone(), canonical_json(value)))
                .collect::<BTreeMap<_, _>>();
            serde_json::to_value(sorted).expect("canonical JSON object must serialize")
        }
        _ => value.clone(),
    }
}

fn normalized_tool_input(event: &UnifiedHookEvent) -> serde_json::Value {
    let Some(input) = event.tool_input.as_ref() else {
        return serde_json::Value::Null;
    };
    let normalized = input
        .iter()
        .filter(|(key, _)| {
            !(matches!(event.source, crate::types::HookSource::Antigravity)
                && event
                    .tool_name
                    .as_deref()
                    .is_some_and(|name| name.trim().eq_ignore_ascii_case("view_file"))
                && key.as_str() == "toolAction")
        })
        .map(|(key, value)| {
            let value = if is_tool_file_path_key(key) {
                value
                    .as_str()
                    .map(normalize_path_for_approval)
                    .map(serde_json::Value::String)
                    .unwrap_or_else(|| canonical_json(value))
            } else {
                canonical_json(value)
            };
            (key.clone(), value)
        })
        .collect::<BTreeMap<_, _>>();
    serde_json::to_value(normalized).expect("normalized tool input must serialize")
}

pub(crate) fn fingerprint(event: &UnifiedHookEvent, paths: &[String]) -> String {
    let tool_input = normalized_tool_input(event).to_string();
    let mut hasher = Sha256::new();
    hasher.update(format!("{:?}", event.source));
    hasher.update(b"\0");
    hasher.update(event.session_id.as_deref().unwrap_or_default());
    hasher.update(b"\0");
    hasher.update(
        event
            .tool_name
            .as_deref()
            .unwrap_or_default()
            .trim()
            .to_lowercase(),
    );
    hasher.update(b"\0");
    hasher.update(tool_input);
    hasher.update(b"\0");
    hasher.update(normalize_path_for_approval(
        event.cwd.as_deref().unwrap_or_default(),
    ));
    hasher.update(b"\0");
    for path in normalized_paths(paths) {
        hasher.update(path);
        hasher.update(b"\0");
    }
    hex::encode(hasher.finalize())
}

fn approval_code(fingerprint: &str, created_at_ms: u64) -> String {
    // A consumed request may be retried within the same millisecond. Never
    // regenerate its confirmation code for the new one-use authorization.
    static CODE_SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let mut hasher = Sha256::new();
    hasher.update(fingerprint);
    hasher.update(created_at_ms.to_le_bytes());
    hasher.update(CODE_SEQUENCE.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    let mut code = hex::encode(hasher.finalize())[..12].to_string();
    if !code.bytes().any(|byte| matches!(byte, b'a'..=b'f')) {
        code.replace_range(0..1, "a");
    }
    code
}

pub fn confirmation_code(prompt: Option<&str>) -> Option<&str> {
    let prompt = prompt?.trim();
    let prompt = if let Some(fenced) = prompt
        .strip_prefix("```")
        .and_then(|text| text.strip_suffix("```"))
    {
        let (language, content) = fenced.split_once('\n')?;
        if !language
            .trim()
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+'))
        {
            return None;
        }
        content.trim()
    } else if let Some(inline) = prompt
        .strip_prefix('`')
        .and_then(|text| text.strip_suffix('`'))
    {
        inline.trim()
    } else {
        prompt
    };
    let code = prompt.strip_prefix("确认操作 ")?;
    (code.len() == 12
        && code
            .bytes()
            .all(|character| character.is_ascii_digit() || matches!(character, b'a'..=b'f')))
    .then_some(code)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestApprovalOutcome {
    Requested { code: String, expires_at_ms: u64 },
    MissingSession,
}

pub fn try_request_approval(event: &UnifiedHookEvent, paths: &[String]) -> RequestApprovalOutcome {
    let Some(source_session) = source_session_key(event) else {
        return RequestApprovalOutcome::MissingSession;
    };
    let created_at_ms = now_ms();
    let key = ApprovalKey {
        source_session,
        fingerprint: fingerprint(event, paths),
    };
    let mut store = lock_approval_store();
    purge_expired(&mut store, created_at_ms);
    if let Some(record) = store.get(&key) {
        // Preserve pending codes and their original deadlines, and never
        // overwrite an identical grant while another evaluation consumes it.
        return RequestApprovalOutcome::Requested {
            code: record.code.clone(),
            expires_at_ms: record.expires_at_ms,
        };
    }
    let code = approval_code(&key.fingerprint, created_at_ms);
    let expires_at_ms = created_at_ms.saturating_add(APPROVAL_TTL_MS);
    let record = ApprovalRecord {
        code: code.clone(),
        expires_at_ms,
        status: ApprovalStatus::Pending,
    };
    evict_for_insert(&mut store, &key);
    store.insert(key, record);
    RequestApprovalOutcome::Requested {
        code,
        expires_at_ms,
    }
}

#[allow(dead_code)]
pub fn request_approval(event: &UnifiedHookEvent, paths: &[String]) -> Option<String> {
    match try_request_approval(event, paths) {
        RequestApprovalOutcome::Requested { code, .. } => Some(code),
        _ => None,
    }
}

pub fn confirm_from_prompt(event: &UnifiedHookEvent) -> ConfirmationResult {
    // Hermes pre_llm_call cannot be trusted as an approval channel because subagents,
    // automated iterations, and synthetic turns also fire pre_llm_call.
    // Hermes approval MUST go through the dedicated /approve endpoint.
    if event.source == HookSource::Hermes {
        return ConfirmationResult::NotAConfirmation;
    }
    let Some(code) = confirmation_code(event.prompt.as_deref()) else {
        return ConfirmationResult::NotAConfirmation;
    };
    let Some(source_session) = source_session_key(event) else {
        return ConfirmationResult::Rejected;
    };

    let now = now_ms();
    let mut store = lock_approval_store();
    purge_expired(&mut store, now);
    let Some((_, record)) = store
        .iter_mut()
        .find(|(key, record)| key.source_session == source_session && record.code == code)
    else {
        return ConfirmationResult::Rejected;
    };
    if record.status == ApprovalStatus::Pending && record.code == code {
        record.status = ApprovalStatus::Granted;
        ConfirmationResult::Granted
    } else {
        ConfirmationResult::Rejected
    }
}

#[allow(dead_code)]
pub fn confirm_by_session_code(
    source: HookSource,
    session_id: &str,
    code: &str,
) -> ConfirmationResult {
    let session_id = session_id.trim();
    if session_id.is_empty() {
        return ConfirmationResult::Rejected;
    }
    let code = code.trim();
    if code.len() != 12
        || !code
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
    {
        return ConfirmationResult::Rejected;
    }
    let source_session = format!("{:?}\0{session_id}", source);
    let now = now_ms();
    let mut store = lock_approval_store();
    purge_expired(&mut store, now);
    let Some((_, record)) = store
        .iter_mut()
        .find(|(key, record)| key.source_session == source_session && record.code == code)
    else {
        return ConfirmationResult::Rejected;
    };
    if record.status == ApprovalStatus::Pending && record.code == code {
        record.status = ApprovalStatus::Granted;
        ConfirmationResult::Granted
    } else {
        ConfirmationResult::Rejected
    }
}

pub fn has_granted_approval(event: &UnifiedHookEvent, paths: &[String]) -> bool {
    let Some(source_session) = source_session_key(event) else {
        return false;
    };
    let key = ApprovalKey {
        source_session,
        fingerprint: fingerprint(event, paths),
    };
    let now = now_ms();
    let mut store = lock_approval_store();
    purge_expired(&mut store, now);
    let Some(record) = store.get(&key) else {
        return false;
    };
    record.status == ApprovalStatus::Granted
}

pub fn consume_approval(event: &UnifiedHookEvent, paths: &[String]) -> bool {
    let Some(source_session) = source_session_key(event) else {
        return false;
    };
    let key = ApprovalKey {
        source_session,
        fingerprint: fingerprint(event, paths),
    };
    let now = now_ms();
    let mut store = lock_approval_store();
    purge_expired(&mut store, now);
    let Some(record) = store.get(&key) else {
        return false;
    };
    let granted = record.status == ApprovalStatus::Granted;
    if granted {
        store.remove(&key);
    }
    granted
}

#[cfg(test)]
fn clear_approval_store() {
    lock_approval_store().clear();
    clear_test_clock();
}

#[cfg(test)]
fn advance_now_for_test(offset_ms: u64) {
    *TEST_CLOCK_OFFSET_MS
        .get_or_init(|| Mutex::new(0))
        .lock()
        .unwrap() = offset_ms;
}

#[cfg(test)]
fn clear_test_clock() {
    *TEST_CLOCK_OFFSET_MS
        .get_or_init(|| Mutex::new(0))
        .lock()
        .unwrap() = 0;
}

#[cfg(test)]
fn approval_store_len() -> usize {
    lock_approval_store().len()
}

#[cfg(test)]
fn approval_store_contains_session(session_id: &str) -> bool {
    lock_approval_store()
        .keys()
        .any(|key| key.source_session.ends_with(&format!("\0{session_id}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::{normalize_codex_event, normalize_opencode_event};
    use crate::types::{HookEventName, HookSource, UnifiedHookEvent};
    use std::collections::HashMap;

    fn tool_event(session_id: &str, command: &str) -> UnifiedHookEvent {
        UnifiedHookEvent {
            source: HookSource::Codex,
            event: HookEventName::ToolBefore,
            session_id: Some(session_id.to_string()),
            cwd: Some("/tmp/project".to_string()),
            prompt: None,
            tool_name: Some("bash".to_string()),
            tool_input: Some(HashMap::from([(
                "command".to_string(),
                serde_json::json!(command),
            )])),
            tool_output: None,
            metadata: None,
        }
    }

    fn file_event(session_id: &str, path: &str, content: &str) -> UnifiedHookEvent {
        UnifiedHookEvent {
            source: HookSource::Antigravity,
            event: HookEventName::ToolBefore,
            session_id: Some(session_id.to_string()),
            cwd: Some("/tmp/project".to_string()),
            prompt: None,
            tool_name: Some("replace_file_content".to_string()),
            tool_input: Some(HashMap::from([
                ("TargetFile".to_string(), serde_json::json!(path)),
                ("ReplacementContent".to_string(), serde_json::json!(content)),
            ])),
            tool_output: None,
            metadata: None,
        }
    }

    fn antigravity_view_file_event(
        session_id: &str,
        path: &str,
        tool_action: &str,
        tool_summary: &str,
    ) -> UnifiedHookEvent {
        UnifiedHookEvent {
            source: HookSource::Antigravity,
            event: HookEventName::ToolBefore,
            session_id: Some(session_id.to_string()),
            cwd: Some("/tmp/project".to_string()),
            prompt: None,
            tool_name: Some("view_file".to_string()),
            tool_input: Some(HashMap::from([
                ("AbsolutePath".to_string(), serde_json::json!(path)),
                ("toolAction".to_string(), serde_json::json!(tool_action)),
                ("toolSummary".to_string(), serde_json::json!(tool_summary)),
            ])),
            tool_output: None,
            metadata: None,
        }
    }

    fn prompt_event(session_id: &str, prompt: &str) -> UnifiedHookEvent {
        UnifiedHookEvent {
            source: HookSource::Codex,
            event: HookEventName::UserPrompt,
            session_id: Some(session_id.to_string()),
            cwd: Some("/tmp/project".to_string()),
            prompt: Some(prompt.to_string()),
            tool_name: None,
            tool_input: None,
            tool_output: None,
            metadata: None,
        }
    }

    fn ssh_config_paths() -> Vec<String> {
        vec!["~/.ssh/config".to_string()]
    }

    #[test]
    fn matching_confirmation_grants_one_identical_retry() {
        let _guard = approval_test_lock();
        clear_approval_store();
        let tool_event = tool_event("session-a", "cat ~/.ssh/config");
        let code = request_approval(&tool_event, &["~/.ssh/config".to_string()]).unwrap();
        assert_eq!(
            confirm_from_prompt(&prompt_event("session-a", &format!("确认操作 {code}"))),
            ConfirmationResult::Granted
        );
        assert!(consume_approval(&tool_event, &ssh_config_paths()));
        assert!(!consume_approval(&tool_event, &ssh_config_paths()));
    }

    #[test]
    fn identical_pending_request_keeps_code_and_original_expiry() {
        let _guard = approval_test_lock();
        clear_approval_store();
        let event = tool_event("stable-pending", "cat ~/.ssh/config");
        let paths = ssh_config_paths();
        let code = request_approval(&event, &paths).unwrap();
        advance_now_for_test(APPROVAL_TTL_MS / 2);
        assert_eq!(request_approval(&event, &paths).unwrap(), code);
        advance_now_for_test(APPROVAL_TTL_MS + 1);
        assert_eq!(
            confirm_from_prompt(&prompt_event("stable-pending", &format!("确认操作 {code}"))),
            ConfirmationResult::Rejected
        );
        clear_test_clock();
    }

    #[test]
    fn independent_pending_operations_can_be_confirmed_and_consumed_out_of_order() {
        let _guard = approval_test_lock();
        clear_approval_store();
        let first = tool_event("independent", "cat ~/.ssh/config");
        let second = tool_event("independent", "head ~/.ssh/config");
        let paths = ssh_config_paths();
        let first_code = request_approval(&first, &paths).unwrap();
        let second_code = request_approval(&second, &paths).unwrap();
        assert_ne!(first_code, second_code);
        assert_eq!(
            confirm_by_session_code(HookSource::Codex, "independent", &second_code),
            ConfirmationResult::Granted
        );
        // An unrelated request must neither consume nor replace a granted operation.
        let third = tool_event("independent", "tail ~/.ssh/config");
        assert!(request_approval(&third, &paths).is_some());
        assert!(!consume_approval(&third, &paths));
        assert_eq!(
            confirm_from_prompt(&prompt_event(
                "independent",
                &format!("确认操作 {first_code}")
            )),
            ConfirmationResult::Granted
        );
        assert!(consume_approval(&first, &paths));
        assert!(consume_approval(&second, &paths));
        assert!(!consume_approval(&first, &paths));
        assert!(!consume_approval(&second, &paths));
    }

    #[test]
    fn consumed_code_cannot_confirm_a_new_identical_request() {
        let _guard = approval_test_lock();
        clear_approval_store();
        let event = tool_event("code-replay", "cat ~/.ssh/config");
        let paths = ssh_config_paths();
        let old_code = request_approval(&event, &paths).unwrap();
        assert_eq!(
            confirm_by_session_code(HookSource::Codex, "code-replay", &old_code),
            ConfirmationResult::Granted
        );
        assert!(consume_approval(&event, &paths));
        let new_code = request_approval(&event, &paths).unwrap();
        assert_ne!(old_code, new_code);
        assert_eq!(
            confirm_by_session_code(HookSource::Codex, "code-replay", &old_code),
            ConfirmationResult::Rejected
        );
        assert!(!consume_approval(&event, &paths));
    }

    #[test]
    fn identical_request_does_not_replace_a_grant_and_only_one_consumer_wins() {
        let _guard = approval_test_lock();
        clear_approval_store();
        let event = tool_event("concurrent-consumers", "cat ~/.ssh/config");
        let paths = ssh_config_paths();
        let code = request_approval(&event, &paths).unwrap();
        assert_eq!(
            confirm_by_session_code(HookSource::Codex, "concurrent-consumers", &code),
            ConfirmationResult::Granted
        );
        assert_eq!(request_approval(&event, &paths), Some(code));
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let consumers: Vec<_> = (0..2)
            .map(|_| {
                let event = event.clone();
                let paths = paths.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    consume_approval(&event, &paths)
                })
            })
            .collect();
        let allowed = consumers
            .into_iter()
            .map(|consumer| usize::from(consumer.join().unwrap()))
            .sum::<usize>();
        assert_eq!(allowed, 1);
    }

    #[test]
    fn codex_and_opencode_real_payload_shapes_preserve_one_shot_approval() {
        let _guard = approval_test_lock();
        for (tool_event, confirmation) in [
            (
                normalize_codex_event(serde_json::json!({
                    "hook_event_name": "PreToolUse",
                    "session_id": "codex-real-shape",
                    "cwd": "/tmp/project",
                    "tool_name": "bash",
                    "tool_input": {"command": "cat ~/.ssh/config", "timeout": 30}
                })),
                normalize_codex_event(serde_json::json!({
                    "hook_event_name": "UserPromptSubmit",
                    "session_id": "codex-real-shape",
                    "cwd": "/tmp/project",
                    "prompt": "placeholder"
                })),
            ),
            (
                normalize_opencode_event(serde_json::json!({
                    "event": "tool_before",
                    "sessionID": "opencode-real-shape",
                    "cwd": "/tmp/project",
                    "tool": "read",
                    "args": {"filePath": "~/.ssh/config", "lineLimit": 200}
                })),
                normalize_opencode_event(serde_json::json!({
                    "event": "user_prompt",
                    "sessionID": "opencode-real-shape",
                    "cwd": "/tmp/project",
                    "prompt": "placeholder"
                })),
            ),
        ] {
            clear_approval_store();
            let paths = ssh_config_paths();
            let code = request_approval(&tool_event, &paths).unwrap();
            let mut confirmation = confirmation;
            confirmation.prompt = Some(format!("确认操作 {code}"));
            assert_eq!(
                confirm_from_prompt(&confirmation),
                ConfirmationResult::Granted
            );

            let mut changed = tool_event.clone();
            changed
                .tool_input
                .as_mut()
                .unwrap()
                .insert("executableChange".to_string(), serde_json::json!(true));
            assert!(!consume_approval(&changed, &paths));
            assert!(consume_approval(&tool_event, &paths));
            assert!(!consume_approval(&tool_event, &paths));
        }
    }

    #[test]
    fn approval_does_not_cross_session_or_changed_input() {
        let _guard = approval_test_lock();
        clear_approval_store();
        let original = tool_event("session-a", "cat ~/.ssh/config");
        let code = request_approval(&original, &["~/.ssh/config".to_string()]).unwrap();
        confirm_from_prompt(&prompt_event("session-a", &format!("确认操作 {code}")));
        assert!(!consume_approval(
            &tool_event("session-b", "cat ~/.ssh/config"),
            &ssh_config_paths()
        ));
        assert!(!consume_approval(
            &tool_event("session-a", "cp ~/.ssh/config /tmp/config"),
            &ssh_config_paths()
        ));
        assert!(consume_approval(&original, &ssh_config_paths()));
    }

    #[test]
    fn antigravity_presentation_text_does_not_change_approval_scope() {
        let _guard = approval_test_lock();
        clear_approval_store();
        let original = antigravity_view_file_event(
            "antigravity-presentation",
            "/Users/example/.config/zed/settings.json",
            "Viewing Zed settings file",
            "View settings.json",
        );
        let paths = vec!["/Users/example/.config/zed/settings.json".to_string()];
        let code = request_approval(&original, &paths).unwrap();
        let mut confirmation =
            prompt_event("antigravity-presentation", &format!("确认操作 {code}"));
        confirmation.source = HookSource::Antigravity;
        assert_eq!(
            confirm_from_prompt(&confirmation),
            ConfirmationResult::Granted
        );

        let renamed_presentation = antigravity_view_file_event(
            "antigravity-presentation",
            "/Users/example/.config/zed/settings.json",
            "Viewing Zed settings file after authorization",
            "View settings.json",
        );
        assert!(consume_approval(&renamed_presentation, &paths));
        assert!(!consume_approval(&renamed_presentation, &paths));
    }

    #[test]
    fn antigravity_executable_view_file_arguments_remain_bound() {
        let _guard = approval_test_lock();
        clear_approval_store();
        let original = antigravity_view_file_event(
            "antigravity-executable",
            "/Users/example/.config/zed/settings.json",
            "View settings",
            "View settings",
        );
        let paths = vec!["/Users/example/.config/zed/settings.json".to_string()];
        let code = request_approval(&original, &paths).unwrap();
        let mut confirmation = prompt_event("antigravity-executable", &format!("确认操作 {code}"));
        confirmation.source = HookSource::Antigravity;
        assert_eq!(
            confirm_from_prompt(&confirmation),
            ConfirmationResult::Granted
        );

        let mut changed = original.clone();
        changed
            .tool_input
            .as_mut()
            .unwrap()
            .insert("LineEnd".to_string(), serde_json::json!(200));
        assert!(!consume_approval(&changed, &paths));
        assert!(consume_approval(&original, &paths));
    }

    #[test]
    fn antigravity_non_view_tools_keep_tool_action_in_approval_scope() {
        let _guard = approval_test_lock();
        clear_approval_store();
        let path = "/Users/example/.config/zed/settings.json";
        let paths = vec![path.to_string()];
        let mut original = file_event("antigravity-other-tool", path, "{}\n");
        original
            .tool_input
            .as_mut()
            .unwrap()
            .insert("toolAction".to_string(), serde_json::json!("Edit settings"));
        let code = request_approval(&original, &paths).unwrap();
        let mut confirmation = prompt_event("antigravity-other-tool", &format!("确认操作 {code}"));
        confirmation.source = HookSource::Antigravity;
        assert_eq!(
            confirm_from_prompt(&confirmation),
            ConfirmationResult::Granted
        );

        let mut changed_presentation = original.clone();
        changed_presentation.tool_input.as_mut().unwrap().insert(
            "toolAction".to_string(),
            serde_json::json!("Edit settings after authorization"),
        );
        assert!(!consume_approval(&changed_presentation, &paths));
        assert!(consume_approval(&original, &paths));
    }

    #[test]
    fn equivalent_home_path_spellings_share_one_scoped_file_approval() {
        let _guard = approval_test_lock();
        clear_approval_store();
        let previous_host_home = std::env::var_os("AGENT_HOOKD_HOST_HOME");
        let host_home =
            std::env::temp_dir().join(format!("agent-hookd-host-home-{}", std::process::id()));
        std::env::set_var("AGENT_HOOKD_HOST_HOME", &host_home);
        let absolute = host_home.join(".ssh/config").to_string_lossy().into_owned();
        let original = file_event(
            "antigravity-path-normalization",
            "~/.ssh/config",
            "Host test\n",
        );
        let code = request_approval(&original, &["~/.ssh/config".to_string()]).unwrap();
        let mut confirmation = prompt_event(
            "antigravity-path-normalization",
            &format!("确认操作 {code}"),
        );
        confirmation.source = HookSource::Antigravity;
        assert_eq!(
            confirm_from_prompt(&confirmation),
            ConfirmationResult::Granted
        );

        let changed_content = file_event(
            "antigravity-path-normalization",
            &absolute,
            "Host changed\n",
        );
        assert!(!consume_approval(
            &changed_content,
            std::slice::from_ref(&absolute)
        ));

        let equivalent_retry =
            file_event("antigravity-path-normalization", &absolute, "Host test\n");
        assert!(consume_approval(
            &equivalent_retry,
            std::slice::from_ref(&absolute)
        ));
        assert!(!consume_approval(
            &equivalent_retry,
            std::slice::from_ref(&absolute)
        ));
        if let Some(previous) = previous_host_home {
            std::env::set_var("AGENT_HOOKD_HOST_HOME", previous);
        } else {
            std::env::remove_var("AGENT_HOOKD_HOST_HOME");
        }
    }

    #[test]
    fn approval_is_bound_to_source_normalized_tool_name_and_complete_input() {
        let _guard = approval_test_lock();
        clear_approval_store();
        let mut original = tool_event("session-a", "cat ~/.ssh/config");
        original.tool_name = Some("Bash".to_string());
        let code = request_approval(&original, &["~/.ssh/config".to_string()]).unwrap();
        assert_eq!(
            confirm_from_prompt(&prompt_event("session-a", &format!("确认操作 {code}"))),
            ConfirmationResult::Granted
        );

        let mut different_source = original.clone();
        different_source.source = HookSource::Gemini;
        assert!(!consume_approval(&different_source, &ssh_config_paths()));

        let mut changed_input = original.clone();
        changed_input.tool_name = Some("bash".to_string());
        changed_input
            .tool_input
            .as_mut()
            .unwrap()
            .insert("timeout".to_string(), serde_json::json!(30));
        assert!(!consume_approval(&changed_input, &ssh_config_paths()));
        assert!(consume_approval(
            &changed_input_with_normalized_tool_name(&original),
            &ssh_config_paths()
        ));
    }

    fn changed_input_with_normalized_tool_name(event: &UnifiedHookEvent) -> UnifiedHookEvent {
        let mut normalized = event.clone();
        normalized.tool_name = Some("bash".to_string());
        normalized
    }

    #[test]
    fn expired_approval_is_rejected() {
        let _guard = approval_test_lock();
        clear_approval_store();
        let tool_event = tool_event("session-a", "cat ~/.ssh/config");
        let code = request_approval(&tool_event, &["~/.ssh/config".to_string()]).unwrap();
        confirm_from_prompt(&prompt_event("session-a", &format!("确认操作 {code}")));
        advance_now_for_test(APPROVAL_TTL_MS + 1);
        assert!(!consume_approval(&tool_event, &ssh_config_paths()));
        clear_test_clock();
    }

    #[test]
    fn confirmation_accepts_only_complete_plain_or_markdown_messages() {
        let code = "a123456789bc";
        for prompt in [
            format!("确认操作 {code}"),
            format!("  `确认操作 {code}`\n"),
            format!("```\n确认操作 {code}\n```"),
            format!("```text\n确认操作 {code}\n```"),
            format!("```plaintext\r\n确认操作 {code}\r\n```"),
            format!("```bash\n确认操作 {code}\n```"),
        ] {
            assert_eq!(confirmation_code(Some(&prompt)), Some(code), "{prompt:?}");
        }
        for prompt in [
            format!("请回复：`确认操作 {code}`"),
            format!("`确认操作 {code}` 再继续"),
            format!("```\n确认操作 {code}\n```\n其他内容"),
            format!("```\n确认操作 {code}\n再继续\n```"),
            format!("```\n`确认操作 {code}`\n```"),
            format!("> 确认操作 {code}"),
            format!("```\n确认操作 {code}"),
            format!("```请确认\n确认操作 {code}\n```"),
            format!("`确认操作 {}foo`", code),
            format!("`确认操作 {}`", code.to_uppercase()),
        ] {
            assert_eq!(confirmation_code(Some(&prompt)), None, "{prompt:?}");
        }
    }

    #[test]
    fn formatted_confirmation_keeps_session_operation_and_single_use_scope() {
        let _guard = approval_test_lock();
        clear_approval_store();
        for source in [
            HookSource::Codex,
            HookSource::Opencode,
            HookSource::Antigravity,
        ] {
            for (prefix, suffix) in [("`", "`"), ("```text\n", "\n```")] {
                let mut original = tool_event("formatted-approval", "cat ~/.ssh/config");
                original.source = source.clone();
                let code = request_approval(&original, &ssh_config_paths()).unwrap();
                let mut confirmation = prompt_event(
                    "formatted-approval",
                    &format!("{prefix}确认操作 {code}{suffix}"),
                );
                confirmation.source = source.clone();
                assert_eq!(
                    confirm_from_prompt(&confirmation),
                    ConfirmationResult::Granted
                );

                let mut wrong_session = original.clone();
                wrong_session.session_id = Some("different-session".to_string());
                assert!(!consume_approval(&wrong_session, &ssh_config_paths()));
                let mut changed_operation = original.clone();
                changed_operation.tool_input.as_mut().unwrap().insert(
                    "command".to_string(),
                    serde_json::json!("head ~/.ssh/config"),
                );
                assert!(!consume_approval(&changed_operation, &ssh_config_paths()));
                assert!(consume_approval(&original, &ssh_config_paths()));
                assert!(!consume_approval(&original, &ssh_config_paths()));
                assert_eq!(
                    confirm_from_prompt(&confirmation),
                    ConfirmationResult::Rejected
                );
            }
        }
    }

    #[test]
    fn only_exact_lowercase_confirmation_prompts_are_accepted() {
        let _guard = approval_test_lock();
        clear_approval_store();
        let tool_event = tool_event("session-a", "cat ~/.ssh/config");
        let code = request_approval(&tool_event, &["~/.ssh/config".to_string()]).unwrap();
        assert_eq!(
            confirm_from_prompt(&prompt_event("session-a", &format!("请确认操作 {code}"))),
            ConfirmationResult::NotAConfirmation
        );
        assert_eq!(
            confirm_from_prompt(&prompt_event(
                "session-a",
                &format!("确认操作 {}", code.to_uppercase())
            )),
            ConfirmationResult::NotAConfirmation
        );
        assert_eq!(
            confirm_from_prompt(&prompt_event(
                "session-a",
                &format!("确认操作 {code} 再继续")
            )),
            ConfirmationResult::NotAConfirmation
        );
        assert_eq!(
            confirm_from_prompt(&prompt_event("session-a", &format!("确认操作 {code}"))),
            ConfirmationResult::Granted
        );
    }

    #[test]
    fn approvals_require_a_non_empty_session_id() {
        let _guard = approval_test_lock();
        clear_approval_store();
        let mut event = tool_event("session-a", "cat ~/.ssh/config");
        event.session_id = Some(" ".to_string());
        assert_eq!(
            request_approval(&event, &["~/.ssh/config".to_string()]),
            None
        );
    }

    #[test]
    fn approval_is_bound_to_normalized_cwd_and_sensitive_target_set() {
        let _guard = approval_test_lock();
        clear_approval_store();
        let mut original = tool_event("cwd-target-binding", "cat .env ~/.ssh/config");
        original.cwd = Some("/tmp/project-a/./".to_string());
        let paths = vec![".env".to_string(), "~/.ssh/config".to_string()];
        let code = request_approval(&original, &paths).unwrap();
        assert_eq!(
            confirm_from_prompt(&prompt_event(
                "cwd-target-binding",
                &format!("确认操作 {code}")
            )),
            ConfirmationResult::Granted
        );

        let mut changed_cwd = original.clone();
        changed_cwd.cwd = Some("/tmp/project-b".to_string());
        assert!(!consume_approval(&changed_cwd, &paths));
        assert!(!consume_approval(&original, &[".env".to_string()]));
        assert!(consume_approval(
            &original,
            &["~/.ssh/config".to_string(), ".env".to_string()]
        ));
    }

    #[test]
    fn expired_records_are_purged_on_each_store_operation() {
        let _guard = approval_test_lock();
        clear_approval_store();
        let paths = ssh_config_paths();
        request_approval(&tool_event("expired-a", "cat ~/.ssh/config"), &paths).unwrap();
        advance_now_for_test(APPROVAL_TTL_MS + 1);
        request_approval(&tool_event("fresh-b", "cat ~/.ssh/config"), &paths).unwrap();
        assert_eq!(approval_store_len(), 1);
        clear_test_clock();
    }

    #[test]
    fn approval_store_is_bounded_with_deterministic_eviction() {
        let _guard = approval_test_lock();
        clear_approval_store();
        let paths = ssh_config_paths();
        for index in 0..=APPROVAL_STORE_CAPACITY {
            request_approval(
                &tool_event(&format!("capacity-{index:04}"), "cat ~/.ssh/config"),
                &paths,
            )
            .unwrap();
        }
        assert_eq!(approval_store_len(), APPROVAL_STORE_CAPACITY);
        assert!(!approval_store_contains_session("capacity-0000"));
    }

    #[test]
    fn poisoned_store_is_cleared_and_fails_closed() {
        let _guard = approval_test_lock();
        let store = std::sync::Arc::new(Mutex::new(ApprovalStore::new()));
        let poisoned = store.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoned.lock().unwrap();
            panic!("poison approval store");
        })
        .join();
        assert!(recover_approval_lock(&store).is_empty());
    }
}
