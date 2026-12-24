use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum HookSource {
    ClaudeCode,
    Opencode,
    DesktopAgent,
    Codex,
    Gemini,
    Antigravity,
    Hermes,
    Custom,
}

impl HookSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            HookSource::ClaudeCode => "claude-code",
            HookSource::Opencode => "opencode",
            HookSource::DesktopAgent => "desktop-agent",
            HookSource::Codex => "codex",
            HookSource::Gemini => "gemini",
            HookSource::Antigravity => "antigravity",
            HookSource::Hermes => "hermes",
            HookSource::Custom => "custom",
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HookEventName {
    SessionStart,
    UserPrompt,
    ToolBefore,
    ToolAfter,
    ToolFailure,
    CompletionCheck,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct UnifiedHookEvent {
    pub source: HookSource,
    pub event: HookEventName,
    pub session_id: Option<String>,
    pub cwd: Option<String>,
    pub prompt: Option<String>,
    pub tool_name: Option<String>,
    pub tool_input: Option<HashMap<String, serde_json::Value>>,
    pub tool_output: Option<ToolOutput>,
    pub metadata: Option<HashMap<String, serde_json::Value>>,
}

impl UnifiedHookEvent {
    pub fn get_host_context(&self) -> Option<crate::rules::path_context::HostContext> {
        self.metadata
            .as_ref()
            .and_then(|m| m.get("hostContext"))
            .and_then(|v| serde_json::from_value(v.clone()).ok())
    }

    pub fn set_host_context(&mut self, ctx: crate::rules::path_context::HostContext) {
        let meta = self.metadata.get_or_insert_with(HashMap::new);
        if let Ok(v) = serde_json::to_value(ctx) {
            meta.insert("hostContext".to_string(), v);
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ToolOutput {
    pub exit_code: Option<i32>,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HookAction {
    Allow,
    Block,
    InjectContext,
    Modify,
    LogOnly,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct HookDecision {
    pub action: HookAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_policy: Option<String>, // "optional" | "required"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_tool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_tool_input: Option<HashMap<String, serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<HashMap<String, serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

impl Default for HookDecision {
    fn default() -> Self {
        Self {
            action: HookAction::Allow,
            message: None,
            context: None,
            tool_policy: None,
            suggested_tool: None,
            updated_tool_input: None,
            metadata: None,
            warning: None,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct RuleCondition {
    pub source: Option<HookSource>,
    pub event: Option<HookEventName>,
    pub prompt_includes_any: Option<Vec<String>>,
    pub tool_name_equals_any: Option<Vec<String>>,
    pub command_matches_any: Option<Vec<String>>,
    pub file_path_includes_any: Option<Vec<String>>,
    pub file_path_matches_any: Option<Vec<String>>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct HookRule {
    pub id: String,
    pub priority: i32,
    pub when: RuleCondition,
    pub then: HookDecision,
}
