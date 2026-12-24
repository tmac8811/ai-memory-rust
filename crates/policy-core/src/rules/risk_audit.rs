//! Compact redacted audit logger for non-allow policy decisions.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use chrono::Utc;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::types::{HookAction, HookDecision, UnifiedHookEvent};

pub fn current_build_id() -> &'static str {
    option_env!("BUILD_ID").unwrap_or(concat!(env!("CARGO_PKG_VERSION"), "-dev"))
}

fn sha256_prefix(value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    let hex = hex::encode(hasher.finalize());
    hex[..16.min(hex.len())].to_string()
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompactAuditEntry {
    pub timestamp: String,
    pub source: String,
    pub hook_event: String,
    pub tool_name: Option<String>,
    pub action: HookAction,
    pub reason: String,
    pub target_hash: Option<String>,
    pub build_id: String,
}

#[derive(Clone)]
pub struct RiskAuditWriter {
    tx: Option<mpsc::Sender<CompactAuditEntry>>,
}

impl RiskAuditWriter {
    pub fn disabled() -> Self {
        Self { tx: None }
    }

    pub fn from_env() -> Self {
        let enabled = std::env::var("AGENT_HOOKD_RISK_AUDIT_ENABLED")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        if !enabled {
            return Self::disabled();
        }
        let dir = std::env::var("AGENT_HOOKD_RISK_AUDIT_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::var("AGENT_HOOKD_STATE_DIR")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| PathBuf::from(s).join("risk-audit"))
                    .unwrap_or_else(|| PathBuf::from("/data/risk-audit"))
            });
        let capacity = std::env::var("AGENT_HOOKD_RISK_AUDIT_QUEUE_CAPACITY")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(512)
            .clamp(32, 8192);
        let (tx, mut rx) = mpsc::channel::<CompactAuditEntry>(capacity);
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::spawn(async move {
                let _ = std::fs::create_dir_all(&dir);
                while let Some(entry) = rx.recv().await {
                    let date = Utc::now().format("%Y-%m-%d").to_string();
                    let path = dir.join(format!("{date}.jsonl"));
                    if let Ok(line) = serde_json::to_string(&entry) {
                        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) {
                            let _ = writeln!(file, "{line}");
                        }
                    }
                }
            });
            Self { tx: Some(tx) }
        } else {
            Self::disabled()
        }
    }

    /// Record only actionable policy decisions (Block or Allow+warning).
    pub fn record_decision(
        &self,
        event: &UnifiedHookEvent,
        decision: &HookDecision,
        reason: &str,
    ) {
        if decision.action != HookAction::Block && decision.warning.is_none() {
            return;
        }
        let Some(tx) = &self.tx else {
            return;
        };
        let target_hash = event
            .tool_input
            .as_ref()
            .and_then(|m| {
                m.get("command")
                    .or_else(|| m.get("cmd"))
                    .or_else(|| m.get("CommandLine"))
                    .or_else(|| m.get("file_path"))
                    .or_else(|| m.get("path"))
                    .or_else(|| m.get("TargetFile"))
                    .and_then(|v| v.as_str())
            })
            .map(sha256_prefix);

        let entry = CompactAuditEntry {
            timestamp: Utc::now().to_rfc3339(),
            source: event.source.as_str().to_string(),
            hook_event: format!("{:?}", event.event),
            tool_name: event.tool_name.clone(),
            action: decision.action.clone(),
            reason: reason.to_string(),
            target_hash,
            build_id: current_build_id().to_string(),
        };
        let _ = tx.try_send(entry);
    }
}

pub fn record_with_opt_writer(
    writer: Option<&RiskAuditWriter>,
    event: &UnifiedHookEvent,
    decision: &HookDecision,
    reason: &str,
) {
    if let Some(w) = writer {
        w.record_decision(event, decision, reason);
    }
}

pub type SharedAuditWriter = Arc<RiskAuditWriter>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{HookEventName, HookSource};

    #[test]
    fn disabled_writer_ignores_allow_and_block_safely() {
        let writer = RiskAuditWriter::disabled();
        let event = UnifiedHookEvent {
            source: HookSource::Codex,
            event: HookEventName::ToolBefore,
            session_id: Some("s1".into()),
            cwd: None,
            prompt: None,
            tool_name: Some("bash".into()),
            tool_input: None,
            tool_output: None,
            metadata: None,
        };
        writer.record_decision(&event, &HookDecision::default(), "allowed");
        writer.record_decision(
            &event,
            &HookDecision {
                action: HookAction::Block,
                message: Some("blocked".into()),
                ..Default::default()
            },
            "catastrophic_block",
        );
    }
}
