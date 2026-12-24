use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct SyncState {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default, rename = "coreSha256")]
    pub core_sha256: Option<String>,
    #[serde(default, rename = "lastIndexedAt")]
    pub last_indexed_at: Option<String>,
}

fn default_version() -> u32 {
    2
}

pub fn read_sync_state(state_path: &str) -> std::io::Result<SyncState> {
    let path = Path::new(state_path);
    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(SyncState::default());
        }
        Err(error) => return Err(error),
    };
    serde_json::from_str::<SyncState>(&content).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("corrupted sync state in '{}': {}", state_path, e),
        )
    })
}

pub fn write_sync_state(state_path: &str, state: &SyncState) -> std::io::Result<()> {
    let path = Path::new(state_path);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let pid = std::process::id();
    let nanos = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let tmp_path = format!("{}.{}.{}.tmp", state_path, pid, nanos);

    let content = serde_json::to_string_pretty(state)?;
    fs::write(&tmp_path, format!("{}\n", content))?;
    fs::rename(&tmp_path, state_path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_state_json_deserializes_cleanly_without_codex_bloat() {
        let legacy = r#"{"version":1,"codexFiles":{"a.jsonl":{"offset":1,"updatedAt":"2026-01-01"}},"markdownSources":{"/memory-sync/out/core/current.md":{"signature":"abc","updatedAt":"2026-01-01"}},"pendingIngestFiles":[]}"#;
        let parsed: SyncState = serde_json::from_str(legacy).unwrap();
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.core_sha256, None);
    }
}
