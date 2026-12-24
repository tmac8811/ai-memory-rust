//! Shared settings used by the full server, policy-only server and local CLI.

use std::path::Path;

pub const DEFAULT_HOOK_OUTER_TIMEOUT_MS: u64 = 1500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyProfile {
    LocalMinimal,
    HermesGuard,
}

impl PolicyProfile {
    pub fn as_str(&self) -> &'static str {
        match self {
            PolicyProfile::LocalMinimal => "local_minimal",
            PolicyProfile::HermesGuard => "hermes_guard",
        }
    }
}

pub fn resolve_policy_profile(raw: Option<String>, default: PolicyProfile) -> PolicyProfile {
    match raw
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "local_minimal" | "minimal" | "local" => PolicyProfile::LocalMinimal,
        "hermes_guard" | "hermes" | "strict" | "guard" => PolicyProfile::HermesGuard,
        _ => default,
    }
}

pub fn policy_profile(default: PolicyProfile) -> PolicyProfile {
    resolve_policy_profile(std::env::var("AGENT_HOOKD_POLICY_PROFILE").ok(), default)
}

fn resolve_command_risk_mode(primary: Option<String>, legacy: Option<String>) -> String {
    primary
        .filter(|value| !value.trim().is_empty())
        .or_else(|| legacy.filter(|value| !value.trim().is_empty()))
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|| "conservative".to_string())
}

pub fn command_risk_mode() -> String {
    resolve_command_risk_mode(
        std::env::var("AGENT_HOOKD_COMMAND_RISK_MODE").ok(),
        // Compatibility with existing Hermes policy-only deployments.
        std::env::var("AGENT_HOOKD_COMMAND_RISK").ok(),
    )
}

/// Constant-time comparison for API/approval bearer tokens.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    let max_len = a_bytes.len().max(b_bytes.len());
    let mut diff: u8 = if a_bytes.len() == b_bytes.len() { 0 } else { 1 };
    for i in 0..max_len {
        let ab = a_bytes.get(i).copied().unwrap_or(0);
        let bb = b_bytes.get(i).copied().unwrap_or(0);
        diff |= ab ^ bb;
    }
    diff == 0
}

fn apply_dotenv_contents(contents: &str) {
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, raw_val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let mut val = raw_val.trim();
        if val.len() >= 2
            && ((val.starts_with('"') && val.ends_with('"'))
                || (val.starts_with('\'') && val.ends_with('\'')))
        {
            val = &val[1..val.len() - 1];
        }
        let is_unset_or_empty = std::env::var(key)
            .map(|existing| existing.trim().is_empty())
            .unwrap_or(true);
        if !key.is_empty() && is_unset_or_empty {
            std::env::set_var(key, val);
        }
    }
}

/// Load key=value pairs from an env file into process environment without overwriting existing non-empty vars.
/// Best-effort for optional local `.env` files.
pub fn load_dotenv_from(path: &Path) {
    let Ok(contents) = std::fs::read_to_string(path) else {
        return;
    };
    apply_dotenv_contents(&contents);
}

/// Strictly load key=value pairs from an explicit trusted env file, failing closed if the file
/// is not a regular file or cannot be read as UTF-8. Call before starting multi-threaded runtimes.
pub fn load_dotenv_strict(path: &Path) -> Result<(), String> {
    let meta = std::fs::metadata(path)
        .map_err(|err| format!("cannot access env file {}: {err}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("env file is not a regular file: {}", path.display()));
    }
    let contents = std::fs::read_to_string(path)
        .map_err(|err| format!("cannot read env file {}: {err}", path.display()))?;
    apply_dotenv_contents(&contents);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_mode_wins_and_legacy_deployments_keep_their_setting() {
        assert_eq!(
            resolve_command_risk_mode(Some(" off ".into()), Some("block".into())),
            "off"
        );
        assert_eq!(
            resolve_command_risk_mode(None, Some("advisory".into())),
            "advisory"
        );
        assert_eq!(
            resolve_command_risk_mode(Some(" ".into()), Some("block".into())),
            "block"
        );
        assert_eq!(resolve_command_risk_mode(None, None), "conservative");
    }

    #[test]
    fn policy_profile_resolves_explicit_and_default_values() {
        assert_eq!(
            resolve_policy_profile(None, PolicyProfile::LocalMinimal),
            PolicyProfile::LocalMinimal
        );
        assert_eq!(
            resolve_policy_profile(Some("hermes_guard".into()), PolicyProfile::LocalMinimal),
            PolicyProfile::HermesGuard
        );
        assert_eq!(
            resolve_policy_profile(Some("minimal".into()), PolicyProfile::HermesGuard),
            PolicyProfile::LocalMinimal
        );
    }

    #[test]
    fn constant_time_eq_compares_lengths_and_bytes() {
        assert!(constant_time_eq("secret-token", "secret-token"));
        assert!(!constant_time_eq("secret-token", "secret-toke"));
        assert!(!constant_time_eq("secret-token", "secret-tokem"));
        assert!(!constant_time_eq("", "a"));
    }

    #[test]
    fn load_dotenv_from_handles_single_quote_character_without_panicking() {
        let dir = std::env::temp_dir().join(format!("runtime-cfg-dotenv-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let env_path = dir.join(".env");
        std::fs::write(&env_path, "RUNTIME_TEST_SINGLE_QUOTE=\"\nRUNTIME_TEST_QUOTED='hello'\n").unwrap();
        std::env::remove_var("RUNTIME_TEST_SINGLE_QUOTE");
        std::env::remove_var("RUNTIME_TEST_QUOTED");
        load_dotenv_from(&env_path);
        assert_eq!(
            std::env::var("RUNTIME_TEST_SINGLE_QUOTE").ok().as_deref(),
            Some("\"")
        );
        assert_eq!(
            std::env::var("RUNTIME_TEST_QUOTED").ok().as_deref(),
            Some("hello")
        );
        std::env::remove_var("RUNTIME_TEST_SINGLE_QUOTE");
        std::env::remove_var("RUNTIME_TEST_QUOTED");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_dotenv_strict_rejects_missing_directory_and_invalid_utf8_and_fills_empty_vars() {
        let dir = std::env::temp_dir().join(format!(
            "runtime-cfg-strict-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        assert!(load_dotenv_strict(&dir.join("missing.env")).is_err());
        assert!(load_dotenv_strict(&dir).is_err());

        let invalid_utf8 = dir.join("invalid.env");
        std::fs::write(&invalid_utf8, [0xffu8, 0xfe, 0xfd]).unwrap();
        assert!(load_dotenv_strict(&invalid_utf8).is_err());

        let valid = dir.join("valid.env");
        std::fs::write(
            &valid,
            "RUNTIME_STRICT_EMPTY=from-file\nRUNTIME_STRICT_EXISTING=from-file\n",
        )
        .unwrap();
        std::env::set_var("RUNTIME_STRICT_EMPTY", "   ");
        std::env::set_var("RUNTIME_STRICT_EXISTING", "keep-env");
        load_dotenv_strict(&valid).unwrap();
        assert_eq!(
            std::env::var("RUNTIME_STRICT_EMPTY").ok().as_deref(),
            Some("from-file")
        );
        assert_eq!(
            std::env::var("RUNTIME_STRICT_EXISTING").ok().as_deref(),
            Some("keep-env")
        );
        std::env::remove_var("RUNTIME_STRICT_EMPTY");
        std::env::remove_var("RUNTIME_STRICT_EXISTING");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let unreadable = dir.join("unreadable.env");
            std::fs::write(&unreadable, "RUNTIME_STRICT_UNREADABLE=secret\n").unwrap();
            std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
            // Non-root users must fail closed on unreadable files.
            if std::fs::read_to_string(&unreadable).is_err() {
                assert!(load_dotenv_strict(&unreadable).is_err());
            }
            std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
