use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensitivePathClass {
    Safe,
    Confirmable,
    Denied,
}

pub fn classify_sensitive_path(file_path: &str) -> SensitivePathClass {
    let normalized = file_path.replace('\\', "/").to_lowercase();
    let segments: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
    let basename = segments.last().copied().unwrap_or("");
    let has_segment = |segment: &str| segments.contains(&segment);
    let has_pair = |first: &str, second: &str| {
        segments
            .windows(2)
            .any(|pair| pair[0] == first && pair[1] == second)
    };

    let is_home_like = normalized.starts_with("~/")
        || normalized.starts_with("$home/")
        || normalized.starts_with("${home}/")
        || matches!(segments.first().copied(), Some("home" | "users"));

    if segments.contains(&".aws")
        || segments.contains(&".gnupg")
        || has_segment(".azure")
        || (is_home_like && (has_segment(".docker") || has_segment(".kube")))
        || has_pair(".docker", "config.json")
        || has_pair(".kube", "config")
        || has_segment(".terraform.d")
    {
        return SensitivePathClass::Denied;
    }
    if has_pair(".config", "gcloud") || has_pair(".config", "gh") || has_pair(".config", "hub") {
        return SensitivePathClass::Denied;
    }

    let is_ssh_public_key = basename.ends_with(".pub")
        && (has_segment(".ssh")
            || basename.starts_with("id_rsa")
            || basename.starts_with("id_ed25519")
            || basename.starts_with("id_ecdsa")
            || basename.starts_with("id_dsa"));

    if is_ssh_public_key {
        return SensitivePathClass::Safe;
    }

    if has_pair(".ssh", "config") && basename == "config" {
        return SensitivePathClass::Confirmable;
    }
    if segments.contains(&".ssh") {
        return SensitivePathClass::Denied;
    }
    if basename == ".env"
        || (basename.starts_with(".env.")
            && !matches!(
                basename,
                ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
            ))
    {
        return SensitivePathClass::Confirmable;
    }
    if basename == ".netrc"
        || basename == ".npmrc"
        || basename == ".pypirc"
        || basename == ".gitconfig"
    {
        return SensitivePathClass::Denied;
    }
    if basename == ".bash_history" || basename == ".zsh_history" {
        return SensitivePathClass::Denied;
    }
    if basename == ".pgpass"
        || basename == ".my.cnf"
        || basename == ".mysql_history"
        || basename == ".psql_history"
    {
        return SensitivePathClass::Denied;
    }
    if basename.starts_with("id_rsa")
        || basename.starts_with("id_ed25519")
        || basename.starts_with("id_ecdsa")
        || basename.starts_with("id_dsa")
    {
        return SensitivePathClass::Denied;
    }
    if basename.ends_with(".pem")
        || basename.ends_with(".key")
        || basename.ends_with(".p12")
        || basename.ends_with(".pfx")
    {
        return SensitivePathClass::Denied;
    }
    if has_segment(".cargo") && basename == "credentials" {
        return SensitivePathClass::Denied;
    }
    if normalized == "/etc/shadow"
        || normalized == "/etc/sudoers"
        || normalized == "/proc/self/environ"
    {
        return SensitivePathClass::Denied;
    }

    SensitivePathClass::Safe
}

pub fn is_sensitive_path(file_path: &str) -> bool {
    classify_sensitive_path(file_path) != SensitivePathClass::Safe
}

const TOOL_FILE_PATH_KEYS: [&str; 6] = [
    "file_path",
    "filePath",
    "path",
    "file",
    "TargetFile",
    "AbsolutePath",
];
pub const HERMES_TARGETS: &str = "__hermes_policy_targets";

pub(crate) fn is_tool_file_path_key(key: &str) -> bool {
    TOOL_FILE_PATH_KEYS.contains(&key)
}

pub fn extract_tool_file_paths(
    tool_input: &Option<std::collections::HashMap<String, serde_json::Value>>,
) -> Vec<String> {
    let Some(inputs) = tool_input.as_ref() else {
        return Vec::new();
    };
    let mut paths = Vec::new();
    for key in TOOL_FILE_PATH_KEYS {
        if let Some(path) = inputs
            .get(key)
            .and_then(|value| value.as_str())
            .map(|path| path.trim().to_string())
            .filter(|path| !path.is_empty())
        {
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
    }
    // Supplement rather than reorder existing fields: the static rule engine's
    // first-path behavior for other hosts must remain unchanged.
    if let Some(targets) = inputs.get(HERMES_TARGETS).and_then(serde_json::Value::as_array) {
        for target in targets.iter().filter_map(serde_json::Value::as_str) {
            if !target.is_empty() && !paths.iter().any(|p| p == target) { paths.push(target.to_owned()); }
        }
    }
    paths
}

pub fn extract_tool_file_path(
    tool_input: &Option<std::collections::HashMap<String, serde_json::Value>>,
) -> Option<String> {
    extract_tool_file_paths(tool_input).into_iter().next()
}

fn dequoted_shell_literal(value: &str) -> String {
    let mut result = String::with_capacity(value.len());
    let mut escaped = false;
    for character in value.chars() {
        if escaped {
            result.push(character);
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character != '\'' && character != '"' {
            result.push(character);
        }
    }
    if escaped {
        result.push('\\');
    }
    result
}

pub fn sensitive_paths_from_command(command: &str) -> Vec<String> {
    let mut operands = crate::rules::shell_semantics::file_operands(command).unwrap_or_else(|| {
        let segments = crate::rules::shell_semantics::tokenize_fallback(command);
        let mut candidates = Vec::new();
        for seg in segments {
            let (head_opt, head_idx) =
                crate::rules::shell_semantics::fallback_command_head(&seg.tokens);
            if let Some(head) = head_opt {
                if matches!(
                    head.as_str(),
                    "echo" | "printf" | "rg" | "grep" | "egrep" | "fgrep" | "git" | "ssh"
                ) {
                    continue;
                }
                for tok in seg.tokens.get(head_idx.saturating_add(1)..).unwrap_or(&[]) {
                    let clean = crate::rules::shell_semantics::clean_token_str(&tok.value);
                    if !clean.is_empty() && !clean.starts_with('-') {
                        candidates.push(clean.to_string());
                    }
                }
            }
        }
        candidates
    });
    operands.extend(super::python_paths::command_accesses(command).into_iter()
        .filter(|(_, kind)| *kind != super::risk_gate::SensitiveFileUse::MetadataOnly)
        .map(|(path, _)| path));
    let mut seen = std::collections::HashSet::new();
    operands
        .iter()
        .flat_map(|word| word.split(['=', ':']))
        .map(|word| {
            word.trim_matches(|c: char| {
                matches!(
                    c,
                    '\'' | '"' | '`' | '@' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '|'
                )
            })
        })
        .flat_map(|candidate| {
            let dequoted = dequoted_shell_literal(candidate);
            [candidate.to_string(), dequoted]
        })
        .filter(|candidate| !candidate.is_empty() && is_sensitive_path(candidate))
        .filter(|candidate| seen.insert(candidate.clone()))
        .collect()
}

/// Hide only SSH/SCP identity-file arguments from content-transfer checks.
/// The same path elsewhere in the command (for example, as an SCP source)
/// remains visible to the sensitive-path scanner.
pub fn mask_ssh_identity_paths(command: &str) -> String {
    let mut tokens = Vec::new();
    let mut start = None;
    let mut quote = None;
    let mut escaped = false;
    let mut segment = 0usize;
    for (index, character) in command.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if character == '\\' && quote != Some('\'') {
            start.get_or_insert(index);
            escaped = true;
            continue;
        }
        match quote {
            Some(delimiter) if character == delimiter => quote = None,
            Some(_) => {}
            None if character == '\'' || character == '"' => {
                start.get_or_insert(index);
                quote = Some(character);
            }
            None if character.is_whitespace() || matches!(character, ';' | '|' | '&') => {
                if let Some(begin) = start.take() {
                    tokens.push((begin, index, segment));
                }
                if matches!(character, ';' | '|' | '&' | '\n') {
                    segment += 1;
                }
            }
            None => {
                start.get_or_insert(index);
            }
        }
    }
    if quote.is_some() || escaped {
        return command.to_string();
    }
    if let Some(begin) = start {
        tokens.push((begin, command.len(), segment));
    }

    let mut masks = Vec::new();
    let mut current_segment = usize::MAX;
    let mut is_ssh_command = false;
    let mut expects_identity = false;
    for (begin, end, token_segment) in tokens {
        if token_segment != current_segment {
            current_segment = token_segment;
            is_ssh_command = matches!(&command[begin..end], "ssh" | "scp");
            expects_identity = false;
            continue;
        }
        if expects_identity {
            masks.push((begin, end));
            expects_identity = false;
        } else if is_ssh_command && &command[begin..end] == "-i" {
            expects_identity = true;
        }
    }
    let mut masked = command.to_string();
    for (begin, end) in masks.into_iter().rev() {
        masked.replace_range(begin..end, "[SSH_IDENTITY]");
    }
    masked
}

pub(crate) fn is_remote_specification(word: &str) -> bool {
    let token = word.trim_matches(|c| c == '\'' || c == '"');
    let (host, path) = if let Some(bracket_idx) = token.find("]:") {
        (&token[..bracket_idx + 1], &token[bracket_idx + 2..])
    } else {
        let Some((host, path)) = token.split_once(':') else {
            return false;
        };
        (host, path)
    };
    if host.is_empty() || path.is_empty() || host.contains('/') || host.starts_with('~') {
        return false;
    }
    if host.ends_with(']') {
        let (user_opt, bracketed) = match host.split_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, host),
        };
        if let Some(user) = user_opt {
            if user.is_empty()
                || !user
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            {
                return false;
            }
        }
        if !bracketed.starts_with('[') || bracketed.len() < 3 {
            return false;
        }
        let inner = &bracketed[1..bracketed.len() - 1];
        return inner
            .chars()
            .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'));
    }
    host.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '@'))
}

pub fn split_remote_specification(word: &str) -> Option<(&str, &str)> {
    if !is_remote_specification(word) {
        return None;
    }
    let token = word.trim_matches(|c| c == '\'' || c == '"');
    if let Some(bracket_idx) = token.find("]:") {
        Some((&token[..bracket_idx + 1], &token[bracket_idx + 2..]))
    } else {
        token.split_once(':')
    }
}

pub fn simple_config_command_paths(command: &str) -> Result<Vec<String>, String> {
    let trimmed = command.trim();
    if trimmed.is_empty() || trimmed.contains(['|', '*', '&', '$', ';', '>', '<', '`', '\n', '\r'])
    {
        return Err("Refusing to approve a complex shell command.".to_string());
    }
    let words = simple_shell_words(trimmed)?;
    let Some(command_name) = words.first().map(String::as_str) else {
        return Err("Refusing to approve an empty shell command.".to_string());
    };
    if !matches!(command_name, "cat" | "head" | "tail" | "cp" | "rsync" | "scp") {
        return Err("Refusing to approve an unsupported shell command.".to_string());
    }
    let mut paths = Vec::new();
    let mut total_operands = 0usize;
    let mut index = 1usize;
    while index < words.len() {
        let word = &words[index];
        if word.starts_with('-') {
            if matches!(command_name, "head" | "tail") && matches!(word.as_str(), "-n" | "-c") {
                if index + 1 >= words.len() || words[index + 1].starts_with('-') {
                    return Err("Refusing to approve a shell option without its value.".to_string());
                }
                index += 2;
                continue;
            }
            if command_name == "scp"
                && matches!(
                    word.as_str(),
                    "-i" | "-F" | "-o" | "-P" | "-S" | "-J" | "-l"
                )
            {
                if index + 1 >= words.len() || words[index + 1].starts_with('-') {
                    return Err("Refusing to approve a shell option without its value.".to_string());
                }
                index += 2;
                continue;
            }
            if command_name == "rsync"
                && matches!(
                    word.as_str(),
                    "-e" | "--rsh" | "--exclude" | "--include" | "--filter"
                )
            {
                if index + 1 >= words.len() || words[index + 1].starts_with('-') {
                    return Err("Refusing to approve a shell option without its value.".to_string());
                }
                index += 2;
                continue;
            }
            let is_known_flag = match command_name {
                "cat" => matches!(word.as_str(), "-n" | "-b" | "-s" | "-v" | "-e" | "-t" | "-u"),
                "cp" => {
                    word.len() > 1
                        && !word.starts_with("--")
                        && word[1..]
                            .chars()
                            .all(|c| matches!(c, 'a' | 'r' | 'R' | 'p' | 'f' | 'v' | 'i'))
                }
                "scp" => {
                    word.len() > 1
                        && !word.starts_with("--")
                        && word[1..]
                            .chars()
                            .all(|c| matches!(c, 'r' | 'p' | 'q' | 'v' | 'C' | '4' | '6' | 'B' | '1' | '2' | '3'))
                }
                "rsync" => {
                    matches!(
                        word.as_str(),
                        "--progress"
                            | "--partial"
                            | "--delete"
                            | "--delete-before"
                            | "--delete-during"
                            | "--delete-after"
                            | "--delete-excluded"
                    )
                        || (word.len() > 1
                            && !word.starts_with("--")
                            && word[1..]
                                .chars()
                                .all(|c| matches!(c, 'a' | 'v' | 'r' | 'z' | 'P' | 'q' | 'h' | 'u' | 'b' | 'n')))
                }
                _ => false,
            };
            if is_known_flag {
                index += 1;
                continue;
            }
            return Err(
                "Refusing to approve shell options with ambiguous path arguments.".to_string(),
            );
        }
        if matches!(command_name, "scp" | "rsync") && is_remote_specification(word) {
            total_operands += 1;
            index += 1;
            continue;
        }
        if word.contains(':') {
            return Err("Refusing to approve a remote shell path.".to_string());
        }
        if word.is_empty() {
            return Err("Refusing to approve an empty shell path.".to_string());
        }
        total_operands += 1;
        paths.push(word.to_string());
        index += 1;
    }
    if total_operands == 0 {
        return Err("Refusing to approve an empty shell command.".to_string());
    }
    if matches!(command_name, "cp") && (total_operands != 2 || paths.len() != 2) {
        return Err("Refusing to approve a shell command with ambiguous path count.".to_string());
    }
    if matches!(command_name, "scp" | "rsync") && total_operands < 2 {
        return Err("Refusing to approve a shell command with ambiguous path count.".to_string());
    }
    Ok(paths)
}

fn simple_shell_words(command: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    for character in command.chars() {
        match quote {
            Some(delimiter) if character == delimiter => quote = None,
            Some(_) => word.push(character),
            None if matches!(character, '\'' | '"') => quote = Some(character),
            None if character.is_whitespace() => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            None => word.push(character),
        }
    }
    if quote.is_some() {
        return Err("Refusing to approve an unterminated shell quote.".to_string());
    }
    if !word.is_empty() {
        words.push(word);
    }
    Ok(words)
}

#[allow(dead_code)]
pub fn sensitive_path_from_command(command: &str) -> Option<String> {
    sensitive_paths_from_command(command).into_iter().next()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_ascii(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut decoded = String::with_capacity(value.len());
    let mut changed = false;
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
            {
                decoded.push((high << 4 | low) as char);
                changed = true;
                index += 3;
                continue;
            }
        }
        decoded.push(bytes[index] as char);
        index += 1;
    }

    changed.then_some(decoded)
}

fn encoded_path_error(candidate: &str) -> Option<String> {
    let decoded = percent_decode_ascii(candidate)?;
    let normalized = decoded.replace('\\', "/");
    if normalized.starts_with('/') || normalized.split('/').any(|segment| segment == "..") {
        return Some(format!(
            "Refusing to read encoded path traversal outside cwd: {}",
            candidate
        ));
    }
    if is_sensitive_path(&normalized) {
        return Some(format!("Refusing to read sensitive path: {}", candidate));
    }
    None
}

fn nearest_existing_ancestor(path: &Path) -> Option<&Path> {
    let mut current = Some(path);
    while let Some(candidate) = current {
        if candidate.exists() {
            return Some(candidate);
        }
        current = candidate.parent();
    }
    None
}

fn canonical_escape_error(root: &Path, resolved: &Path, candidate: &str) -> Option<String> {
    let root_real = root.canonicalize().ok()?;
    let existing = nearest_existing_ancestor(resolved)?;
    let existing_real = existing.canonicalize().ok()?;
    if existing_real.starts_with(&root_real) {
        None
    } else {
        Some(format!("Refusing to read path outside cwd: {}", candidate))
    }
}

fn expand_home_path(path_str: &str) -> String {
    if let Some(stripped) = path_str.strip_prefix("~/") {
        let home_str = std::env::var("AGENT_HOOKD_HOST_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| home::home_dir().map(|h| h.to_string_lossy().to_string()));
        if let Some(home) = home_str {
            let prefix = if home.ends_with('/') { "" } else { "/" };
            return format!("{}{}{}", home, prefix, stripped);
        }
    } else if path_str == "~" {
        let home_str = std::env::var("AGENT_HOOKD_HOST_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| home::home_dir().map(|h| h.to_string_lossy().to_string()));
        if let Some(home) = home_str {
            return home;
        }
    }
    path_str.to_string()
}

pub fn resolve_project_path(cwd: &str, candidate: &str) -> Result<PathBuf, String> {
    if let Some(message) = encoded_path_error(candidate) {
        return Err(message);
    }

    let root = PathBuf::from(cwd);
    let candidate_expanded = expand_home_path(candidate);
    let resolved = if Path::new(&candidate_expanded).is_absolute() {
        PathBuf::from(&candidate_expanded)
    } else {
        root.join(&candidate_expanded)
    };

    let resolved_str = resolved.to_string_lossy().to_string();
    let resolved_clean = clean_path(&resolved_str);

    let root_str = root.to_string_lossy().to_string();
    let root_clean = clean_path(&root_str);

    if resolved_clean == root_clean
        || (resolved_clean.starts_with(&root_clean)
            && resolved_clean.chars().nth(root_clean.len()) == Some('/'))
    {
        if is_sensitive_path(&resolved_clean) {
            return Err(format!("Refusing to read sensitive path: {}", candidate));
        }
        let resolved_path = PathBuf::from(&resolved_clean);
        if let Some(message) = canonical_escape_error(&root, &resolved_path, candidate) {
            return Err(message);
        }
        return Ok(resolved_path);
    }

    if let Ok(whitelist_raw) = std::env::var("PATH_SAFETY_WHITELIST") {
        let whitelisted_paths: Vec<String> = whitelist_raw
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(expand_home_path)
            .map(|s| clean_path(&s))
            .collect();

        for w_path in whitelisted_paths {
            if resolved_clean == w_path
                || (resolved_clean.starts_with(&w_path)
                    && resolved_clean.chars().nth(w_path.len()) == Some('/'))
            {
                if is_sensitive_path(&resolved_clean) {
                    return Err(format!("Refusing to read sensitive path: {}", candidate));
                }
                let resolved_path = PathBuf::from(&resolved_clean);
                let w_root = PathBuf::from(&w_path);
                if let Some(message) = canonical_escape_error(&w_root, &resolved_path, candidate) {
                    return Err(message);
                }
                return Ok(resolved_path);
            }
        }
    }

    Err(format!("Refusing to read path outside cwd: {}", candidate))
}

pub fn resolve_approved_confirmable_path(cwd: &str, candidate: &str) -> Result<PathBuf, String> {
    if let Some(message) = encoded_path_error(candidate) {
        return Err(message);
    }

    let root = PathBuf::from(cwd);
    let candidate_expanded = expand_home_path(candidate);
    let resolved = if Path::new(&candidate_expanded).is_absolute() {
        PathBuf::from(&candidate_expanded)
    } else {
        root.join(&candidate_expanded)
    };
    let resolved_clean = clean_path(&resolved.to_string_lossy());
    let resolved_path = PathBuf::from(&resolved_clean);

    if classify_sensitive_path(&resolved_clean) == SensitivePathClass::Denied {
        return Err("Refusing to read denied path with scoped approval.".to_string());
    }
    if let Ok(canonical) = resolved_path.canonicalize() {
        if classify_sensitive_path(&canonical.to_string_lossy()) == SensitivePathClass::Denied {
            return Err(
                "Refusing to read scoped-approved path resolving to a sensitive target."
                    .to_string(),
            );
        }
    } else if let Some(existing) = nearest_existing_ancestor(&resolved_path) {
        if let Ok(canonical) = existing.canonicalize() {
            if classify_sensitive_path(&canonical.to_string_lossy()) == SensitivePathClass::Denied {
                return Err(
                    "Refusing to read scoped-approved path below a denied target.".to_string(),
                );
            }
        }
    }

    Ok(resolved_path)
}

pub fn approval_target_for_path(cwd: &str, candidate: &str) -> Result<Option<String>, String> {
    if let Some(message) = encoded_path_error(candidate) {
        return Err(message);
    }
    let normalized = candidate.replace('\\', "/").to_lowercase();
    if normalized.split('/').any(|segment| segment == ".ssh") && normalized.ends_with(".pub") {
        return Ok(None);
    }
    match classify_sensitive_path(candidate) {
        SensitivePathClass::Denied => {
            return Err(format!("Refusing to read sensitive path: {candidate}"))
        }
        SensitivePathClass::Confirmable => {
            resolve_approved_confirmable_path(cwd, candidate)?;
            return Ok(Some(candidate.to_string()));
        }
        SensitivePathClass::Safe => {}
    }
    resolve_approved_confirmable_path(cwd, candidate)?;
    Ok(None)
}

pub fn normalize_path_for_approval(path: &str) -> String {
    let normalized = clean_path(&expand_home_path(path).replace('\\', "/"));
    PathBuf::from(&normalized)
        .canonicalize()
        .map(|canonical| canonical.to_string_lossy().to_string())
        .unwrap_or(normalized)
}

fn clean_path(path: &str) -> String {
    let mut parts = Vec::new();
    for part in path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            parts.pop();
        } else {
            parts.push(part);
        }
    }
    let prefix = if path.starts_with('/') { "/" } else { "" };
    format!("{}{}", prefix, parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_config_and_dotenv_require_approval() {
        assert_eq!(
            classify_sensitive_path("/Users/zq/.ssh/config"),
            SensitivePathClass::Confirmable
        );
        assert_eq!(
            classify_sensitive_path("/project/.env.local"),
            SensitivePathClass::Confirmable
        );
    }

    #[test]
    fn public_examples_are_safe_and_private_keys_are_denied() {
        assert_eq!(
            classify_sensitive_path("/project/.env.example"),
            SensitivePathClass::Safe
        );
        assert_eq!(
            classify_sensitive_path("/Users/zq/.ssh/id_ed25519.pub"),
            SensitivePathClass::Safe
        );
        assert_eq!(
            classify_sensitive_path("/Users/zq/.ssh/id_ed25519"),
            SensitivePathClass::Denied
        );
    }

    #[test]
    fn denied_credential_directories_take_precedence_over_dotenv_names() {
        for directory in [
            ".ssh",
            ".aws",
            ".gnupg",
            ".docker",
            ".kube",
            ".azure",
            ".terraform.d",
        ] {
            for basename in [".env", ".env.local", ".env.example"] {
                assert_eq!(
                    classify_sensitive_path(&format!("/home/user/{directory}/{basename}")),
                    SensitivePathClass::Denied,
                    "{directory}/{basename}"
                );
            }
        }

        assert_eq!(
            classify_sensitive_path("~/.ssh/.env"),
            SensitivePathClass::Denied
        );
        assert_eq!(
            classify_sensitive_path("/home/user/.ssh/config"),
            SensitivePathClass::Confirmable
        );
        assert_eq!(
            classify_sensitive_path("/home/user/.ssh/id_ed25519.pub"),
            SensitivePathClass::Safe
        );
    }

    #[test]
    fn denied_cloud_config_directories_take_precedence_over_dotenv_names() {
        for directory in ["gcloud", "gh", "hub"] {
            for basename in [".env", ".env.local", ".env.example"] {
                assert_eq!(
                    classify_sensitive_path(&format!("/home/user/.config/{directory}/{basename}")),
                    SensitivePathClass::Denied,
                    ".config/{directory}/{basename}"
                );
            }
        }

        assert_eq!(
            classify_sensitive_path("/workspace/project/.env"),
            SensitivePathClass::Confirmable
        );
    }

    #[test]
    fn command_scanning_returns_every_sensitive_path() {
        assert_eq!(
            sensitive_paths_from_command("cp .env ~/.ssh/id_ed25519"),
            vec![".env".to_string(), "~/.ssh/id_ed25519".to_string()]
        );
    }

    #[test]
    fn command_scanning_detects_dequoted_sensitive_literals() {
        assert_eq!(
            sensitive_paths_from_command(r#"cat .e''nv ~/"."ssh/id_ed25''519"#),
            vec![".env".to_string(), "~/.ssh/id_ed25519".to_string()]
        );
    }

    #[test]
    fn command_scanning_ignores_inert_literals_and_remote_scripts() {
        for command in [
            "echo 'cat /etc/shadow'",
            "echo 'cat /etc/shadow' > output.txt",
            "printf 'head /etc/shadow' > example.txt",
            "git log -S 'cat /etc/shadow'",
            "echo \"cat /etc/shadow\"",
            "printf \"rm -rf /\" > output.txt",
            "echo \"$HOME contains cat /etc/shadow\"",
            "rg 'cat /etc/shadow' README.md",
            "ssh host 'cat /etc/shadow'",
            "ssh host \"cat /etc/passwd\" > result.txt",
            "ssh host 'grep foo /var/log/app.log' >> local.log",
            "echo {a,b} 'cat /etc/shadow'",
            "(printf 'cat /etc/shadow')",
            "(ssh host 'cat /etc/shadow')",
        ] {
            assert!(
                sensitive_paths_from_command(command).is_empty(),
                "expected empty sensitive paths for: {command}"
            );
        }

        assert!(sensitive_paths_from_command("cat \"/etc/shadow\"").contains(&"/etc/shadow".to_string()));
        assert!(sensitive_paths_from_command("head '/etc/shadow'").contains(&"/etc/shadow".to_string()));
        assert!(sensitive_paths_from_command("grep foo \"/etc/shadow\"").contains(&"/etc/shadow".to_string()));
        assert!(sensitive_paths_from_command("sh -c 'cat /etc/shadow'").contains(&"/etc/shadow".to_string()));
        assert!(sensitive_paths_from_command("echo 'cat /etc/shadow' | sh").contains(&"/etc/shadow".to_string()));
        assert!(sensitive_paths_from_command("echo {a,b}; cat /etc/shadow").contains(&"/etc/shadow".to_string()));
    }

    #[test]
    fn extract_tool_file_paths_returns_every_recognized_field() {
        let input = Some(std::collections::HashMap::from([
            ("file_path".to_string(), serde_json::json!(".env")),
            ("path".to_string(), serde_json::json!("~/.ssh/id_ed25519")),
        ]));
        assert_eq!(
            extract_tool_file_paths(&input),
            vec![".env".to_string(), "~/.ssh/id_ed25519".to_string()]
        );
    }

    #[cfg(unix)]
    #[test]
    fn scoped_approval_rejects_confirmable_symlink_to_private_key() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!(
            "path-safety-approved-symlink-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let ssh = root.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::write(ssh.join("id_ed25519"), "private").unwrap();
        symlink(ssh.join("id_ed25519"), ssh.join("config")).unwrap();

        let result = resolve_approved_confirmable_path(
            root.to_str().unwrap(),
            ssh.join("config").to_str().unwrap(),
        );
        std::fs::remove_dir_all(root).unwrap();

        assert!(result.is_err());
    }

    #[cfg(unix)]
    #[test]
    fn scoped_approval_rejects_confirmable_symlink_to_credential_store() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!(
            "path-safety-approved-credential-symlink-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let ssh = root.join(".ssh");
        let aws = root.join(".aws");
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::create_dir_all(&aws).unwrap();
        std::fs::write(aws.join("credentials"), "credential").unwrap();
        symlink(aws.join("credentials"), ssh.join("config")).unwrap();

        let result = resolve_approved_confirmable_path(
            root.to_str().unwrap(),
            ssh.join("config").to_str().unwrap(),
        );
        std::fs::remove_dir_all(root).unwrap();

        assert!(result.is_err());
    }

    // ─── is_sensitive_path tests ──────────────────────────────────────────

    #[test]
    fn env_files_detected() {
        assert!(is_sensitive_path("/home/user/.env"));
        assert!(is_sensitive_path("project/.env.local"));
        assert!(is_sensitive_path("project/.env.production"));
        assert!(is_sensitive_path(".env"));
    }

    #[test]
    fn env_example_not_sensitive() {
        assert!(!is_sensitive_path("/home/user/.env.example"));
        assert!(!is_sensitive_path("project/.env.example"));
    }

    #[test]
    fn dotfiles_detected() {
        assert!(is_sensitive_path("/home/user/.netrc"));
        assert!(is_sensitive_path("/home/user/.npmrc"));
        assert!(is_sensitive_path("/home/user/.pypirc"));
        assert!(is_sensitive_path("/home/user/.gitconfig"));
    }

    #[test]
    fn shell_history_detected() {
        assert!(is_sensitive_path("/home/user/.bash_history"));
        assert!(is_sensitive_path("/home/user/.zsh_history"));
    }

    #[test]
    fn ssh_keys_detected() {
        assert!(is_sensitive_path("/home/user/.ssh/id_rsa"));
        assert!(is_sensitive_path("/home/user/.ssh/id_ed25519"));
        assert!(is_sensitive_path("/home/user/.ssh/authorized_keys"));
        assert!(is_sensitive_path("/home/user/.ssh/config"));
        assert!(is_sensitive_path("/home/user/.ssh/known_hosts"));
    }

    #[test]
    fn cert_extensions_detected() {
        assert!(is_sensitive_path("/home/user/server.pem"));
        assert!(is_sensitive_path("/home/user/server.key"));
        assert!(is_sensitive_path("/home/user/cert.p12"));
        assert!(is_sensitive_path("/home/user/cert.pfx"));
    }

    #[test]
    fn aws_directory_detected() {
        assert!(is_sensitive_path("/home/user/.aws/credentials"));
        assert!(is_sensitive_path("/home/user/.aws/config"));
        assert!(is_sensitive_path(".aws/some-file"));
    }

    #[test]
    fn gnupg_directory_detected() {
        assert!(is_sensitive_path("/home/user/.gnupg/secring.gpg"));
    }

    #[test]
    fn system_files_detected() {
        assert!(is_sensitive_path("/etc/shadow"));
        assert!(is_sensitive_path("/etc/sudoers"));
        assert!(is_sensitive_path("/proc/self/environ"));
    }

    // ─── Additional sensitive paths ───────────────────────────────────────

    #[test]
    fn aws_credentials_file_caught() {
        // .aws/credentials IS caught by the .aws segment check:
        assert!(is_sensitive_path("/home/user/.aws/credentials"));
    }

    #[test]
    fn azure_config_detected() {
        assert!(is_sensitive_path("/home/user/.azure/accessTokens.json"));
        assert!(is_sensitive_path("/home/user/.azure/azureProfile.json"));
        assert!(is_sensitive_path("/home/user/.azure/msal_token_cache.json"));
    }

    #[test]
    fn gcloud_config_detected() {
        assert!(is_sensitive_path(
            "/home/user/.config/gcloud/credentials.db"
        ));
        assert!(is_sensitive_path(
            "/home/user/.config/gcloud/application_default_credentials.json"
        ));
    }

    #[test]
    fn database_configs_detected() {
        assert!(is_sensitive_path("/home/user/.pgpass"));
        assert!(is_sensitive_path("/home/user/.my.cnf"));
        assert!(is_sensitive_path("/home/user/.mysql_history"));
        assert!(is_sensitive_path("/home/user/.psql_history"));
    }

    #[test]
    fn docker_config_detected() {
        assert!(is_sensitive_path("/home/user/.docker/config.json"));
    }

    #[test]
    fn kubernetes_config_detected() {
        assert!(is_sensitive_path("/home/user/.kube/config"));
    }

    #[test]
    fn cloud_cli_configs_detected() {
        assert!(is_sensitive_path("/home/user/.config/gh/hosts.yml"));
        assert!(is_sensitive_path("/home/user/.config/hub"));
        assert!(is_sensitive_path(
            "/home/user/.terraform.d/credentials.tfrc.json"
        ));
        assert!(is_sensitive_path("/home/user/.cargo/credentials"));
    }

    #[test]
    fn dotenv_sub_patterns_detected() {
        // .env.development.local should be caught:
        assert!(is_sensitive_path("/home/user/.env.development.local"));
        assert!(is_sensitive_path("/home/user/.env.staging.local"));
    }

    // ─── extract_tool_file_path tests ─────────────────────────────────────

    #[test]
    fn extract_file_path_from_various_keys() {
        let mut m = std::collections::HashMap::new();
        m.insert(
            "file_path".into(),
            serde_json::Value::String("/tmp/a.txt".into()),
        );
        assert_eq!(extract_tool_file_path(&Some(m)), Some("/tmp/a.txt".into()));

        let mut m2 = std::collections::HashMap::new();
        m2.insert(
            "filePath".into(),
            serde_json::Value::String("/tmp/b.txt".into()),
        );
        assert_eq!(extract_tool_file_path(&Some(m2)), Some("/tmp/b.txt".into()));

        let mut m3 = std::collections::HashMap::new();
        m3.insert(
            "path".into(),
            serde_json::Value::String("/tmp/c.txt".into()),
        );
        assert_eq!(extract_tool_file_path(&Some(m3)), Some("/tmp/c.txt".into()));
    }

    #[test]
    fn extract_file_path_empty_or_missing() {
        let m = std::collections::HashMap::new();
        assert_eq!(extract_tool_file_path(&Some(m)), None);

        let mut m2 = std::collections::HashMap::new();
        m2.insert("file_path".into(), serde_json::Value::String("  ".into()));
        assert_eq!(extract_tool_file_path(&Some(m2)), None);
    }

    // ─── clean_path tests ─────────────────────────────────────────────────

    #[test]
    fn clean_path_traversal() {
        // Relative paths: no leading slash preserved
        assert_eq!(clean_path("foo/../../../etc"), "etc");
        assert_eq!(clean_path("foo/./../../etc"), "etc");
        assert_eq!(clean_path("a/b/../../c"), "c");
        assert_eq!(clean_path("a/b/../c/../d"), "a/d");
        // Absolute paths: leading slash preserved
        assert_eq!(clean_path("/foo/../../../etc"), "/etc");
    }

    #[test]
    fn clean_path_dot_segments() {
        assert_eq!(clean_path("/foo/./bar"), "/foo/bar");
        assert_eq!(clean_path("/foo/.//bar"), "/foo/bar");
        assert_eq!(clean_path("/./foo/./bar"), "/foo/bar");
    }

    #[test]
    fn clean_path_empty_and_root() {
        assert_eq!(clean_path(""), "");
        assert_eq!(clean_path("/"), "/");
        assert_eq!(clean_path("//"), "/");
        assert_eq!(clean_path("///"), "/");
    }

    #[test]
    fn clean_path_single_dotdot_from_root() {
        // When traversal exceeds root, parts becomes empty -> returns "/"
        assert_eq!(clean_path("/.."), "/");
        assert_eq!(clean_path("/../../.."), "/");
    }

    #[test]
    fn clean_path_relative_no_traversal() {
        assert_eq!(clean_path("foo/bar"), "foo/bar");
        assert_eq!(clean_path("./foo/bar"), "foo/bar");
    }

    #[test]
    fn clean_path_preserves_leading_slash() {
        assert!(clean_path("/etc/passwd").starts_with('/'));
        assert!(!clean_path("etc/passwd").starts_with('/'));
    }

    // ─── resolve_project_path tests ───────────────────────────────────────

    #[test]
    fn resolve_inside_cwd() {
        let r = resolve_project_path("/home/user/project", "src/main.rs");
        assert!(r.is_ok());
        assert!(r.unwrap().to_string_lossy().contains("src/main.rs"));
    }

    #[test]
    fn resolve_traversal_blocked() {
        assert!(resolve_project_path("/home/user/project", "../etc/passwd").is_err());
        assert!(resolve_project_path("/home/user/project", "foo/../../../etc").is_err());
    }

    #[test]
    fn resolve_absolute_outside_blocked() {
        assert!(resolve_project_path("/home/user/project", "/etc/shadow").is_err());
        assert!(resolve_project_path("/home/user/project", "/tmp/something").is_err());
    }

    #[test]
    fn resolve_dot_segments_stay_inside() {
        let r = resolve_project_path("/home/user/project", "src/../src/main.rs");
        assert!(r.is_ok());
    }

    #[test]
    fn resolve_trailing_slash_traversal_blocked() {
        assert!(resolve_project_path("/home/user/project", "../").is_err());
        assert!(resolve_project_path("/home/user/project", "foo/../../").is_err());
    }

    // ─── URL-encoded path traversal ───────────────────────────────────────

    #[test]
    fn resolve_blocks_url_encoded_traversal() {
        assert!(resolve_project_path("/home/user/project", "%2e%2e/etc/passwd").is_err());
        assert!(resolve_project_path("/home/user/project", "..%2fetc/passwd").is_err());
        assert!(resolve_project_path("/home/user/project", "%2Fetc/passwd").is_err());
    }

    #[test]
    fn resolve_blocks_url_encoded_sensitive_paths() {
        assert!(resolve_project_path("/home/user/project", "%2eenv").is_err());
        assert!(resolve_project_path("/home/user/project", "%2eaws/credentials").is_err());
    }

    // ─── Symlink escape checks ────────────────────────────────────────────

    #[cfg(unix)]
    #[test]
    fn resolve_rejects_existing_symlink_escape() {
        use std::os::unix::fs::symlink;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "ai-memory-path-safety-{}-{}",
            std::process::id(),
            nonce
        ));
        let root = base.join("project");
        let outside = base.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), "secret").unwrap();
        symlink(&outside, root.join("outside-link")).unwrap();

        let result = resolve_project_path(root.to_str().unwrap(), "outside-link/secret.txt");
        let _ = std::fs::remove_dir_all(&base);

        assert!(result.is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn resolve_allows_canonical_equivalent_macos_paths() {
        assert!(resolve_project_path("/var", "/var/log").is_ok());
        assert!(resolve_project_path("/private/var", "/etc/passwd").is_err());
    }

    // ─── Backslash normalization ──────────────────────────────────────────

    #[test]
    fn is_sensitive_path_backslash_normalization() {
        // Windows-style paths should be normalized to forward slashes
        assert!(is_sensitive_path("C:\\Users\\user\\.env"));
        assert!(is_sensitive_path("C:\\Users\\user\\.ssh\\id_rsa"));
    }

    // ─── Case sensitivity ─────────────────────────────────────────────────

    #[test]
    fn is_sensitive_path_case_insensitive() {
        // to_lowercase() is applied, so these should all match
        assert!(is_sensitive_path("/home/user/.SSH/id_rsa"));
        assert!(is_sensitive_path("/home/user/.ENV"));
        assert!(is_sensitive_path("/home/user/.AWS/credentials"));
    }

    // ─── Edge case: sensitive path detection in resolve_project_path ──────

    #[test]
    fn resolve_blocks_sensitive_paths_inside_cwd() {
        assert!(resolve_project_path("/home/user/project", ".env").is_err());
        assert!(resolve_project_path("/home/user/project", ".ssh/id_rsa").is_err());
        assert!(resolve_project_path("/home/user/project", ".aws/credentials").is_err());
    }

    // ─── PATH_SAFETY_WHITELIST & Home Expansion Tests ─────────────────────

    #[test]
    fn test_resolve_path_outside_cwd_blocked_by_default() {
        let _guard = crate::rules::approval::approval_test_lock();
        std::env::remove_var("PATH_SAFETY_WHITELIST");
        std::env::remove_var("AGENT_HOOKD_HOST_HOME");
        let r = resolve_project_path("/home/user/project", "/another/dir/file.txt");
        assert!(r.is_err());
    }

    #[test]
    fn test_resolve_path_outside_cwd_allowed_by_whitelist() {
        let _guard = crate::rules::approval::approval_test_lock();
        std::env::set_var("PATH_SAFETY_WHITELIST", "/another/dir,/var/log");
        std::env::remove_var("AGENT_HOOKD_HOST_HOME");

        let r = resolve_project_path("/home/user/project", "/another/dir/file.txt");
        assert!(r.is_ok());
        assert_eq!(r.unwrap().to_string_lossy(), "/another/dir/file.txt");

        let r2 = resolve_project_path("/home/user/project", "/another/dir/subdir/file.txt");
        assert!(r2.is_ok());
        assert_eq!(
            r2.unwrap().to_string_lossy(),
            "/another/dir/subdir/file.txt"
        );

        let r3 = resolve_project_path("/home/user/project", "/unallowed/file.txt");
        assert!(r3.is_err());

        std::env::remove_var("PATH_SAFETY_WHITELIST");
    }

    #[test]
    fn test_resolve_path_with_host_home_expansion() {
        let _guard = crate::rules::approval::approval_test_lock();
        std::env::set_var("PATH_SAFETY_WHITELIST", "~/allowed-dir");
        std::env::set_var("AGENT_HOOKD_HOST_HOME", "/Users/fakeuser");

        let r = resolve_project_path("/home/user/project", "/Users/fakeuser/allowed-dir/file.txt");
        assert!(r.is_ok());
        assert_eq!(
            r.unwrap().to_string_lossy(),
            "/Users/fakeuser/allowed-dir/file.txt"
        );

        std::env::remove_var("PATH_SAFETY_WHITELIST");
        std::env::remove_var("AGENT_HOOKD_HOST_HOME");
    }

    #[test]
    fn test_resolve_path_with_home_root_whitelist_allows_skills_and_blocks_sensitive() {
        let _guard = crate::rules::approval::approval_test_lock();
        std::env::set_var("PATH_SAFETY_WHITELIST", "~");
        std::env::set_var("AGENT_HOOKD_HOST_HOME", "/Users/zq");

        // Skill path allowed
        let r1 = resolve_project_path(
            "/Users/zq/project",
            "/Users/zq/.codex/skills/.system/openai-docs/SKILL.md",
        );
        assert!(r1.is_ok());

        // Marketplace path allowed
        let r2 = resolve_project_path(
            "/Users/zq/project",
            "/Users/zq/Downloads/zq-dev-marketplace/global-prompts/AGENTS.md",
        );
        assert!(r2.is_ok());

        // Sensitive ssh path BLOCKED even though in ~ whitelist
        let r3 = resolve_project_path("/Users/zq/project", "/Users/zq/.ssh/id_rsa");
        assert!(r3.is_err());
        assert!(r3.unwrap_err().contains("Refusing to read sensitive path"));

        std::env::remove_var("PATH_SAFETY_WHITELIST");
        std::env::remove_var("AGENT_HOOKD_HOST_HOME");
    }

    #[test]
    fn simple_config_commands_parse_safe_quoted_and_multi_path_forms() {
        assert_eq!(
            simple_config_command_paths("cat 'a b' c"),
            Ok(vec!["a b".to_string(), "c".to_string()])
        );
        assert_eq!(
            simple_config_command_paths("head -n 1 a b"),
            Ok(vec!["a".to_string(), "b".to_string()])
        );
        assert_eq!(
            simple_config_command_paths("cp -a source destination"),
            Ok(vec!["source".to_string(), "destination".to_string()])
        );
        assert_eq!(
            simple_config_command_paths("rsync -av source destination"),
            Ok(vec!["source".to_string(), "destination".to_string()])
        );
        assert_eq!(
            simple_config_command_paths("rsync -av source host:/destination"),
            Ok(vec!["source".to_string()])
        );
        assert_eq!(
            simple_config_command_paths("scp .env m2:/tmp/.env"),
            Ok(vec![".env".to_string()])
        );
        assert!(simple_config_command_paths("cp source host:/destination").is_err());
        assert!(simple_config_command_paths("cat .env | head").is_err());
    }

    #[test]
    fn remote_specifications_support_generalized_hosts_and_ipv6() {
        for remote in [
            "host:/tmp/file",
            "user@host:/tmp/file",
            "server.example.com:/tmp/file",
            "alice@server.example.com:/tmp/file",
            "192.168.1.20:/tmp/file",
            "user@192.168.1.20:/tmp/file",
            "user@[2001:db8::1]:/tmp/file",
            "[2001:db8::1]:/tmp/file",
            "[::1]:/tmp/file",
            "user@[::1]:/tmp/file",
        ] {
            assert!(is_remote_specification(remote), "{remote}");
            let scp_cmd = format!("scp .env {remote}");
            assert_eq!(
                simple_config_command_paths(&scp_cmd),
                Ok(vec![".env".to_string()]),
                "{scp_cmd}"
            );
        }

        for not_remote in [
            "local/path:/file",
            "~user:/file",
            ":empty_host",
            "host:",
            "plain_file.txt",
            "[invalid_ipv6:/file",
        ] {
            assert!(!is_remote_specification(not_remote), "{not_remote}");
        }
    }

    #[test]
    fn pub_extension_only_exempts_ssh_public_keys_not_other_sensitive_directories() {
        // SSH public keys are safe
        assert_eq!(
            classify_sensitive_path("/Users/zq/.ssh/id_ed25519.pub"),
            SensitivePathClass::Safe
        );
        assert_eq!(
            classify_sensitive_path("/Users/zq/.ssh/id_rsa.pub"),
            SensitivePathClass::Safe
        );
        assert_eq!(
            classify_sensitive_path("/keys/id_ed25519_work.pub"),
            SensitivePathClass::Safe
        );
        assert_eq!(
            classify_sensitive_path("/keys/id_rsa.pub"),
            SensitivePathClass::Safe
        );

        // Denied credential directories must NOT be bypassed by .pub extension
        assert_eq!(
            classify_sensitive_path("/Users/zq/.aws/credentials.pub"),
            SensitivePathClass::Denied
        );
        assert_eq!(
            classify_sensitive_path("/Users/zq/.gnupg/secring.gpg.pub"),
            SensitivePathClass::Denied
        );
        assert_eq!(
            classify_sensitive_path("/Users/zq/.kube/config.pub"),
            SensitivePathClass::Denied
        );
        assert_eq!(
            classify_sensitive_path("/Users/zq/.docker/config.pub"),
            SensitivePathClass::Denied
        );
    }
}
