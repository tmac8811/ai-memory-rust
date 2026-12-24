//! Hermes native argument translation at the policy backend boundary.
//! No tool allow-list or independent risk decision lives here. Full original
//! arguments remain in the event so the existing approval fingerprint binds
//! even native-ignored parameters.
use policy_core::types::{HookEventName, HookSource, UnifiedHookEvent};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

pub const TARGETS: &str = policy_core::rules::path_safety::HERMES_TARGETS;
const PATH_KEYS: [&str; 6] = [
    "file_path",
    "filePath",
    "path",
    "file",
    "TargetFile",
    "AbsolutePath",
];

fn absolute(candidate: &str, cwd: &Path, home: &Path) -> PathBuf {
    let expanded = if candidate == "~" {
        home.to_path_buf()
    } else if let Some(rest) = candidate.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(candidate)
    };
    let input = if expanded.is_absolute() {
        expanded
    } else {
        cwd.join(expanded)
    };
    let mut clean = PathBuf::new();
    for c in input.components() {
        match c {
            Component::CurDir => (),
            Component::ParentDir => {
                clean.pop();
            }
            _ => {
                clean.push(c.as_os_str());
                // Resolve each existing prefix before interpreting a following
                // `..`: filesystem traversal through a symlink is not lexical.
                if let Ok(real) = clean.canonicalize() {
                    clean = real;
                }
            }
        }
    }
    // Resolve an existing ancestor, including symlinks for a not-yet-created file.
    let mut ancestor = clean.as_path();
    while !ancestor.exists() {
        match ancestor.parent() {
            Some(parent) => ancestor = parent,
            None => break,
        }
    }
    if let Ok(real) = ancestor.canonicalize() {
        if let Ok(rest) = clean.strip_prefix(ancestor) {
            return real.join(rest);
        }
    }
    clean
}

#[cfg(all(test, unix))]
mod path_tests {
    use super::absolute;

    #[test]
    fn symlink_parent_matches_native_filesystem_traversal() {
        let temp = std::env::temp_dir().join(format!(
            "hermes-symlink-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let workspace = temp.join("workspace");
        let elsewhere = temp.join("elsewhere");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::create_dir_all(elsewhere.join("child")).unwrap();
        std::os::unix::fs::symlink(elsewhere.join("child"), workspace.join("link")).unwrap();
        assert_eq!(
            absolute("link/../future.txt", &workspace, &temp),
            elsewhere.canonicalize().unwrap().join("future.txt")
        );
        std::fs::remove_dir_all(temp).unwrap();
    }
}

fn str_arg<'a>(input: &'a HashMap<String, Value>, key: &str) -> Option<&'a str> {
    input
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn find_skills(root: &Path, name: &str, found: &mut Vec<PathBuf>, depth: usize) {
    if depth > 32 {
        return;
    }
    let Ok(entries) = root.read_dir() else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.file_name().is_some_and(|n| n == "SKILL.md")
            && p.parent()
                .and_then(Path::file_name)
                .is_some_and(|n| n == name)
        {
            found.push(p.parent().unwrap().to_path_buf());
        } else if entry.file_type().is_ok_and(|t| t.is_dir()) {
            find_skills(&p, name, found, depth + 1);
        }
    }
}

pub fn prepare_hermes_policy_event(
    event: &mut UnifiedHookEvent,
    hermes_home: &Path,
) -> Result<(), String> {
    if event.source != HookSource::Hermes || event.event != HookEventName::ToolBefore {
        return Ok(());
    }
    let name = event.tool_name.clone().unwrap_or_default();
    let host_home = event
        .get_host_context()
        .and_then(|c| c.home_dir)
        .map(PathBuf::from)
        .or_else(|| hermes_home.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("/"));
    let cwd = event
        .cwd
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| host_home.clone());
    let input = event.tool_input.get_or_insert_with(HashMap::new);
    let original = input.clone();
    // These fields are exclusively derived by this trusted backend.
    input.remove(TARGETS);
    input.remove("__hermes_original_input");
    input.remove("__hermes_original_tool");
    input.insert("__hermes_original_input".into(), json!(original));
    let mut targets = Vec::new();
    match name.as_str() {
        "skill_manage" => {
            let action = str_arg(input, "action").unwrap_or("list");
            if matches!(
                action,
                "create" | "edit" | "patch" | "delete" | "write_file" | "remove_file"
            ) {
                let skill = str_arg(input, "name").ok_or("Hermes skill action requires name")?;
                let root = hermes_home.join("skills");
                let mut dirs = Vec::new();
                if action == "create" {
                    dirs.push(
                        str_arg(input, "category")
                            .map(|cat| root.join(cat))
                            .unwrap_or(root)
                            .join(skill),
                    );
                } else {
                    find_skills(&root, skill, &mut dirs, 0);
                    if dirs.is_empty() {
                        return Err(
                            "Hermes skill target was not found in configured skills root".into(),
                        );
                    }
                }
                for dir in dirs {
                    let target = if action == "delete" {
                        dir
                    } else if matches!(action, "patch" | "write_file" | "remove_file") {
                        dir.join(str_arg(input, "file_path").unwrap_or("SKILL.md"))
                    } else {
                        dir.join("SKILL.md")
                    };
                    targets.push(absolute(&target.to_string_lossy(), &cwd, &host_home));
                }
                for key in PATH_KEYS {
                    input.remove(key);
                }
                input.insert("__hermes_original_input".into(), json!(original));
            }
        }
        "patch" => {
            if let Some(patch) = str_arg(input, "patch") {
                if patch.contains("*** Begin Patch") {
                    for line in patch.lines() {
                        for prefix in [
                            "*** Add File: ",
                            "*** Update File: ",
                            "*** Delete File: ",
                            "*** Move to: ",
                        ] {
                            if let Some(path) = line.strip_prefix(prefix) {
                                targets.push(absolute(path.trim(), &cwd, &host_home));
                            }
                        }
                    }
                    if targets.is_empty() {
                        return Err("Hermes V4A patch contains no target paths".into());
                    }
                    for key in PATH_KEYS {
                        input.remove(key);
                    }
                    input.insert("__hermes_original_input".into(), json!(original));
                }
            }
        }
        "execute_code" => {
            if let Some(code) = str_arg(input, "code") {
                // Same opaque execution boundary as terminal python -c. This
                // cannot prove all Python side effects; nested tool RPC still
                // passes through the normal Hermes hook.
                let command = format!("python3 -c '{}'", code.replace('\'', "'\\''"));
                input.insert("command".into(), json!(command));
                input.insert("__hermes_original_tool".into(), json!(name));
                input.insert("__hermes_original_input".into(), json!(original));
                event.tool_name = Some("terminal".into());
            }
        }
        _ => (), // Current and future tools are judged by the shared backend.
    }
    for key in PATH_KEYS {
        if let Some(path) = input.get(key).and_then(Value::as_str) {
            targets.push(absolute(path, &cwd, &host_home));
        }
    }
    if !targets.is_empty() {
        targets.sort();
        targets.dedup();
        input.insert(
            TARGETS.into(),
            json!(targets
                .iter()
                .map(|p| p.to_string_lossy())
                .collect::<Vec<_>>()),
        );
    }
    Ok(())
}
