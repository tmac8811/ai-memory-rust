fn resolve_build_id() -> String {
    // 1. Prioritize environment variable BUILD_ID
    if let Ok(val) = std::env::var("BUILD_ID") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }

    // 2. Prioritize BUILD_ID file in manifest dir or workspace root
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    let candidates = [
        std::path::Path::new(&manifest_dir).join("BUILD_ID"),
        std::path::Path::new(&manifest_dir).join("../../BUILD_ID"),
        std::path::PathBuf::from("BUILD_ID"),
    ];
    for path in &candidates {
        if let Ok(content) = std::fs::read_to_string(path) {
            let trimmed = content.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }

    // 3. git rev-parse --short HEAD, append -dirty-<hash> if uncommitted changes
    let repo_root = std::process::Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim().to_string());

    let git_commit = std::process::Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if let Some(mut commit) = git_commit {
        let root = repo_root.as_deref().unwrap_or(".");
        let status_out = std::process::Command::new("git")
            .args(["-C", root, "status", "--porcelain"])
            .output()
            .ok();
        let is_dirty = status_out.as_ref().map(|out| !out.stdout.is_empty()).unwrap_or(false);
        if is_dirty {
            let diff_out = std::process::Command::new("git")
                .args(["-C", root, "diff", "HEAD"])
                .output()
                .ok();
            let untracked_out = std::process::Command::new("git")
                .args(["-C", root, "ls-files", "--others", "--exclude-standard"])
                .output()
                .ok();
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            if let Some(d) = diff_out {
                d.stdout.hash(&mut hasher);
            }
            if let Some(s) = status_out {
                s.stdout.hash(&mut hasher);
            }
            if let Some(u) = untracked_out {
                let text = String::from_utf8_lossy(&u.stdout);
                for path in text.lines().filter(|l| !l.trim().is_empty()) {
                    path.trim().hash(&mut hasher);
                    let full_path = std::path::Path::new(root).join(path.trim());
                    if let Ok(content) = std::fs::read(&full_path) {
                        content.hash(&mut hasher);
                    }
                }
            }
            let diff_hash = format!("{:08x}", hasher.finish());
            commit.push_str(&format!("-dirty-{}", &diff_hash[..7]));
        }
        return commit;
    }

    // 4. Fallback to <version>-container, never "unknown"
    let pkg_version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".to_string());
    format!("{}-container", pkg_version)
}

fn main() {
    println!("cargo:rerun-if-env-changed=BUILD_ID");
    println!("cargo:rerun-if-changed=BUILD_ID");
    println!("cargo:rerun-if-changed=../../BUILD_ID");
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    println!("cargo:rerun-if-changed=../../.git/index");

    let build_id = resolve_build_id();
    println!("cargo:rustc-env=BUILD_ID={}", build_id);
    println!("cargo:rustc-env=GIT_COMMIT={}", build_id);
}
