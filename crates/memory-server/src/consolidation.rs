use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use chrono::Utc;
use serde::Serialize;
use tokio::sync::Mutex;

use crate::intelligence::{bare_fact_text, lexical_overlap_score, normalize_text};
use crate::markdown::{chunk_markdown, strip_frontmatter};
use crate::ollama::OllamaClient;
use crate::qdrant::{MemoryMatch, QdrantClient, GLOBAL_MEMORY_PROJECT, GLOBAL_MEMORY_SOURCE};
use crate::sanitize::{
    contains_likely_secret, is_private_key_block_end, is_private_key_block_start,
};
use crate::sync::files::{list_markdown_files, sha256_bytes};
use crate::sync::state::{read_sync_state, write_sync_state};

pub const ACTIVE_CORE_PROJECT: &str = GLOBAL_MEMORY_PROJECT;
pub const CORE_RELATIVE_PATH: &str = GLOBAL_MEMORY_SOURCE;

fn global_memory_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

pub fn core_markdown_path(output_dir: &str) -> PathBuf {
    Path::new(output_dir).join(CORE_RELATIVE_PATH)
}

fn default_core_markdown() -> String {
    let now = Utc::now().to_rfc3339();
    format!(
        "---\nsource: {CORE_RELATIVE_PATH}\nproject: {ACTIVE_CORE_PROJECT}\nconfirmed: true\ncreated_at: {now}\n---\n\n# Global Preferences\n\n## Preferences\n"
    )
}

fn read_core_markdown_or_default(path: &Path) -> Result<String, String> {
    match fs::read_to_string(path) {
        Ok(content) => Ok(content),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(default_core_markdown()),
        Err(err) => Err(format!("failed to read {}: {err}", path.display())),
    }
}

fn atomic_write_file(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
    }
    let pid = std::process::id();
    let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let tmp_path = path.with_extension(format!("md.{pid}.{nanos}.tmp"));
    fs::write(&tmp_path, content)
        .map_err(|e| format!("failed to write temp file {}: {e}", tmp_path.display()))?;
    fs::rename(&tmp_path, path)
        .map_err(|e| format!("failed to replace {}: {e}", path.display()))?;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncIndexReport {
    pub reindexed: bool,
    pub chunks_indexed: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AddMemoryResult {
    pub ok: bool,
    pub added: bool,
    pub duplicate: bool,
    pub indexed: bool,
    pub fact: String,
    pub section: String,
    pub file_path: String,
    pub degraded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub degradation_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsolidateResult {
    pub ok: bool,
    pub dry_run: bool,
    pub scanned_files: usize,
    pub added: usize,
    pub duplicates: usize,
    pub rejected_secrets: usize,
    pub indexed: bool,
    pub degraded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub degradation_reason: Option<String>,
    pub added_facts: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchMemoriesResult {
    pub matches: Vec<MemoryMatch>,
    pub degraded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub degradation_reason: Option<String>,
}

fn parse_existing_fact_keys(markdown: &str) -> HashSet<String> {
    let body = strip_frontmatter(markdown);
    let mut keys = HashSet::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let fact = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
            .or_else(|| trimmed.strip_prefix("+ "))
            .unwrap_or(trimmed);
        let key = normalize_text(fact);
        if !key.is_empty() {
            keys.insert(key);
        }
    }
    keys
}

fn append_bullets_to_section(existing: &str, section: &str, new_facts: &[String]) -> String {
    if new_facts.is_empty() {
        return existing.to_string();
    }
    let normalized = existing.replace("\r\n", "\n");
    let target_heading = format!("## {}", section.trim().trim_start_matches('#').trim());
    let mut lines: Vec<String> = normalized.lines().map(|s| s.to_string()).collect();

    if let Some(heading_idx) = lines
        .iter()
        .position(|line| line.trim().eq_ignore_ascii_case(&target_heading))
    {
        let mut insert_at = heading_idx + 1;
        while insert_at < lines.len() {
            let trimmed = lines[insert_at].trim();
            if trimmed.starts_with("## ") || trimmed.starts_with("# ") {
                break;
            }
            insert_at += 1;
        }
        // Insert before trailing blank lines inside this section
        while insert_at > heading_idx + 1 && lines[insert_at - 1].trim().is_empty() {
            insert_at -= 1;
        }
        for (offset, fact) in new_facts.iter().enumerate() {
            lines.insert(insert_at + offset, format!("- {fact}"));
        }
    } else {
        while lines.last().is_some_and(|l| l.trim().is_empty()) {
            lines.pop();
        }
        if !lines.is_empty() {
            lines.push(String::new());
        }
        lines.push(target_heading);
        for fact in new_facts {
            lines.push(format!("- {fact}"));
        }
    }

    let mut out = lines.join("\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn clean_candidate_fact(raw: &str) -> String {
    bare_fact_text(raw)
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

async fn check_semantic_duplicate(
    fact: &str,
    semantic_dup_threshold: f32,
    ollama: &OllamaClient,
    qdrant: &QdrantClient,
) -> Option<bool> {
    if semantic_dup_threshold >= 0.999 {
        return Some(false);
    }
    let vector = ollama.embed(fact).await.ok()?;
    let matches = qdrant.search_global(vector, 3).await.ok()?;
    let candidate_key = normalize_text(fact);
    for m in matches {
        if m.score >= semantic_dup_threshold {
            let match_key = normalize_text(&m.text);
            if !match_key.is_empty() && (match_key == candidate_key || m.score >= semantic_dup_threshold) {
                return Some(true);
            }
        }
    }
    Some(false)
}

async fn sync_global_core_index_locked(
    output_dir: &str,
    state_path: &str,
    ollama: &OllamaClient,
    qdrant: &QdrantClient,
) -> Result<SyncIndexReport, String> {
    let core_path = core_markdown_path(output_dir);
    let content = match fs::read_to_string(&core_path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(SyncIndexReport {
                reindexed: false,
                chunks_indexed: 0,
            });
        }
        Err(e) => return Err(format!("failed to read {}: {e}", core_path.display())),
    };

    let content_sha = sha256_bytes(content.as_bytes());
    let mut state = read_sync_state(state_path).unwrap_or_default();
    let chunks = chunk_markdown(&content, CORE_RELATIVE_PATH, 1200);

    if state.core_sha256.as_deref() == Some(content_sha.as_str()) {
        if chunks.is_empty() {
            return Ok(SyncIndexReport {
                reindexed: false,
                chunks_indexed: 0,
            });
        }
        if let Ok(count) = qdrant.points_count().await {
            if count > 0 {
                return Ok(SyncIndexReport {
                    reindexed: false,
                    chunks_indexed: 0,
                });
            }
        }
    }

    let texts: Vec<String> = chunks.iter().map(|c| c.text.clone()).collect();
    let vectors = ollama
        .embed_batch(&texts)
        .await
        .map_err(|e| format!("embedding failed: {e}"))?;
    let indexed = qdrant
        .replace_global_memories(chunks, vectors)
        .await
        .map_err(|e| format!("qdrant reindex failed: {e}"))?;

    state.core_sha256 = Some(content_sha);
    state.last_indexed_at = Some(Utc::now().to_rfc3339());
    if let Err(e) = write_sync_state(state_path, &state) {
        eprintln!("[memory] warning: failed to update sync state {}: {e}", state_path);
    }

    Ok(SyncIndexReport {
        reindexed: true,
        chunks_indexed: indexed,
    })
}

pub async fn sync_global_core_index(
    output_dir: &str,
    state_path: &str,
    ollama: &OllamaClient,
    qdrant: &QdrantClient,
) -> Result<SyncIndexReport, String> {
    let _guard = global_memory_lock().lock().await;
    sync_global_core_index_locked(output_dir, state_path, ollama, qdrant).await
}

/// Immediately add a global memory bullet to `core/current.md` and sync Qdrant.
/// If Ollama/Qdrant is unavailable, `core/current.md` is still persisted cleanly and `degraded` is reported.
pub async fn add_global_memory(
    output_dir: &str,
    state_path: &str,
    raw_text: &str,
    section_hint: Option<&str>,
    semantic_dup_threshold: f32,
    ollama: &OllamaClient,
    qdrant: &QdrantClient,
) -> Result<AddMemoryResult, String> {
    let fact = clean_candidate_fact(raw_text);
    if fact.is_empty() {
        return Err("text is required".to_string());
    }
    if contains_likely_secret(raw_text) || contains_likely_secret(&fact) {
        return Err("refused to store likely secret or credential in memory".to_string());
    }

    let section = section_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Preferences")
        .to_string();

    let _guard = global_memory_lock().lock().await;
    let core_path = core_markdown_path(output_dir);
    let existing = read_core_markdown_or_default(&core_path)?;
    let existing_keys = parse_existing_fact_keys(&existing);
    let key = normalize_text(&fact);

    if existing_keys.contains(&key) {
        return Ok(AddMemoryResult {
            ok: true,
            added: false,
            duplicate: true,
            indexed: false,
            fact,
            section,
            file_path: core_path.to_string_lossy().to_string(),
            degraded: false,
            degradation_reason: None,
        });
    }

    if check_semantic_duplicate(&fact, semantic_dup_threshold, ollama, qdrant).await == Some(true)
    {
        return Ok(AddMemoryResult {
            ok: true,
            added: false,
            duplicate: true,
            indexed: false,
            fact,
            section,
            file_path: core_path.to_string_lossy().to_string(),
            degraded: false,
            degradation_reason: None,
        });
    }

    let updated = append_bullets_to_section(&existing, &section, std::slice::from_ref(&fact));
    atomic_write_file(&core_path, &updated)?;

    match sync_global_core_index_locked(output_dir, state_path, ollama, qdrant).await {
        Ok(_) => Ok(AddMemoryResult {
            ok: true,
            added: true,
            duplicate: false,
            indexed: true,
            fact,
            section,
            file_path: core_path.to_string_lossy().to_string(),
            degraded: false,
            degradation_reason: None,
        }),
        Err(reason) => Ok(AddMemoryResult {
            ok: true,
            added: true,
            duplicate: false,
            indexed: false,
            fact,
            section,
            file_path: core_path.to_string_lossy().to_string(),
            degraded: true,
            degradation_reason: Some(reason),
        }),
    }
}

/// Absorb any pending `inbox/*.md` candidates into `core/current.md`, deduplicate, and sync Qdrant.
pub async fn consolidate_global_memory(
    output_dir: &str,
    state_path: &str,
    dry_run: bool,
    ollama: &OllamaClient,
    qdrant: &QdrantClient,
) -> Result<ConsolidateResult, String> {
    let _guard = global_memory_lock().lock().await;
    let core_path = core_markdown_path(output_dir);
    let existing = read_core_markdown_or_default(&core_path)?;
    let mut existing_keys = parse_existing_fact_keys(&existing);

    let inbox_dir = Path::new(output_dir).join("inbox");
    let inbox_files = list_markdown_files(&inbox_dir).unwrap_or_default();
    let scanned_files = inbox_files.len();

    let mut added_facts = Vec::new();
    let mut duplicates = 0usize;
    let mut rejected_secrets = 0usize;
    let mut processed_files = Vec::new();

    for file in &inbox_files {
        let Ok(raw) = fs::read_to_string(file) else {
            continue;
        };
        let body = strip_frontmatter(&raw);
        let mut in_pem_key_block = false;
        let mut in_putty_key_block = false;
        for line in body.lines() {
            let trimmed = line.trim();
            if in_pem_key_block {
                if is_private_key_block_end(trimmed) {
                    in_pem_key_block = false;
                }
                continue;
            }
            if in_putty_key_block {
                if trimmed.is_empty()
                    || trimmed.starts_with('#')
                    || trimmed.starts_with("- ")
                    || trimmed.starts_with("* ")
                    || trimmed.starts_with("+ ")
                {
                    in_putty_key_block = false;
                } else {
                    continue;
                }
            }
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if is_private_key_block_start(trimmed) {
                rejected_secrets += 1;
                if trimmed.to_ascii_lowercase().contains("putty-user-key-file-") {
                    in_putty_key_block = true;
                } else if !is_private_key_block_end(trimmed) {
                    in_pem_key_block = true;
                }
                continue;
            }
            let fact = clean_candidate_fact(trimmed);
            if fact.is_empty() {
                continue;
            }
            if contains_likely_secret(trimmed) || contains_likely_secret(&fact) {
                rejected_secrets += 1;
                continue;
            }
            let key = normalize_text(&fact);
            if existing_keys.contains(&key) {
                duplicates += 1;
                continue;
            }
            existing_keys.insert(key);
            added_facts.push(fact);
        }
        processed_files.push(file.clone());
    }

    if dry_run {
        return Ok(ConsolidateResult {
            ok: true,
            dry_run: true,
            scanned_files,
            added: added_facts.len(),
            duplicates,
            rejected_secrets,
            indexed: false,
            degraded: false,
            degradation_reason: None,
            added_facts,
        });
    }

    if !added_facts.is_empty() || !core_path.exists() {
        let updated = append_bullets_to_section(&existing, "Preferences", &added_facts);
        atomic_write_file(&core_path, &updated)?;
    }

    for file in processed_files {
        let _ = fs::remove_file(file);
    }

    match sync_global_core_index_locked(output_dir, state_path, ollama, qdrant).await {
        Ok(report) => Ok(ConsolidateResult {
            ok: true,
            dry_run: false,
            scanned_files,
            added: added_facts.len(),
            duplicates,
            rejected_secrets,
            indexed: report.reindexed || report.chunks_indexed > 0,
            degraded: false,
            degradation_reason: None,
            added_facts,
        }),
        Err(reason) => Ok(ConsolidateResult {
            ok: true,
            dry_run: false,
            scanned_files,
            added: added_facts.len(),
            duplicates,
            rejected_secrets,
            indexed: false,
            degraded: true,
            degradation_reason: Some(reason),
            added_facts,
        }),
    }
}

/// Rank and deduplicate vector matches using dense score + generic lexical overlap.
pub fn rank_and_filter_matches(
    query: &str,
    candidates: Vec<MemoryMatch>,
    limit: usize,
    min_score: f32,
) -> Vec<MemoryMatch> {
    let mut scored: Vec<(f32, MemoryMatch)> = candidates
        .into_iter()
        .filter(|m| {
            let bare = bare_fact_text(&m.text);
            !bare.is_empty()
        })
        .filter_map(|m| {
            let lex = lexical_overlap_score(query, &m.text);
            let strong_semantic = m.score >= (min_score + 0.10).min(0.60);
            let supported_semantic = m.score >= min_score && lex > 0.0;
            if !strong_semantic && !supported_semantic && lex < 0.45 {
                return None;
            }
            let combined = m.score + 0.08 * lex;
            Some((combined, m))
        })
        .collect();

    scored.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                b.1.score
                    .partial_cmp(&a.1.score)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    });

    let mut seen = HashSet::new();
    let mut result = Vec::new();
    for (_, m) in scored {
        let key = normalize_text(&m.text);
        if !key.is_empty() && seen.insert(key) {
            result.push(m);
            if result.len() >= limit {
                break;
            }
        }
    }
    result
}

/// In-process lexical fallback over `core/current.md` when Ollama or Qdrant is unreachable.
pub fn lexical_fallback_search(output_dir: &str, query: &str, limit: usize) -> Vec<MemoryMatch> {
    let core_path = core_markdown_path(output_dir);
    let Ok(content) = fs::read_to_string(core_path) else {
        return Vec::new();
    };
    let chunks = chunk_markdown(&content, CORE_RELATIVE_PATH, 1200);
    let mut scored: Vec<(f32, MemoryMatch)> = chunks
        .into_iter()
        .filter_map(|chunk| {
            let overlap = lexical_overlap_score(query, &chunk.text);
            if overlap <= 0.05 {
                return None;
            }
            Some((
                overlap,
                MemoryMatch {
                    score: overlap,
                    text: chunk.text,
                    source: CORE_RELATIVE_PATH.to_string(),
                    project: ACTIVE_CORE_PROJECT.to_string(),
                    memory_type: None,
                    priority: 1,
                },
            ))
        })
        .collect();

    scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (_, m) in scored {
        let key = normalize_text(&m.text);
        if !key.is_empty() && seen.insert(key) {
            out.push(m);
            if out.len() >= limit {
                break;
            }
        }
    }
    out
}

/// Search global memories with vector recall + automatic offline lexical fallback over `core/current.md`.
pub async fn search_global_memories(
    output_dir: &str,
    query: &str,
    limit: usize,
    min_score: f32,
    candidate_limit: usize,
    ollama: &OllamaClient,
    qdrant: &QdrantClient,
) -> Result<SearchMemoriesResult, String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err("query is required".to_string());
    }

    match ollama.embed(trimmed).await {
        Ok(vector) => match qdrant.search_global(vector, candidate_limit.max(limit)).await {
            Ok(raw_matches) => {
                let matches = rank_and_filter_matches(trimmed, raw_matches, limit, min_score);
                Ok(SearchMemoriesResult {
                    matches,
                    degraded: false,
                    degradation_reason: None,
                })
            }
            Err(err) => {
                let fallback = lexical_fallback_search(output_dir, trimmed, limit);
                Ok(SearchMemoriesResult {
                    matches: fallback,
                    degraded: true,
                    degradation_reason: Some(format!("qdrant unavailable ({err}); used local lexical fallback")),
                })
            }
        },
        Err(err) => {
            let fallback = lexical_fallback_search(output_dir, trimmed, limit);
            Ok(SearchMemoriesResult {
                matches: fallback,
                degraded: true,
                degradation_reason: Some(format!("ollama unavailable ({err}); used local lexical fallback")),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ai-memory-consolidation-{label}-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn one_step_add_writes_immediately_dedups_and_survives_offline_qdrant() {
        let dir = temp_dir("one-step");
        let output_dir = dir.join("out");
        let state_path = dir.join("state.json");
        let offline_ollama = OllamaClient::new("http://127.0.0.1:1".into(), "mock".into(), Duration::from_millis(150));
        let offline_qdrant = QdrantClient::new("http://127.0.0.1:1".into(), "ai_memory".into(), 2, Duration::from_millis(150));

        let added = add_global_memory(
            output_dir.to_str().unwrap(),
            state_path.to_str().unwrap(),
            "Always build static musl containers under 25MB",
            None,
            0.88,
            &offline_ollama,
            &offline_qdrant,
        )
        .await
        .unwrap();
        assert!(added.ok && added.added && added.degraded && !added.indexed);

        // Duplicate add must be ignored cleanly
        let dup = add_global_memory(
            output_dir.to_str().unwrap(),
            state_path.to_str().unwrap(),
            "  always build static musl containers under 25MB ",
            None,
            0.88,
            &offline_ollama,
            &offline_qdrant,
        )
        .await
        .unwrap();
        assert!(dup.ok && !dup.added && dup.duplicate);

        // Offline lexical fallback immediately finds the newly added global memory!
        let search = search_global_memories(
            output_dir.to_str().unwrap(),
            "static musl containers",
            5,
            0.45,
            10,
            &offline_ollama,
            &offline_qdrant,
        )
        .await
        .unwrap();
        assert!(search.degraded);
        assert_eq!(search.matches.len(), 1);
        assert!(search.matches[0].text.contains("static musl containers"));

        // Secrets must be refused
        assert!(add_global_memory(
            output_dir.to_str().unwrap(),
            state_path.to_str().unwrap(),
            "OPENAI_API_KEY=sk-123456789012345678901234",
            None,
            0.88,
            &offline_ollama,
            &offline_qdrant,
        )
        .await
        .is_err());

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn consolidate_absorbs_inbox_and_skips_secrets() {
        let dir = temp_dir("inbox");
        let output_dir = dir.join("out");
        let inbox = output_dir.join("inbox");
        fs::create_dir_all(&inbox).unwrap();
        fs::write(
            inbox.join("note.md"),
            "- Prefer rustls over OpenSSL\n- API_KEY=sk-123456789012345678901234\n",
        )
        .unwrap();
        let state_path = dir.join("state.json");
        let offline_ollama = OllamaClient::new("http://127.0.0.1:1".into(), "mock".into(), Duration::from_millis(150));
        let offline_qdrant = QdrantClient::new("http://127.0.0.1:1".into(), "ai_memory".into(), 2, Duration::from_millis(150));

        let dry = consolidate_global_memory(
            output_dir.to_str().unwrap(),
            state_path.to_str().unwrap(),
            true,
            &offline_ollama,
            &offline_qdrant,
        )
        .await
        .unwrap();
        assert_eq!(dry.added, 1);
        assert_eq!(dry.rejected_secrets, 1);
        assert!(inbox.join("note.md").exists());

        let apply = consolidate_global_memory(
            output_dir.to_str().unwrap(),
            state_path.to_str().unwrap(),
            false,
            &offline_ollama,
            &offline_qdrant,
        )
        .await
        .unwrap();
        assert_eq!(apply.added, 1);
        assert!(!inbox.join("note.md").exists());
        let core_text = fs::read_to_string(core_markdown_path(output_dir.to_str().unwrap())).unwrap();
        assert!(core_text.contains("Prefer rustls over OpenSSL"));
        assert!(!core_text.contains("sk-1234567890"));

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn unreadable_core_markdown_does_not_overwrite_existing_bytes() {
        let dir = temp_dir("unreadable-core");
        let output_dir = dir.join("out");
        let inbox = output_dir.join("inbox");
        let core_path = core_markdown_path(output_dir.to_str().unwrap());
        fs::create_dir_all(core_path.parent().unwrap()).unwrap();
        fs::create_dir_all(&inbox).unwrap();
        let original = b"\xff\xfeexisting memory bytes";
        fs::write(&core_path, original).unwrap();
        let inbox_file = inbox.join("note.md");
        fs::write(&inbox_file, "- Safe memory entry\n").unwrap();

        let state_path = dir.join("state.json");
        let offline_ollama = OllamaClient::new("http://127.0.0.1:1".into(), "mock".into(), Duration::from_millis(150));
        let offline_qdrant = QdrantClient::new("http://127.0.0.1:1".into(), "ai_memory".into(), 2, Duration::from_millis(150));

        assert!(add_global_memory(
            output_dir.to_str().unwrap(),
            state_path.to_str().unwrap(),
            "New memory entry",
            None,
            0.88,
            &offline_ollama,
            &offline_qdrant,
        )
        .await
        .is_err());
        assert_eq!(fs::read(&core_path).unwrap(), original);

        assert!(consolidate_global_memory(
            output_dir.to_str().unwrap(),
            state_path.to_str().unwrap(),
            false,
            &offline_ollama,
            &offline_qdrant,
        )
        .await
        .is_err());
        assert_eq!(fs::read(&core_path).unwrap(), original);
        assert!(inbox_file.exists());

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn multiline_private_keys_are_rejected_in_add_and_consolidate() {
        let dir = temp_dir("multiline-keys");
        let output_dir = dir.join("out");
        let inbox = output_dir.join("inbox");
        fs::create_dir_all(&inbox).unwrap();
        fs::write(
            inbox.join("keys.md"),
            concat!(
                "- Keep responses concise\n",
                "-----BEGIN OPENSSH PRIVATE KEY-----\n",
                "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n",
                "AAAAAw==\n",
                "-----END OPENSSH PRIVATE KEY-----\n",
                "-----BEGIN PGP PRIVATE KEY BLOCK-----\n",
                "Version: GnuPG\n",
                "lQOYBF==\n",
                "-----END PGP PRIVATE KEY BLOCK-----\n",
                "PuTTY-User-Key-File-2: ssh-rsa\n",
                "Encryption: none\n",
                "Private-Lines: 1\n",
                "AAAAB3NzaC1yc2E=\n",
                "- Prefer dark mode\n",
                "-----BEGIN RSA PRIVATE KEY-----\n",
                "MIIEowIBAAKCAQEA_TRUNCATED\n",
            ),
        )
        .unwrap();
        let state_path = dir.join("state.json");
        let offline_ollama = OllamaClient::new("http://127.0.0.1:1".into(), "mock".into(), Duration::from_millis(150));
        let offline_qdrant = QdrantClient::new("http://127.0.0.1:1".into(), "ai_memory".into(), 2, Duration::from_millis(150));

        let res = consolidate_global_memory(
            output_dir.to_str().unwrap(),
            state_path.to_str().unwrap(),
            false,
            &offline_ollama,
            &offline_qdrant,
        )
        .await
        .unwrap();
        assert_eq!(res.added, 2);
        assert_eq!(res.rejected_secrets, 4);
        let core_text = fs::read_to_string(core_markdown_path(output_dir.to_str().unwrap())).unwrap();
        assert!(core_text.contains("Keep responses concise"));
        assert!(core_text.contains("Prefer dark mode"));
        for forbidden in [
            "BEGIN OPENSSH",
            "END OPENSSH",
            "b3BlbnNzaC1rZXktdjE",
            "AAAAAw==",
            "BEGIN PGP",
            "Version: GnuPG",
            "lQOYBF==",
            "PuTTY-User-Key-File",
            "AAAAB3NzaC1yc2E=",
            "BEGIN RSA",
            "MIIEowIBAAKCAQEA_TRUNCATED",
        ] {
            assert!(!core_text.contains(forbidden), "leaked secret fragment: {forbidden}");
        }

        for sample in [
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA==\n-----END OPENSSH PRIVATE KEY-----",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBF==\n-----END PGP PRIVATE KEY BLOCK-----",
            "PuTTY-User-Key-File-2: ssh-rsa\nAAAAB3==",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA",
        ] {
            assert!(add_global_memory(
                output_dir.to_str().unwrap(),
                state_path.to_str().unwrap(),
                sample,
                None,
                0.88,
                &offline_ollama,
                &offline_qdrant,
            )
            .await
            .is_err());
        }

        let _ = fs::remove_dir_all(dir);
    }
}
