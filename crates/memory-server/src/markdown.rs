use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::OnceLock;

pub fn strip_frontmatter(text: &str) -> String {
    let normalized = text.replace("\r\n", "\n");
    if !normalized.starts_with("---\n") {
        return normalized.trim().to_string();
    }

    if let Some(end) = normalized[4..].find("\n---") {
        let actual_end = 4 + end;
        normalized[actual_end + 4..]
            .trim_start_matches('\n')
            .trim()
            .to_string()
    } else if normalized[4..].starts_with("---") {
        let rest = &normalized[7..];
        rest.trim_start_matches('\n').trim().to_string()
    } else {
        normalized.trim().to_string()
    }
}

pub fn strip_inline_comments(text: &str) -> String {
    static RE_COMMENT: OnceLock<Regex> = OnceLock::new();
    let re = RE_COMMENT.get_or_init(|| Regex::new(r"(?s)<!--.*?-->").unwrap());
    re.replace_all(text, "")
        .lines()
        .map(|l| l.trim_end())
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

pub fn stable_chunk_id(source_path: &str, occurrence: usize, text: &str) -> String {
    let mut hasher = Sha256::new();
    if occurrence == 0 {
        hasher.update(format!("{}\0{}", source_path, text));
    } else {
        hasher.update(format!("{}\0{}\0{}", source_path, occurrence, text));
    }
    let hash_result = hasher.finalize();
    let hex_string = hex::encode(hash_result);

    format!(
        "{}-{}-{}-{}-{}",
        &hex_string[0..8],
        &hex_string[8..12],
        &hex_string[12..16],
        &hex_string[16..20],
        &hex_string[20..32]
    )
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct MarkdownChunk {
    pub id: String,
    pub source: String,
    pub index: usize,
    pub text: String,
}

fn is_list_item(line: &str) -> bool {
    let trimmed = line.trim_start();
    (trimmed.starts_with('-') || trimmed.starts_with('*') || trimmed.starts_with('+'))
        && trimmed[1..].starts_with(char::is_whitespace)
}

fn is_markdown_heading(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.starts_with('#')
        && trimmed
            .split_whitespace()
            .next()
            .is_some_and(|h| !h.is_empty() && h.len() <= 6 && h.chars().all(|c| c == '#'))
}

fn split_list_aware_section(section: &str) -> Vec<String> {
    let lines: Vec<&str> = section.split('\n').collect();
    let list_item_count = lines.iter().filter(|&&line| is_list_item(line)).count();
    if list_item_count <= 1 {
        return vec![section.to_string()];
    }

    let first_line = lines.first().cloned().unwrap_or("");
    let heading = if is_markdown_heading(first_line) {
        first_line
    } else {
        ""
    };
    let body_lines = if !heading.is_empty() {
        &lines[1..]
    } else {
        &lines[..]
    };

    let mut units = Vec::new();
    let mut paragraph = Vec::new();
    let mut list_item = Vec::new();
    let mut in_fence = false;

    fn with_heading(text: &str, heading: &str) -> String {
        if !heading.is_empty() {
            format!("{}\n\n{}", heading, text)
        } else {
            text.to_string()
        }
    }

    fn flush_paragraph(paragraph: &mut Vec<&str>, heading: &str, units: &mut Vec<String>) {
        let text = paragraph.join("\n").trim().to_string();
        paragraph.clear();
        if !text.is_empty() {
            units.push(with_heading(&text, heading));
        }
    }

    fn flush_list_item(list_item: &mut Vec<&str>, heading: &str, units: &mut Vec<String>) {
        let text = list_item.join("\n").trim().to_string();
        list_item.clear();
        if !text.is_empty() {
            units.push(with_heading(&text, heading));
        }
    }

    for &line in body_lines {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
        }

        if !in_fence && is_list_item(line) {
            flush_paragraph(&mut paragraph, heading, &mut units);
            flush_list_item(&mut list_item, heading, &mut units);
            list_item.push(line);
            continue;
        }

        if !in_fence && line.trim().is_empty() {
            flush_list_item(&mut list_item, heading, &mut units);
            flush_paragraph(&mut paragraph, heading, &mut units);
            continue;
        }

        if !list_item.is_empty() {
            list_item.push(line);
        } else {
            paragraph.push(line);
        }
    }

    flush_list_item(&mut list_item, heading, &mut units);
    flush_paragraph(&mut paragraph, heading, &mut units);

    if units.is_empty() {
        vec![section.to_string()]
    } else {
        units
    }
}

fn push_chunk(
    chunks: &mut Vec<MarkdownChunk>,
    seen_texts: &mut HashMap<String, usize>,
    source_path: &str,
    text: &str,
    max_chars: usize,
) {
    let cleaned = strip_inline_comments(text);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return;
    }

    // Skip standalone heading-only chunks with no actual content.
    if trimmed.lines().all(|l| l.trim().is_empty() || is_markdown_heading(l)) {
        return;
    }

    let chars: Vec<char> = trimmed.chars().collect();
    let mut start = 0;
    while start < chars.len() {
        let end = std::cmp::min(start + max_chars, chars.len());
        let part: String = chars[start..end].iter().collect();
        let part_trimmed = part.trim().to_string();
        if !part_trimmed.is_empty() {
            let occ = seen_texts.entry(part_trimmed.clone()).or_insert(0);
            let id = stable_chunk_id(source_path, *occ, &part_trimmed);
            *occ += 1;
            chunks.push(MarkdownChunk {
                id,
                source: source_path.to_string(),
                index: chunks.len(),
                text: part_trimmed,
            });
        }
        start += max_chars;
    }
}

pub fn chunk_markdown(text: &str, source_path: &str, max_chars: usize) -> Vec<MarkdownChunk> {
    let body = strip_frontmatter(text);
    let mut sections = Vec::new();
    let mut current = Vec::new();
    let mut in_fence = false;

    for line in body.split('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
        }
        if !in_fence && is_markdown_heading(line) && !current.is_empty() {
            let section = current.join("\n").trim().to_string();
            if !section.is_empty() {
                sections.push(section);
            }
            current.clear();
        }
        current.push(line);
    }
    let tail = current.join("\n").trim().to_string();
    if !tail.is_empty() {
        sections.push(tail);
    }

    let final_sections = if sections.is_empty() {
        vec![body]
    } else {
        sections
    };

    let mut chunks = Vec::new();
    let mut seen_texts = HashMap::new();
    for section in final_sections {
        for unit in split_list_aware_section(&section) {
            push_chunk(&mut chunks, &mut seen_texts, source_path, &unit, max_chars);
        }
    }

    chunks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strip_frontmatter() {
        let text = "---\nproject: foo\n---\nbody content";
        assert_eq!(strip_frontmatter(text), "body content");
        assert_eq!(strip_frontmatter("---\n---"), "");
        assert_eq!(strip_frontmatter("---\n---\nsome content"), "some content");
    }

    #[test]
    fn test_chunk_markdown_respects_fences_comments_and_stable_ids() {
        let text = "## Section 1\n- item 1 <!-- created_at: 2026-01-01T00:00:00Z -->\n- item 2\n\n```bash\n# comment inside code fence\necho hi\n```";
        let chunks = chunk_markdown(text, "core/current.md", 1200);
        assert_eq!(chunks.len(), 3);
        assert!(!chunks[0].text.contains("<!--"));
        assert!(chunks[2].text.contains("# comment inside code fence"));

        // Inserting a new bullet at top must NOT churn IDs of existing chunks below it.
        let updated = "## Section 1\n- new item\n- item 1 <!-- created_at: 2026-01-01T00:00:00Z -->\n- item 2\n\n```bash\n# comment inside code fence\necho hi\n```";
        let updated_chunks = chunk_markdown(updated, "core/current.md", 1200);
        assert_eq!(updated_chunks[1].id, chunks[0].id);
        assert_eq!(updated_chunks[2].id, chunks[1].id);
    }
}
