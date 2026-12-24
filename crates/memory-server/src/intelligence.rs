use crate::markdown::strip_inline_comments;
use std::collections::HashSet;

fn is_cjk(c: char) -> bool {
    matches!(
        c as u32,
        0x4E00..=0x9FFF | 0x3400..=0x4DBF | 0xF900..=0xFAFF
    )
}

/// Strip markdown heading prefixes (`## Heading\n\n`), list markers, and inline HTML comments
/// to produce a clean canonical fact string for deduplication and matching.
pub fn bare_fact_text(text: &str) -> String {
    let cleaned = strip_inline_comments(text);
    let mut lines = Vec::new();
    for line in cleaned.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#')
            && trimmed
                .split_whitespace()
                .next()
                .is_some_and(|h| !h.is_empty() && h.len() <= 6 && h.chars().all(|c| c == '#'))
        {
            continue;
        }
        let without_bullet = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
            .or_else(|| trimmed.strip_prefix("+ "))
            .unwrap_or(trimmed)
            .trim();
        if !without_bullet.is_empty() {
            lines.push(without_bullet);
        }
    }
    lines.join(" ")
}

/// Normalize fact text to lowercase collapsed whitespace (stripping headings/bullets/comments).
pub fn normalize_text(text: &str) -> String {
    bare_fact_text(text)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Generic bilingual tokenizer: extracts ASCII alphanumeric tokens (len >= 2) plus CJK characters and bi-grams.
pub fn lexical_tokens(text: &str) -> HashSet<String> {
    let mut tokens = HashSet::new();
    let lower = bare_fact_text(text).to_lowercase();
    let mut ascii_buf = String::new();
    let mut cjk_chars: Vec<char> = Vec::new();

    for ch in lower.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            ascii_buf.push(ch);
            if !cjk_chars.is_empty() {
                push_cjk_tokens(&cjk_chars, &mut tokens);
                cjk_chars.clear();
            }
        } else if is_cjk(ch) {
            if !ascii_buf.is_empty() {
                push_ascii_token(&ascii_buf, &mut tokens);
                ascii_buf.clear();
            }
            cjk_chars.push(ch);
        } else {
            if !ascii_buf.is_empty() {
                push_ascii_token(&ascii_buf, &mut tokens);
                ascii_buf.clear();
            }
            if !cjk_chars.is_empty() {
                push_cjk_tokens(&cjk_chars, &mut tokens);
                cjk_chars.clear();
            }
        }
    }
    if !ascii_buf.is_empty() {
        push_ascii_token(&ascii_buf, &mut tokens);
    }
    if !cjk_chars.is_empty() {
        push_cjk_tokens(&cjk_chars, &mut tokens);
    }
    tokens
}

fn push_ascii_token(raw: &str, tokens: &mut HashSet<String>) {
    let trimmed = raw.trim_matches(|c| c == '-' || c == '_');
    if trimmed.len() >= 2 && !is_stopword(trimmed) {
        tokens.insert(trimmed.to_string());
    }
}

fn push_cjk_tokens(chars: &[char], tokens: &mut HashSet<String>) {
    if chars.len() == 1 {
        let s: String = chars.iter().collect();
        if !is_cjk_stopword(&s) {
            tokens.insert(s);
        }
        return;
    }
    for win in chars.windows(2) {
        tokens.insert(win.iter().collect());
    }
}

fn is_stopword(token: &str) -> bool {
    matches!(
        token,
        "the" | "and" | "for" | "with" | "that" | "this" | "from" | "into" | "are" | "was" | "use"
    )
}

fn is_cjk_stopword(token: &str) -> bool {
    matches!(token, "的" | "了" | "在" | "是" | "我" | "和" | "就" | "都" | "要")
}

/// Generic lexical overlap ratio in [0.0, 1.0] between query and candidate text.
pub fn lexical_overlap_score(query: &str, candidate: &str) -> f32 {
    let q_tokens = lexical_tokens(query);
    if q_tokens.is_empty() {
        return 0.0;
    }
    let c_tokens = lexical_tokens(candidate);
    if c_tokens.is_empty() {
        return 0.0;
    }
    let hits = q_tokens.iter().filter(|t| c_tokens.contains(*t)).count();
    let ratio = hits as f32 / q_tokens.len() as f32;

    let q_norm = normalize_text(query);
    let c_norm = normalize_text(candidate);
    if q_norm.chars().count() >= 3 && c_norm.contains(&q_norm) {
        (ratio + 0.35).min(1.0)
    } else {
        ratio
    }
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0f32;
    let mut norm_a = 0.0f32;
    let mut norm_b = 0.0f32;
    for (x, y) in a.iter().zip(b.iter()) {
        dot += x * y;
        norm_a += x * x;
        norm_b += y * y;
    }
    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom > 0.0 {
        dot / denom
    } else {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_strips_headings_bullets_and_comments() {
        let a = "## Preferences\n\n- Use rustls for HTTP <!-- created_at: 2026-10-01T00:00:00Z -->";
        let b = "use   rustls  for   HTTP";
        assert_eq!(normalize_text(a), normalize_text(b));
    }

    #[test]
    fn lexical_overlap_handles_english_and_chinese() {
        assert!(lexical_overlap_score("Docker 镜像体积", "优化 Docker 镜像体积到 20MB") > 0.7);
        assert!(lexical_overlap_score("completely unrelated", "使用 rustls 连接") == 0.0);
    }
}
