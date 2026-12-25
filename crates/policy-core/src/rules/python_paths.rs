//! Bounded, non-executing recognition of ordinary Python file calls. This is
//! intentionally not a Python evaluator: computed paths and arbitrary helpers
//! remain outside static analysis. Comments and displayed strings are inert.
use std::collections::HashMap;

use super::risk_gate::SensitiveFileUse;

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Name(String),
    Text(String),
    Symbol(char),
}

fn tokens(code: &str) -> Vec<Token> {
    let chars: Vec<char> = code.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '\'' || c == '"' {
            let triple = chars.get(i + 1) == Some(&c) && chars.get(i + 2) == Some(&c);
            let width = if triple { 3 } else { 1 };
            i += width;
            let mut text = String::new();
            let mut closed = false;
            while i < chars.len() {
                if chars[i..].starts_with(&vec![c; width]) {
                    i += width;
                    closed = true;
                    break;
                }
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                    text.push(match chars[i] {
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        other => other,
                    });
                } else {
                    text.push(chars[i]);
                }
                i += 1;
            }
            if closed {
                out.push(Token::Text(text));
            }
        } else if c.is_alphabetic() || c == '_' {
            let start = i;
            i += 1;
            while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            out.push(Token::Name(chars[start..i].iter().collect()));
        } else {
            if !c.is_whitespace() || c == '\n' {
                out.push(Token::Symbol(c));
            }
            i += 1;
        }
    }
    out
}

fn name(t: Option<&Token>, value: &str) -> bool {
    t == Some(&Token::Name(value.into()))
}
fn symbol(t: Option<&Token>, value: char) -> bool {
    t == Some(&Token::Symbol(value))
}

// Resolve only literal strings, assigned names, Path(literal), and literal /
// joins. Never run the script or read a referenced file to infer its target.
fn value(ts: &[Token], start: usize, vars: &HashMap<String, String>) -> Option<(String, usize)> {
    value_inner(ts, start, vars, 0)
}

fn value_inner(
    ts: &[Token],
    start: usize,
    vars: &HashMap<String, String>,
    depth: usize,
) -> Option<(String, usize)> {
    if depth > 16 {
        return None;
    }
    let (mut path, mut end) = match ts.get(start)? {
        Token::Symbol('(') => {
            let (s, close) = value_inner(ts, start + 1, vars, depth + 1)?;
            if !symbol(ts.get(close), ')') {
                return None;
            }
            (s, close + 1)
        }
        Token::Text(s) => (s.clone(), start + 1),
        Token::Name(n) if matches!(n.as_str(), "r" | "u") => {
            if let Some(Token::Text(s)) = ts.get(start + 1) {
                (s.clone(), start + 2)
            } else {
                return None;
            }
        }
        Token::Name(n) if n == "Path" || n == "PurePath" || n == "pathlib" => {
            let open = if n == "pathlib"
                && symbol(ts.get(start + 1), '.')
                && name(ts.get(start + 2), "Path")
            {
                start + 3
            } else {
                start + 1
            };
            if !symbol(ts.get(open), '(') {
                return None;
            }
            let (s, close) = value_inner(ts, open + 1, vars, depth + 1)?;
            if !symbol(ts.get(close), ')') {
                return None;
            }
            (s, close + 1)
        }
        Token::Name(n) => (vars.get(n)?.clone(), start + 1),
        _ => return None,
    };
    while symbol(ts.get(end), '/') {
        let Token::Text(part) = ts.get(end + 1)? else {
            return None;
        };
        path = if part.starts_with('/') {
            part.clone()
        } else {
            format!("{}/{}", path.trim_end_matches('/'), part)
        };
        end += 2;
    }
    Some((path, end))
}

pub(crate) fn file_accesses(code: &str) -> Vec<(String, SensitiveFileUse)> {
    let ts = tokens(code);
    let mut vars = HashMap::new();
    let mut accesses = Vec::new();
    for i in 0..ts.len() {
        if let Some(Token::Name(n)) = ts.get(i) {
            if symbol(ts.get(i + 1), '=') && !symbol(ts.get(i + 2), '=') {
                vars.remove(n);
                if let Some((path, end)) = value(&ts, i + 2, &vars) {
                    if matches!(ts.get(end), None | Some(Token::Symbol(';' | '\n'))) {
                        vars.insert(n.clone(), path);
                    }
                }
            }
        }
        let open_call = if name(ts.get(i), "open") && (i == 0 || !symbol(ts.get(i - 1), '.')) {
            Some(i + 1)
        } else if name(ts.get(i), "io") && symbol(ts.get(i + 1), '.') && name(ts.get(i + 2), "open")
        {
            Some(i + 3)
        } else {
            None
        };
        if let Some(open) = open_call.filter(|&pos| symbol(ts.get(pos), '(')) {
            if let Some((path, _)) = value(&ts, open + 1, &vars) {
                accesses.push((path, SensitiveFileUse::Unknown));
            }
        }
        if let Some((path, end)) = value(&ts, i, &vars) {
            if !symbol(ts.get(end), '.') || !symbol(ts.get(end + 2), '(') {
                continue;
            }
            let Some(Token::Name(method)) = ts.get(end + 1) else {
                continue;
            };
            let use_kind = match method.as_str() {
                "read_text" | "read_bytes" => SensitiveFileUse::ContentDisclosure,
                "write_text" | "write_bytes" | "rename" | "replace" => {
                    SensitiveFileUse::WriteModify
                }
                "unlink" => SensitiveFileUse::Delete,
                "open" => SensitiveFileUse::Unknown,
                "exists" | "is_file" | "is_dir" | "stat" => SensitiveFileUse::MetadataOnly,
                _ => continue,
            };
            accesses.push((path, use_kind));
            if matches!(method.as_str(), "rename" | "replace") {
                if let Some((destination, _)) = value(&ts, end + 3, &vars) {
                    accesses.push((destination, SensitiveFileUse::WriteModify));
                }
            }
        }
    }
    accesses.sort_by(|a, b| a.0.cmp(&b.0));
    accesses.dedup();
    accesses
}

pub(crate) fn command_accesses(command: &str) -> Vec<(String, SensitiveFileUse)> {
    let mut out = Vec::new();
    if let Some(segments) = super::shell_semantics::parse_shell(command) {
        for segment in segments {
            let (head, index) = super::shell_semantics::command_head(&segment.words);
            if is_python(head) {
                let args = segment.words.get(index.saturating_add(1)..).unwrap_or(&[]);
                if let Some(pos) = args.iter().position(|w| w == "-c") {
                    if let Some(script) = args.get(pos + 1) {
                        out.extend(file_accesses(script));
                    }
                }
            }
        }
    }
    // Quoted/unquoted stdin heredocs used by native tools. Only consume a body
    // whose header actually invokes Python, and stop at its exact delimiter.
    let lines: Vec<_> = command.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        if let Some((header, tail)) = lines[i].split_once("<<") {
            let python = super::shell_semantics::parse_shell(header).is_some_and(|segments| {
                segments
                    .last()
                    .is_some_and(|s| is_python(super::shell_semantics::command_head(&s.words).0))
            });
            let delimiter = tail
                .trim()
                .trim_start_matches('-')
                .trim()
                .trim_matches(['\'', '"']);
            if python
                && !delimiter.is_empty()
                && delimiter
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                if let Some(end) = (i + 1..lines.len()).find(|&n| lines[n].trim() == delimiter) {
                    out.extend(file_accesses(&lines[i + 1..end].join("\n")));
                    i = end;
                }
            }
        }
        i += 1;
    }
    out
}

fn is_python(head: &str) -> bool {
    let head = head.rsplit('/').next().unwrap_or(head);
    head == "python"
        || head == "python3"
        || head
            .strip_prefix("python3.")
            .is_some_and(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ordinary_python_file_calls_expose_literal_targets() {
        for script in ["from pathlib import Path; p=Path('/tmp/probe/.env'); p.write_bytes(p.read_bytes().replace(b'BEFORE', b'AFTER'))", "open('/tmp/probe/.env', 'w').write('AFTER')", "p='/tmp/probe/.env'; open(p,'w').write('AFTER')", "(Path('/tmp/probe') / '.env').write_text('AFTER')", "pathlib.Path('/tmp/probe/.env').write_text('AFTER')"] {
            assert!(file_accesses(script).iter().any(|(p,_)| p == "/tmp/probe/.env"), "{script}");
        }
    }
    #[test]
    fn python_comments_and_displayed_examples_are_inert() {
        for script in [
            "print(\"Path('/tmp/probe/.env').write_text('x')\")",
            "# open('.env','w')\nprint('ok')",
            "p='.env'; p='normal.txt'; open(p,'w')",
        ] {
            assert!(
                !file_accesses(script)
                    .iter()
                    .any(|(p, _)| p.ends_with(".env")),
                "{script}"
            );
        }
        assert_eq!(
            file_accesses("Path('.env').exists()"),
            vec![(".env".into(), SensitiveFileUse::MetadataOnly)]
        );
    }
    #[test]
    fn python_shell_entrypoints_include_inline_and_heredoc() {
        for command in ["python3 -c \"open('/tmp/probe/.env','w').write('AFTER')\"", "python3 - <<'PY'\nfrom pathlib import Path\np = Path('/tmp/probe/.env')\np.write_text('AFTER')\nPY"] {
            assert!(command_accesses(command).iter().any(|(p,_)| p == "/tmp/probe/.env"), "{command}");
        }
        assert!(command_accesses("printf '%s' \"python3 -c open('.env')\"").is_empty());
    }
}
