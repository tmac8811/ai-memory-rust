use regex::Regex;
use std::sync::OnceLock;

fn private_key_start_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)-----BEGIN [A-Z0-9 -]*PRIVATE KEY(?: BLOCK)?-----").unwrap()
    })
}

fn private_key_end_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)-----END [A-Z0-9 -]*PRIVATE KEY(?: BLOCK)?-----").unwrap()
    })
}

fn putty_key_start_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)PuTTY-User-Key-File-[23]:").unwrap())
}

pub fn is_private_key_block_start(line: &str) -> bool {
    private_key_start_regex().is_match(line) || putty_key_start_regex().is_match(line)
}

pub fn is_private_key_block_end(line: &str) -> bool {
    private_key_end_regex().is_match(line)
}

fn secret_patterns() -> &'static [Regex] {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        vec![
            private_key_start_regex().clone(),
            putty_key_start_regex().clone(),
            Regex::new(r"\b(sk-[A-Za-z0-9_-]{20,})\b").unwrap(),
            Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap(),
            Regex::new(r"(?i)\bAWS_SECRET_ACCESS_KEY\s*=\s*[A-Za-z0-9/+=]{30,}\b").unwrap(),
            Regex::new(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b").unwrap(),
            Regex::new(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b").unwrap(),
            Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b")
                .unwrap(),
        ]
    })
}

fn kv_secret_regex() -> &'static Regex {
    static KV_RE: OnceLock<Regex> = OnceLock::new();
    KV_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:^|[^a-z0-9_])(["']?(?:[a-z0-9_]*_)?(?:api_?key|auth_?token|access_?token|refresh_?token|client_?secret|access_?key|secret_?key|secret|password|passwd|token)["']?\s*[:=]\s*)(?:"([^"\n]+)"|'([^'\n]+)'|([^\s,}\]\r\n"']+))"#,
        )
        .unwrap()
    })
}

pub fn contains_likely_secret(text: &str) -> bool {
    if secret_patterns()
        .iter()
        .any(|pattern| pattern.is_match(text))
    {
        return true;
    }
    kv_secret_regex().captures_iter(text).any(|caps| {
        if caps.get(2).is_some() || caps.get(3).is_some() {
            // Quoted string values under secret keys count as likely secrets.
            return true;
        }
        if let Some(unquoted) = caps.get(4) {
            // Pure integer budgets/limits like token=8192 or max_tokens: 4096 are safe.
            return !unquoted.as_str().chars().all(|c| c.is_ascii_digit());
        }
        false
    })
}

pub fn redact_likely_secrets(text: &str) -> String {
    let mut result = text.to_string();

    // 1. Private Keys (complete blocks, truncated/unclosed PEM/PGP blocks, PuTTY keys)
    static RE_PK_FULL: OnceLock<Regex> = OnceLock::new();
    let re_pk_full = RE_PK_FULL.get_or_init(|| {
        Regex::new(
            r"(?i)(?s)-----BEGIN [A-Z0-9 -]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 -]*PRIVATE KEY(?: BLOCK)?-----",
        )
        .unwrap()
    });
    result = re_pk_full
        .replace_all(&result, "[REDACTED PRIVATE KEY]")
        .into_owned();

    static RE_PK_OPEN: OnceLock<Regex> = OnceLock::new();
    let re_pk_open = RE_PK_OPEN.get_or_init(|| {
        Regex::new(r"(?i)(?s)-----BEGIN [A-Z0-9 -]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*").unwrap()
    });
    result = re_pk_open
        .replace_all(&result, "[REDACTED PRIVATE KEY]")
        .into_owned();

    static RE_PK_PUTTY: OnceLock<Regex> = OnceLock::new();
    let re_pk_putty = RE_PK_PUTTY
        .get_or_init(|| Regex::new(r"(?i)(?s)PuTTY-User-Key-File-[23]:[\s\S]*").unwrap());
    result = re_pk_putty
        .replace_all(&result, "[REDACTED PRIVATE KEY]")
        .into_owned();

    // 2. Structured JSON / YAML / Key-value assignments
    // 2a. Double-quoted value
    static RE_KV_DOUBLE: OnceLock<Regex> = OnceLock::new();
    let re_kv_double = RE_KV_DOUBLE.get_or_init(|| {
        Regex::new(
            r#"(?i)((?:^|[^a-z0-9_])["']?(?:[a-z0-9_]*_)?(?:api_?key|auth_?token|access_?token|refresh_?token|client_?secret|access_?key|secret_?key|secret|password|passwd|token)["']?\s*[:=]\s*)"[^"\n]+""#,
        )
        .unwrap()
    });
    result = re_kv_double
        .replace_all(&result, "${1}\"[REDACTED]\"")
        .into_owned();

    // 2b. Single-quoted value
    static RE_KV_SINGLE: OnceLock<Regex> = OnceLock::new();
    let re_kv_single = RE_KV_SINGLE.get_or_init(|| {
        Regex::new(
            r#"(?i)((?:^|[^a-z0-9_])["']?(?:[a-z0-9_]*_)?(?:api_?key|auth_?token|access_?token|refresh_?token|client_?secret|access_?key|secret_?key|secret|password|passwd|token)["']?\s*[:=]\s*)'[^'\n]+'"#,
        )
        .unwrap()
    });
    result = re_kv_single
        .replace_all(&result, "${1}'[REDACTED]'")
        .into_owned();

    // 2c. Unquoted value (skip pure integers such as max_tokens: 4096 / token_limit = 8192)
    static RE_KV_UNQUOTED: OnceLock<Regex> = OnceLock::new();
    let re_kv_unquoted = RE_KV_UNQUOTED.get_or_init(|| {
        Regex::new(
            r#"(?i)((?:^|[^a-z0-9_])["']?(?:[a-z0-9_]*_)?(?:api_?key|auth_?token|access_?token|refresh_?token|client_?secret|access_?key|secret_?key|secret|password|passwd|token)["']?\s*[:=]\s*)([^\s,}\]\r\n"']+)"#,
        )
        .unwrap()
    });
    result = re_kv_unquoted
        .replace_all(&result, |caps: &regex::Captures| {
            let prefix = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            let val = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            if val.chars().all(|c| c.is_ascii_digit()) {
                caps.get(0).map(|m| m.as_str()).unwrap_or("").to_string()
            } else {
                format!("{prefix}[REDACTED]")
            }
        })
        .into_owned();

    // 3. OpenAI secret keys (sk-...)
    static RE_SK: OnceLock<Regex> = OnceLock::new();
    let re_sk = RE_SK.get_or_init(|| Regex::new(r"\bsk-[A-Za-z0-9_-]{20,}\b").unwrap());
    result = re_sk.replace_all(&result, "[REDACTED]").into_owned();

    // 4. AWS access key
    static RE_AWS_ID: OnceLock<Regex> = OnceLock::new();
    let re_aws_id = RE_AWS_ID.get_or_init(|| Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap());
    result = re_aws_id
        .replace_all(&result, "[REDACTED_AWS_ACCESS_KEY_ID]")
        .into_owned();

    // 5. AWS secret access key
    static RE_AWS_SECRET: OnceLock<Regex> = OnceLock::new();
    let re_aws_secret = RE_AWS_SECRET.get_or_init(|| {
        Regex::new(r"(?i)\b(AWS_SECRET_ACCESS_KEY\s*=\s*)[A-Za-z0-9/+=]{30,}\b").unwrap()
    });
    result = re_aws_secret
        .replace_all(&result, "${1}[REDACTED]")
        .into_owned();

    // 6. Github token
    static RE_GH: OnceLock<Regex> = OnceLock::new();
    let re_gh = RE_GH.get_or_init(|| Regex::new(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b").unwrap());
    result = re_gh
        .replace_all(&result, "[REDACTED_GITHUB_TOKEN]")
        .into_owned();

    // 7. Slack token
    static RE_SLACK: OnceLock<Regex> = OnceLock::new();
    let re_slack =
        RE_SLACK.get_or_init(|| Regex::new(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b").unwrap());
    result = re_slack
        .replace_all(&result, "[REDACTED_SLACK_TOKEN]")
        .into_owned();

    // 8. JWT
    static RE_JWT: OnceLock<Regex> = OnceLock::new();
    let re_jwt = RE_JWT.get_or_init(|| {
        Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b").unwrap()
    });
    result = re_jwt.replace_all(&result, "[REDACTED_JWT]").into_owned();

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_contains_likely_secret() {
        assert!(contains_likely_secret("sk-12345678901234567890"));
        assert!(contains_likely_secret("PASSWORD: secretpwd"));
        assert!(contains_likely_secret("MY_API_KEY=xyz"));
        assert!(!contains_likely_secret("hello world"));
        assert!(!contains_likely_secret("max_tokens: 4096"));
        assert!(!contains_likely_secret("token_limit = 8192"));
    }

    #[test]
    fn test_redact_likely_secrets() {
        assert_eq!(
            redact_likely_secrets("sk-12345678901234567890"),
            "[REDACTED]"
        );
        assert_eq!(
            redact_likely_secrets("PASSWORD: secretpwd"),
            "PASSWORD: [REDACTED]"
        );
        assert_eq!(
            redact_likely_secrets("MY_API_KEY=xyz"),
            "MY_API_KEY=[REDACTED]"
        );
    }

    mod audit_regression_s04 {
        use super::*;

        #[test]
        fn test_audit_regression_s04_json_and_yaml_secrets_detection_and_redaction() {
            // 1. Structured JSON with secrets
            let json_api_key = r#"{"api_key": "my-secret-key-12345678"}"#;
            let json_password = r#"{"password": "my_super_secret_pw!"}"#;
            let json_secret = r#"{"client_secret": "sec_val_9988776655"}"#;
            let json_token = r#"{"auth_token": "tok_xyz_abcdef12345"}"#;

            assert!(
                contains_likely_secret(json_api_key),
                "JSON api_key must be detected as secret"
            );
            assert!(
                contains_likely_secret(json_password),
                "JSON password must be detected as secret"
            );
            assert!(
                contains_likely_secret(json_secret),
                "JSON client_secret must be detected as secret"
            );
            assert!(
                contains_likely_secret(json_token),
                "JSON auth_token must be detected as secret"
            );

            assert_eq!(
                redact_likely_secrets(json_api_key),
                r#"{"api_key": "[REDACTED]"}"#
            );
            assert_eq!(
                redact_likely_secrets(json_password),
                r#"{"password": "[REDACTED]"}"#
            );
            assert_eq!(
                redact_likely_secrets(json_secret),
                r#"{"client_secret": "[REDACTED]"}"#
            );
            assert_eq!(
                redact_likely_secrets(json_token),
                r#"{"auth_token": "[REDACTED]"}"#
            );

            // 2. YAML format with secrets
            let yaml_api_key = "api_key: my-secret-yaml-key";
            let yaml_password_single_quote = "password: 'secret_in_quotes'";
            let yaml_token_double_quote = "token: \"double_quoted_secret\"";

            assert!(
                contains_likely_secret(yaml_api_key),
                "YAML api_key must be detected"
            );
            assert!(
                contains_likely_secret(yaml_password_single_quote),
                "YAML password must be detected"
            );
            assert!(
                contains_likely_secret(yaml_token_double_quote),
                "YAML token must be detected"
            );

            assert_eq!(redact_likely_secrets(yaml_api_key), "api_key: [REDACTED]");
            assert_eq!(
                redact_likely_secrets(yaml_password_single_quote),
                "password: '[REDACTED]'"
            );
            assert_eq!(
                redact_likely_secrets(yaml_token_double_quote),
                "token: \"[REDACTED]\""
            );

            // 3. Normal configuration explanations without secrets (negative cases)
            let normal_doc1 = "This API requires an api_key header for all requests.";
            let normal_doc2 = "Password length must be at least 12 characters.";
            let normal_doc3 = "Token expiration time is 3600 seconds.";

            assert!(
                !contains_likely_secret(normal_doc1),
                "Documentation mentioning api_key should not trigger secret detection"
            );
            assert!(
                !contains_likely_secret(normal_doc2),
                "Documentation mentioning password should not trigger secret detection"
            );
            assert!(
                !contains_likely_secret(normal_doc3),
                "Documentation mentioning token should not trigger secret detection"
            );

            assert_eq!(redact_likely_secrets(normal_doc1), normal_doc1);
            assert_eq!(redact_likely_secrets(normal_doc2), normal_doc2);
            assert_eq!(redact_likely_secrets(normal_doc3), normal_doc3);
        }
    }

    #[test]
    fn detects_and_redacts_multiline_and_variant_private_keys() {
        let openssh = "note\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----\nafter";
        let truncated = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA";
        let pgp = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG\nlQOYBF==\n-----END PGP PRIVATE KEY BLOCK-----";
        let putty = "PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none\nPrivate-Lines: 2\nAAAAB3==";
        let pkcs8_digit = "-----BEGIN EC2 PRIVATE KEY-----\nMHcCAQEEIA==\n-----END EC2 PRIVATE KEY-----";

        for sample in [openssh, truncated, pgp, putty, pkcs8_digit] {
            assert!(contains_likely_secret(sample), "should detect key: {sample}");
            assert!(
                redact_likely_secrets(sample).contains("[REDACTED PRIVATE KEY]"),
                "should redact key: {sample}"
            );
        }
        assert!(is_private_key_block_start("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(is_private_key_block_start("-----BEGIN PGP PRIVATE KEY BLOCK-----"));
        assert!(is_private_key_block_start("PuTTY-User-Key-File-3: ssh-ed25519"));
        assert!(is_private_key_block_end("-----END OPENSSH PRIVATE KEY-----"));
        assert!(is_private_key_block_end("-----END PGP PRIVATE KEY BLOCK-----"));

        let redacted_openssh = redact_likely_secrets(openssh);
        assert!(redacted_openssh.contains("note\n[REDACTED PRIVATE KEY]\nafter"));
        assert!(!redacted_openssh.contains("b3BlbnNzaC1rZXktdjE="));
        assert!(!redact_likely_secrets(truncated).contains("MIIEowIBAAKCAQEA"));
        assert!(!redact_likely_secrets(putty).contains("AAAAB3=="));
    }
}
