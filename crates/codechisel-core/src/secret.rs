use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use tree_sitter::Node;

use crate::parser::ParsedDocument;

/// A detected hardcoded secret or high-entropy credential in source code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFinding {
    pub line: usize,
    pub column: usize,
    pub rule: String,
    pub identifier: Option<String>,
    pub redacted_preview: String,
}

/// Configuration for [`scan_secrets_with_config`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretConfig {
    pub entropy_threshold: f64,
    pub ignore_substrings: Vec<String>,
}

impl Default for SecretConfig {
    fn default() -> Self {
        Self {
            entropy_threshold: 4.2,
            ignore_substrings: Vec::new(),
        }
    }
}

const KNOWN_PREFIXES: &[(&str, &str, usize)] = &[
    ("sk-proj-", "openai-project-key", 24),
    ("sk-ant-", "anthropic-api-key", 24),
    ("sk_live_", "stripe-live-key", 20),
    ("sk_test_", "stripe-test-key", 20),
    ("rk_live_", "stripe-restricted-key", 20),
    ("sk-", "generic-sk-key", 20),
    ("ghp_", "github-pat", 20),
    ("gho_", "github-oauth", 20),
    ("ghu_", "github-user-token", 20),
    ("ghs_", "github-server-token", 20),
    ("ghr_", "github-refresh-token", 20),
    ("AKIA", "aws-access-key-id", 16),
    ("AIza", "google-api-key", 30),
    ("AQ.", "google-gemini-api-key", 30),
    ("xoxb-", "slack-bot-token", 20),
    ("xoxp-", "slack-user-token", 20),
    ("xoxa-", "slack-app-token", 20),
];

const SENSITIVE_IDENTIFIERS: &[&str] = &[
    "api_key",
    "apikey",
    "secret",
    "token",
    "password",
    "passwd",
    "private_key",
    "access_key",
    "auth_key",
    "client_secret",
    "webhook_secret",
    "signing_key",
    "dsn",
    "database_url",
];

const PLACEHOLDER_MARKERS: &[&str] = &[
    "example",
    "placeholder",
    "your_",
    "your-",
    "changeme",
    "replace_me",
    "dummy",
    "fake_",
    "mock_",
    "test_key",
    "xxxx",
];

const DB_SCHEMES: &[&str] = &[
    "postgres://",
    "postgresql://",
    "mysql://",
    "mongodb://",
    "mongodb+srv://",
    "redis://",
    "amqp://",
];

/// Returns `true` if the path looks like a test or fixture file that should be skipped.
pub fn is_test_or_fixture_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.contains(".test.")
        || lower.contains(".spec.")
        || lower.contains("__tests__")
        || lower.contains("/fixtures/")
        || lower.contains("\\fixtures\\")
        || lower.ends_with("_test.rs")
        || lower.ends_with("_test.py")
        || lower.ends_with("_test.go")
}

/// Scan a parsed AST for hardcoded secrets using default [`SecretConfig`].
pub fn scan_secrets(doc: &ParsedDocument<'_>, path: Option<&Path>) -> Vec<SecretFinding> {
    scan_secrets_with_config(doc, path, &SecretConfig::default())
}

/// Scan a parsed AST for hardcoded secrets with custom [`SecretConfig`].
/// Comments are ignored automatically, and lines with `codechisel:ignore` are suppressed.
pub fn scan_secrets_with_config(
    doc: &ParsedDocument<'_>,
    path: Option<&Path>,
    config: &SecretConfig,
) -> Vec<SecretFinding> {
    if let Some(p) = path {
        if is_test_or_fixture_path(p) {
            return Vec::new();
        }
    }

    let lines: Vec<&str> = doc.source.lines().collect();
    let mut findings = Vec::new();
    visit_node(
        doc.tree.root_node(),
        doc,
        &lines,
        config,
        None,
        &mut findings,
    );
    findings
}

fn visit_node<'a>(
    node: Node<'a>,
    doc: &ParsedDocument<'a>,
    lines: &[&str],
    config: &SecretConfig,
    current_ident: Option<&str>,
    findings: &mut Vec<SecretFinding>,
) {
    let kind = node.kind();

    if kind == "comment" || kind == "line_comment" || kind == "block_comment" {
        return;
    }

    if is_string_literal_kind(kind) {
        let raw = doc.node_text(node);
        let line_idx = node.start_position().row;
        if is_suppressed_line(lines, line_idx) {
            return;
        }
        if let Some(unquoted) = strip_quotes(raw) {
            let is_interpolated_template = kind == "template_string" && raw.contains("${");
            if let Some((rule, preview)) =
                inspect_candidate(unquoted, current_ident, config, is_interpolated_template)
            {
                findings.push(SecretFinding {
                    line: line_idx + 1,
                    column: node.start_position().column + 1,
                    rule,
                    identifier: current_ident.map(ToOwned::to_owned),
                    redacted_preview: preview,
                });
            }
        }
        return;
    }

    let next_ident = extract_assigned_identifier(node, doc).or(current_ident);

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        visit_node(child, doc, lines, config, next_ident, findings);
    }
}

fn is_suppressed_line(lines: &[&str], line_idx: usize) -> bool {
    let cur = lines.get(line_idx).copied().unwrap_or("");
    let prev = line_idx
        .checked_sub(1)
        .and_then(|i| lines.get(i).copied())
        .unwrap_or("");
    cur.contains("codechisel:ignore")
        || prev.contains("codechisel:ignore")
        || cur.contains("gitleaks:allow")
}

fn is_string_literal_kind(kind: &str) -> bool {
    matches!(
        kind,
        "string_literal"
            | "raw_string_literal"
            | "interpreted_string_literal"
            | "string"
            | "template_string"
    )
}

fn extract_assigned_identifier<'a>(node: Node<'a>, doc: &ParsedDocument<'a>) -> Option<&'a str> {
    match node.kind() {
        "variable_declarator"
        | "assignment_expression"
        | "let_declaration"
        | "const_item"
        | "static_item"
        | "assignment"
        | "short_var_declaration"
        | "var_spec"
        | "const_spec"
        | "pair" => {
            let lhs = node
                .child_by_field_name("name")
                .or_else(|| node.child_by_field_name("left"))
                .or_else(|| node.child_by_field_name("pattern"))
                .or_else(|| node.child_by_field_name("key"))?;
            Some(doc.node_text(lhs).trim())
        }
        _ => None,
    }
}

fn strip_quotes(raw: &str) -> Option<&str> {
    let mut trimmed = raw.trim();
    if trimmed.len() < 2 {
        return None;
    }

    // Rust raw strings: r"...", r#"..."#, br#"..."#
    let rust_raw = trimmed.strip_prefix('b').unwrap_or(trimmed);
    if let Some(after_r) = rust_raw.strip_prefix('r') {
        let hashes = after_r.bytes().take_while(|&b| b == b'#').count();
        if hashes > 0 || after_r.starts_with('"') {
            let open_len = 1 + hashes + 1; // r + #* + "
            let close_len = 1 + hashes; // " + #*
            if after_r.len() >= hashes + 2
                && after_r.as_bytes()[hashes] == b'"'
                && trimmed.ends_with(&format!("\"{}", "#".repeat(hashes)))
            {
                let start = trimmed.len() - after_r.len() + open_len - 1;
                let end = trimmed.len() - close_len;
                if start <= end {
                    return Some(&trimmed[start..end]);
                }
            }
        }
    }

    // Python string prefixes: f, r, b, u, fr, rf, br, rb (case-insensitive)
    let bytes = trimmed.as_bytes();
    let prefix_len = bytes
        .iter()
        .take(2)
        .take_while(|&&b| matches!(b.to_ascii_lowercase(), b'f' | b'r' | b'b' | b'u'))
        .count();
    if prefix_len > 0 && trimmed.len() > prefix_len + 1 && matches!(bytes[prefix_len], b'"' | b'\'')
    {
        trimmed = &trimmed[prefix_len..];
    }

    if (trimmed.starts_with("\"\"\"") && trimmed.ends_with("\"\"\"") && trimmed.len() >= 6)
        || (trimmed.starts_with("'''") && trimmed.ends_with("'''") && trimmed.len() >= 6)
    {
        return Some(&trimmed[3..trimmed.len() - 3]);
    }
    let first = trimmed.as_bytes()[0];
    let last = trimmed.as_bytes()[trimmed.len() - 1];
    if (first == b'"' && last == b'"')
        || (first == b'\'' && last == b'\'')
        || (first == b'`' && last == b'`')
    {
        return Some(&trimmed[1..trimmed.len() - 1]);
    }
    None
}

fn inspect_candidate(
    value: &str,
    identifier: Option<&str>,
    config: &SecretConfig,
    is_interpolated_template: bool,
) -> Option<(String, String)> {
    let val = value.trim();
    if val.len() < 12 {
        return None;
    }

    let lower_val = val.to_ascii_lowercase();
    if PLACEHOLDER_MARKERS.iter().any(|m| lower_val.contains(m))
        || config
            .ignore_substrings
            .iter()
            .any(|ig| !ig.is_empty() && val.contains(ig.as_str()))
    {
        return None;
    }

    if val.contains("-----BEGIN ") && val.contains("PRIVATE KEY-----") {
        return Some((
            "pem-private-key".to_string(),
            "-----BEGIN...KEY-----".to_string(),
        ));
    }

    if DB_SCHEMES.iter().any(|s| lower_val.starts_with(s)) && has_url_credentials(val) {
        return Some(("connection-string-password".to_string(), redact(val)));
    }

    if val.contains(char::is_whitespace) && !val.starts_with("Bearer ") {
        return None;
    }

    if let Some(rest) = val.strip_prefix("Bearer ") {
        let token = rest.trim();
        if !token.contains("${") && token.len() >= 16 && shannon_entropy(token) >= 3.8 {
            return Some(("bearer-token".to_string(), redact(val)));
        }
    }

    if is_jwt_like(val) {
        return Some(("jwt-token".to_string(), redact(val)));
    }

    for &(prefix, rule, min_len) in KNOWN_PREFIXES {
        if val.starts_with(prefix) && val.len() >= min_len {
            return Some((rule.to_string(), redact(val)));
        }
    }

    if !is_interpolated_template {
        if let Some(ident) = identifier {
            let lower_ident = ident.to_ascii_lowercase();
            let is_sensitive = SENSITIVE_IDENTIFIERS
                .iter()
                .any(|s| lower_ident.contains(s));
            if is_sensitive && val.len() >= 16 && shannon_entropy(val) > config.entropy_threshold {
                return Some(("high-entropy-secret".to_string(), redact(val)));
            }
        }
    }

    None
}

fn has_url_credentials(url: &str) -> bool {
    if let Some((_, rest)) = url.split_once("://") {
        if let Some((auth, _host)) = rest.split_once('@') {
            if let Some((_, pass)) = auth.split_once(':') {
                return !pass.is_empty() && !pass.contains("${");
            }
        }
    }
    false
}

fn is_jwt_like(val: &str) -> bool {
    if !val.starts_with("eyJ") || val.len() < 30 {
        return false;
    }
    let parts: Vec<&str> = val.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| p.len() >= 8)
}

/// Compute Shannon entropy (bits per character) for a candidate secret string.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<u8, usize> = HashMap::new();
    for &b in s.as_bytes() {
        *counts.entry(b).or_insert(0) += 1;
    }
    let len = s.len() as f64;
    counts.values().fold(0.0, |acc, &count| {
        let p = count as f64 / len;
        acc - p * p.log2()
    })
}

fn redact(secret: &str) -> String {
    let char_count = secret.chars().count();
    if char_count <= 8 {
        return "****".to_string();
    }
    let prefix: String = secret.chars().take(4).collect();
    let suffix: String = secret
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{prefix}...{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::Language;

    #[test]
    fn detects_provider_prefix_in_typescript() {
        let src = r#"
            const openaiKey = "sk-proj-1234567890abcdef1234567890abcdef";
        "#;
        let doc = ParsedDocument::parse(src, Language::TypeScript).unwrap();
        let findings = scan_secrets(&doc, None);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, "openai-project-key");
        assert_eq!(findings[0].identifier.as_deref(), Some("openaiKey"));
    }

    #[test]
    fn ignores_secrets_inside_comments() {
        let src = r#"
            // Example: const key = "sk-proj-1234567890abcdef1234567890abcdef";
            const safe = "hello world";
        "#;
        let doc = ParsedDocument::parse(src, Language::TypeScript).unwrap();
        let findings = scan_secrets(&doc, None);
        assert!(findings.is_empty());
    }

    #[test]
    fn detects_high_entropy_assigned_to_sensitive_var_in_rust() {
        let src = r#"
            const API_SECRET: &str = "aB9$kLmN2pQrStUvWxYz7890CdEfGhIj";
        "#;
        let doc = ParsedDocument::parse(src, Language::Rust).unwrap();
        let findings = scan_secrets(&doc, None);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, "high-entropy-secret");
    }

    #[test]
    fn detects_pem_jwt_and_db_url_and_respects_suppression() {
        let src = r#"
            const db = "postgres://admin:S3cr3tP@ssw0rd@db.prod.internal:5432/app";
            const jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
            const pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
            // codechisel:ignore
            const allowed = "ghp_1234567890abcdefghijklmnop";
            const envToken = `Bearer ${process.env.API_TOKEN}`;
        "#;
        let doc = ParsedDocument::parse(src, Language::TypeScript).unwrap();
        let findings = scan_secrets(&doc, None);
        let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
        assert_eq!(
            rules,
            vec!["connection-string-password", "jwt-token", "pem-private-key"]
        );
    }

    #[test]
    fn skips_test_files_and_placeholders() {
        let src = r#"
            const apiKey = "sk-proj-example_placeholder_1234567890";
        "#;
        let doc = ParsedDocument::parse(src, Language::TypeScript).unwrap();
        assert!(scan_secrets(&doc, None).is_empty());

        let real_src = r#"const k = "ghp_1234567890abcdefghijklmnop";"#;
        let doc2 = ParsedDocument::parse(real_src, Language::TypeScript).unwrap();
        assert!(scan_secrets(&doc2, Some(Path::new("src/auth.test.ts"))).is_empty());
    }

    #[test]
    fn handles_utf8_secrets_python_fstrings_and_rust_raw_strings() {
        let py_src = r#"
key = f"sk-proj-1234567890abcdef1234567890abcdef"
"#;
        let py_doc = ParsedDocument::parse(py_src, Language::Python).unwrap();
        assert_eq!(scan_secrets(&py_doc, None).len(), 1);

        let rs_src = r##"
const K: &str = r#"ghp_1234567890abcdefghijklmnop🔥🚀"#;
"##;
        let rs_doc = ParsedDocument::parse(rs_src, Language::Rust).unwrap();
        let findings = scan_secrets(&rs_doc, None);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].redacted_preview.starts_with("ghp_"));
        assert!(findings[0].redacted_preview.ends_with("op🔥🚀"));

        let ts_src = "const k = `sk-proj-1234567890abcdef1234567890abcdef${suffix}`;";
        let ts_doc = ParsedDocument::parse(ts_src, Language::TypeScript).unwrap();
        assert_eq!(scan_secrets(&ts_doc, None).len(), 1);

        let gemini_dummy = r#"const g = "AQ.SampleKeyForUnitTesting1234567890abcdef";"#;
        let gemini_doc = ParsedDocument::parse(gemini_dummy, Language::TypeScript).unwrap();
        let gemini_hits = scan_secrets(&gemini_doc, None);
        assert_eq!(gemini_hits.len(), 1);
        assert_eq!(gemini_hits[0].rule, "google-gemini-api-key");
    }
}
