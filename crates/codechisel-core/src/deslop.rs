use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use tree_sitter::Node;

use crate::parser::{Language, ParsedDocument};

/// A comment flagged as low-signal AI slop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommentFinding {
    pub line: usize,
    pub start_byte: usize,
    pub end_byte: usize,
    pub text: String,
    pub reason: String,
}

/// Output of running anti-slop comment cleanup on a source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeslopResult {
    pub cleaned_source: String,
    pub removed_count: usize,
    pub findings: Vec<CommentFinding>,
}

const ACTIONABLE_TAGS: &[&str] = &[
    "TODO:", "FIXME:", "SAFETY:", "NOTE:", "HACK:", "XXX:", "BUG:", "WARN:", "TODO(", "FIXME(",
];

const DIRECTIVE_MARKERS: &[&str] = &[
    "eslint-disable",
    "eslint-enable",
    "@ts-expect-error",
    "@ts-ignore",
    "@ts-nocheck",
    "#[allow",
    "#[expect",
    "type:",
    "noqa",
    "pylint:",
    "prettier-ignore",
    "codechisel:ignore",
    "gitleaks:allow",
    "spdx-license-identifier",
    "copyright",
    "license",
];

const AI_FILLER_PREFIXES: &[&str] = &[
    "here we ",
    "now we ",
    "let's ",
    "lets ",
    "this function ",
    "this method ",
    "this class ",
    "this struct ",
    "helper function ",
    "define a ",
    "initialize the ",
    "create a new ",
    "loop through ",
    "iterate over ",
    "check if ",
    "return the ",
    "set the ",
    "update the ",
];

const COMMENTED_CODE_PREFIXES: &[&str] = &[
    "const ", "let ", "var ", "fn ", "pub fn ", "func ", "def ", "class ", "import ", "export ",
    "return ", "if (", "for (", "while (",
];

/// Scan a parsed AST for redundant AI-generated inline comments.
pub fn scan_slop_comments(doc: &ParsedDocument<'_>) -> Vec<CommentFinding> {
    let mut findings = Vec::new();
    visit_comments(doc.tree.root_node(), doc, &mut findings);
    findings
}

/// Strip flagged AI-slop comments from the source while preserving docstrings, tags, and directives.
pub fn strip_slop_comments(doc: &ParsedDocument<'_>) -> DeslopResult {
    let findings = scan_slop_comments(doc);
    if findings.is_empty() {
        return DeslopResult {
            cleaned_source: doc.source.to_string(),
            removed_count: 0,
            findings,
        };
    }

    let mut output = doc.source.to_string();
    let mut sorted = findings.clone();
    sorted.sort_by_key(|a| std::cmp::Reverse(a.start_byte));

    let mut prev_start = usize::MAX;
    for finding in &sorted {
        if finding.end_byte > prev_start {
            continue;
        }
        let (del_start, del_end) =
            expand_to_full_line_if_standalone(&output, finding.start_byte, finding.end_byte);
        if output.is_char_boundary(del_start) && output.is_char_boundary(del_end) {
            output.replace_range(del_start..del_end, "");
            prev_start = del_start;
        }
    }

    DeslopResult {
        cleaned_source: output,
        removed_count: findings.len(),
        findings,
    }
}

fn visit_comments<'a>(
    node: Node<'a>,
    doc: &ParsedDocument<'a>,
    findings: &mut Vec<CommentFinding>,
) {
    if is_comment_node(node.kind()) {
        let raw = doc.node_text(node);
        if !is_preserved_comment(raw, doc.language) {
            if let Some(reason) = classify_slop(node, raw, doc) {
                findings.push(CommentFinding {
                    line: node.start_position().row + 1,
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                    text: raw.to_string(),
                    reason,
                });
            }
        }
        return;
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        visit_comments(child, doc, findings);
    }
}

fn is_comment_node(kind: &str) -> bool {
    matches!(kind, "comment" | "line_comment" | "block_comment")
}

fn is_preserved_comment(raw: &str, lang: Language) -> bool {
    let trimmed = raw.trim();

    if trimmed.starts_with("///") || trimmed.starts_with("//!") || trimmed.starts_with("/**") {
        return true;
    }

    if lang == Language::Python && (trimmed.starts_with("\"\"\"") || trimmed.starts_with("'''")) {
        return true;
    }

    let upper = trimmed.to_ascii_uppercase();
    if ACTIONABLE_TAGS.iter().any(|tag| upper.contains(tag)) {
        return true;
    }

    let lower = trimmed.to_ascii_lowercase();
    DIRECTIVE_MARKERS.iter().any(|dir| lower.contains(dir))
}

fn classify_slop<'a>(node: Node<'a>, raw: &str, doc: &ParsedDocument<'a>) -> Option<String> {
    let body = strip_comment_delimiters(raw);
    if body.is_empty() {
        return Some("empty-comment".to_string());
    }

    if is_divider_banner(&body) {
        return Some("divider-banner".to_string());
    }

    let lower_body = body.to_ascii_lowercase();
    if AI_FILLER_PREFIXES
        .iter()
        .any(|prefix| lower_body.starts_with(prefix))
    {
        return Some("ai-conversational-filler".to_string());
    }

    if is_commented_out_code(&lower_body, &body) {
        return Some("commented-out-code".to_string());
    }

    if let Some(next) = next_non_comment_sibling(node) {
        let comment_tokens = tokenize(&body);
        if !comment_tokens.is_empty() && comment_tokens.len() <= 12 {
            let code_tokens = tokenize(doc.node_text(next));
            if !code_tokens.is_empty() {
                let overlap = comment_tokens
                    .iter()
                    .filter(|t| code_tokens.contains(*t))
                    .count();
                let ratio = overlap as f64 / comment_tokens.len() as f64;
                if ratio >= 0.6 {
                    return Some("redundant-narration".to_string());
                }
            }
        }
    }

    None
}

fn is_divider_banner(body: &str) -> bool {
    let non_space: Vec<char> = body.chars().filter(|c| !c.is_whitespace()).collect();
    if non_space.len() < 6 {
        return false;
    }
    let sep_count = non_space
        .iter()
        .filter(|&&c| matches!(c, '=' | '-' | '*' | '~' | '#'))
        .count();
    sep_count * 2 >= non_space.len() && sep_count >= 5
}

fn is_commented_out_code(lower: &str, original: &str) -> bool {
    let starts_like_code = COMMENTED_CODE_PREFIXES.iter().any(|p| lower.starts_with(p));
    let ends_like_code =
        original.ends_with(';') || original.ends_with('{') || original.ends_with('}');
    starts_like_code && ends_like_code
}

fn next_non_comment_sibling(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(sib) = node.next_named_sibling() {
        if !is_comment_node(sib.kind()) {
            return Some(sib);
        }
        node = sib;
    }
    None
}

fn strip_comment_delimiters(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = if let Some(s) = trimmed.strip_prefix("//") {
        s
    } else if let Some(s) = trimmed.strip_prefix('#') {
        s
    } else if trimmed.starts_with("/*") && trimmed.ends_with("*/") && trimmed.len() >= 4 {
        &trimmed[2..trimmed.len() - 2]
    } else {
        trimmed
    };
    stripped.trim().to_string()
}

fn stem_token(word: &str) -> String {
    let lower = word.to_ascii_lowercase();
    for suffix in ["ating", "ting", "ing", "ied", "ed", "es", "s"] {
        if lower.len() > suffix.len() + 3 && lower.ends_with(suffix) {
            return lower[..lower.len() - suffix.len()].to_string();
        }
    }
    lower
}

fn tokenize(text: &str) -> HashSet<String> {
    const STOP_WORDS: &[&str] = &[
        "the", "a", "an", "to", "of", "in", "for", "and", "or", "is", "are", "be", "with", "by",
        "from", "into", "on", "at", "that", "this", "it",
    ];
    let mut tokens = HashSet::new();
    for raw_word in text.split(|c: char| !c.is_alphanumeric()) {
        if raw_word.is_empty() {
            continue;
        }
        let mut current = String::new();
        for ch in raw_word.chars() {
            if ch.is_uppercase() && !current.is_empty() {
                let lower = current.to_ascii_lowercase();
                if lower.len() >= 2 && !STOP_WORDS.contains(&lower.as_str()) {
                    tokens.insert(stem_token(&lower));
                }
                current.clear();
            }
            current.push(ch);
        }
        if !current.is_empty() {
            let lower = current.to_ascii_lowercase();
            if lower.len() >= 2 && !STOP_WORDS.contains(&lower.as_str()) {
                tokens.insert(stem_token(&lower));
            }
        }
    }
    tokens
}

fn expand_to_full_line_if_standalone(source: &str, start: usize, end: usize) -> (usize, usize) {
    let line_start = source[..start].rfind('\n').map_or(0, |i| i + 1);
    let before = &source[line_start..start];

    let line_end = source[end..]
        .find('\n')
        .map_or(source.len(), |i| end + i + 1);
    let after = &source[end..line_end];

    if before.chars().all(|c| c == ' ' || c == '\t')
        && after
            .chars()
            .all(|c| c == ' ' || c == '\t' || c == '\r' || c == '\n')
    {
        (line_start, line_end)
    } else {
        let mut trim_start = source[..start]
            .rfind(|c: char| c != ' ' && c != '\t')
            .map_or(line_start, |i| i + 1);
        while trim_start < start && !source.is_char_boundary(trim_start) {
            trim_start += 1;
        }
        (trim_start.max(line_start), end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_docstrings_todos_and_directives() {
        let src = r#"
/// Computes the sum of two numbers.
pub fn add(a: i32, b: i32) -> i32 {
    // TODO: handle overflow
    #[allow(clippy::arithmetic_side_effects)]
    a + b
}
"#;
        let doc = ParsedDocument::parse(src, Language::Rust).unwrap();
        let res = strip_slop_comments(&doc);
        assert_eq!(res.removed_count, 0);
        assert_eq!(res.cleaned_source, src);
    }

    #[test]
    fn strips_redundant_narration_dividers_and_commented_code() {
        let src = r#"function processUser(user: User) {
    // ================ Helpers ================
    // Here we check if the user is active
    if (!user.active) return null;
    // const legacyFlag = true;
    // Updating retry counter
    retryCounter += 1;
    return retryCounter;
}
"#;
        let doc = ParsedDocument::parse(src, Language::TypeScript).unwrap();
        let res = strip_slop_comments(&doc);
        assert_eq!(res.removed_count, 4);
        assert!(!res.cleaned_source.contains("================"));
        assert!(!res.cleaned_source.contains("legacyFlag"));
        assert!(!res.cleaned_source.contains("Updating retry counter"));
        assert!(res.cleaned_source.contains("retryCounter += 1;"));
    }

    #[test]
    fn handles_unicode_emoji_safely_without_panicking() {
        let src = r#"
const msg = "🚀 Mantap jiwa"; // inline comment here
// Increment retry counter 🔥
retryCounter += 1;
"#;
        let doc = ParsedDocument::parse(src, Language::TypeScript).unwrap();
        let res = strip_slop_comments(&doc);
        assert_eq!(res.removed_count, 1);
        assert!(res.cleaned_source.contains("🚀 Mantap jiwa"));
    }
}
