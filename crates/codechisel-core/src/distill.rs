use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use tree_sitter::Node;

use crate::parser::{Language, ParsedDocument};

/// Options controlling AST context distillation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DistillOptions {
    /// Optional symbol names to keep un-folded (full implementation preserved).
    pub focus_symbols: Vec<String>,
    /// Number of call-graph hops from focused symbols to also keep un-folded.
    #[serde(default)]
    pub neighborhood_depth: usize,
}

/// Result of distilling a source file into high-signal signatures and focused bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistillResult {
    pub distilled_source: String,
    pub folded_bodies: usize,
    pub original_bytes: usize,
    pub distilled_bytes: usize,
    pub original_tokens: usize,
    pub distilled_tokens: usize,
}

impl DistillResult {
    /// Approximate percentage of bytes saved.
    pub fn reduction_percent(&self) -> f64 {
        if self.original_bytes == 0 {
            return 0.0;
        }
        let saved = self.original_bytes.saturating_sub(self.distilled_bytes);
        (saved as f64 / self.original_bytes as f64) * 100.0
    }

    /// Approximate number of LLM tokens saved.
    pub fn tokens_saved(&self) -> usize {
        self.original_tokens.saturating_sub(self.distilled_tokens)
    }
}

/// Estimate LLM token count (~3.8 chars per token for source code).
pub fn estimate_tokens(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    text.len().div_ceil(4)
}

/// Distill a parsed AST by folding irrelevant function/method bodies while preserving
/// signatures, types, imports, exports, docstrings, and call-graph neighbors.
pub fn distill_context(doc: &ParsedDocument<'_>, options: &DistillOptions) -> DistillResult {
    let kept_names = compute_kept_symbols(doc, options);
    let mut folds: Vec<(usize, usize, String)> = Vec::new();
    collect_folds(doc.tree.root_node(), doc, &kept_names, &mut folds);

    if folds.is_empty() {
        let tokens = estimate_tokens(doc.source);
        return DistillResult {
            distilled_source: doc.source.to_string(),
            folded_bodies: 0,
            original_bytes: doc.source.len(),
            distilled_bytes: doc.source.len(),
            original_tokens: tokens,
            distilled_tokens: tokens,
        };
    }

    let mut output = doc.source.to_string();
    folds.sort_by_key(|f| std::cmp::Reverse(f.0));

    let mut prev_start = usize::MAX;
    let mut applied = 0;
    for (start, end, replacement) in folds {
        if end > prev_start || !output.is_char_boundary(start) || !output.is_char_boundary(end) {
            continue;
        }
        output.replace_range(start..end, &replacement);
        prev_start = start;
        applied += 1;
    }

    let distilled_bytes = output.len();
    let original_tokens = estimate_tokens(doc.source);
    let distilled_tokens = estimate_tokens(&output);

    DistillResult {
        distilled_source: output,
        folded_bodies: applied,
        original_bytes: doc.source.len(),
        distilled_bytes,
        original_tokens,
        distilled_tokens,
    }
}

fn compute_kept_symbols(doc: &ParsedDocument<'_>, options: &DistillOptions) -> HashSet<String> {
    if options.focus_symbols.is_empty() {
        return HashSet::new();
    }

    let mut call_graph: HashMap<String, Vec<String>> = HashMap::new();
    let mut all_names: Vec<String> = Vec::new();
    collect_call_graph(doc.tree.root_node(), doc, &mut call_graph, &mut all_names);

    let mut kept: HashSet<String> = HashSet::new();
    for name in &all_names {
        if options
            .focus_symbols
            .iter()
            .any(|q| name.to_ascii_lowercase().contains(&q.to_ascii_lowercase()))
        {
            kept.insert(name.clone());
        }
    }

    let mut frontier: Vec<String> = kept.iter().cloned().collect();
    for _ in 0..options.neighborhood_depth {
        let mut next_frontier = Vec::new();
        for caller in &frontier {
            if let Some(callees) = call_graph.get(caller) {
                for callee in callees {
                    if kept.insert(callee.clone()) {
                        next_frontier.push(callee.clone());
                    }
                }
            }
        }
        if next_frontier.is_empty() {
            break;
        }
        frontier = next_frontier;
    }

    kept
}

fn collect_call_graph<'a>(
    node: Node<'a>,
    doc: &ParsedDocument<'a>,
    graph: &mut HashMap<String, Vec<String>>,
    all_names: &mut Vec<String>,
) {
    if is_function_like(node.kind()) {
        if let Some(name) = extract_symbol_name(node, doc) {
            let name_str = name.to_string();
            all_names.push(name_str.clone());
            if let Some(body) = node.child_by_field_name("body") {
                let mut callees = Vec::new();
                collect_callees(body, doc, &mut callees);
                graph.insert(name_str, callees);
            }
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_call_graph(child, doc, graph, all_names);
    }
}

fn collect_callees<'a>(node: Node<'a>, doc: &ParsedDocument<'a>, out: &mut Vec<String>) {
    if matches!(node.kind(), "call_expression" | "call") {
        if let Some(func) = node.child_by_field_name("function") {
            let text = doc.node_text(func).trim();
            let short = text.rsplit(['.', ':']).next().unwrap_or(text).trim();
            if !short.is_empty() {
                out.push(short.to_string());
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_callees(child, doc, out);
    }
}

fn collect_folds<'a>(
    node: Node<'a>,
    doc: &ParsedDocument<'a>,
    kept_names: &HashSet<String>,
    folds: &mut Vec<(usize, usize, String)>,
) {
    if is_function_like(node.kind()) {
        let name = extract_symbol_name(node, doc).unwrap_or_default();
        let is_kept = !kept_names.is_empty() && kept_names.contains(name);

        if is_kept {
            return;
        }

        if let Some(body) = node.child_by_field_name("body") {
            let line_count = body
                .end_position()
                .row
                .saturating_sub(body.start_position().row)
                + 1;
            if line_count >= 3 {
                let placeholder = match doc.language {
                    Language::Python => format!("# ... ({line_count} lines)"),
                    _ => format!("{{ /* ... ({line_count} lines) */ }}"),
                };
                folds.push((body.start_byte(), body.end_byte(), placeholder));
                return;
            }
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_folds(child, doc, kept_names, folds);
    }
}

fn is_function_like(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration"
            | "function_expression"
            | "arrow_function"
            | "method_definition"
            | "method_declaration"
            | "function_item"
            | "function_definition"
    )
}

fn extract_symbol_name<'a>(node: Node<'a>, doc: &ParsedDocument<'a>) -> Option<&'a str> {
    if let Some(name_node) = node.child_by_field_name("name") {
        return Some(doc.node_text(name_node).trim());
    }
    if let Some(parent) = node.parent() {
        if matches!(parent.kind(), "variable_declarator" | "pair") {
            if let Some(name_node) = parent
                .child_by_field_name("name")
                .or_else(|| parent.child_by_field_name("key"))
            {
                return Some(doc.node_text(name_node).trim());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_call_graph_neighborhood_when_depth_is_set() {
        let src = r#"
pub fn unused_fn(x: i32) -> i32 {
    let a = x + 1;
    let b = a * 2;
    b
}

pub fn helper_fn(x: i32) -> i32 {
    let doubled = x * 2;
    let shifted = doubled + 1;
    shifted
}

pub fn entry_fn(x: i32) -> i32 {
    let v = helper_fn(x);
    v + 10
}
"#;
        let doc = ParsedDocument::parse(src, Language::Rust).unwrap();
        let res = distill_context(
            &doc,
            &DistillOptions {
                focus_symbols: vec!["entry_fn".to_string()],
                neighborhood_depth: 1,
            },
        );
        assert_eq!(res.folded_bodies, 1);
        assert!(res.distilled_source.contains("let doubled = x * 2;"));
        assert!(res.distilled_source.contains("let v = helper_fn(x);"));
        assert!(res.distilled_source.contains("/* ... (5 lines) */"));
        assert!(res.tokens_saved() > 0);
    }

    #[test]
    fn folds_python_function_body_with_exact_indentation() {
        let src = r#"def compute(x: int) -> int:
    a = x + 1
    b = a * 2
    return b
"#;
        let doc = ParsedDocument::parse(src, Language::Python).unwrap();
        let res = distill_context(&doc, &DistillOptions::default());
        assert_eq!(res.folded_bodies, 1);
        assert!(res
            .distilled_source
            .contains("def compute(x: int) -> int:\n    # ... (3 lines)\n"));
        assert!(!res.distilled_source.contains("        # ..."));
    }

    #[test]
    fn preserves_nested_callbacks_inside_focused_function() {
        let src = r#"
function other() {
    const a = 1;
    const b = 2;
    return a + b;
}

function focused(items: number[]) {
    return items.map((x) => {
        const y = x * 2;
        const z = y + 1;
        return z;
    });
}
"#;
        let doc = ParsedDocument::parse(src, Language::TypeScript).unwrap();
        let res = distill_context(
            &doc,
            &DistillOptions {
                focus_symbols: vec!["focused".to_string()],
                neighborhood_depth: 0,
            },
        );
        assert_eq!(res.folded_bodies, 1);
        assert!(res.distilled_source.contains("const y = x * 2;"));
    }
}
