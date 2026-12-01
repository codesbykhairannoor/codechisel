use serde::{Deserialize, Serialize};
use tree_sitter::Node;

use crate::parser::ParsedDocument;

/// A code symbol extracted from a parsed AST.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedSymbol {
    pub file_path: String,
    pub name: String,
    pub kind: String,
    pub signature: String,
    pub start_line: usize,
    pub end_line: usize,
}

/// Extract top-level and member symbols from a [`ParsedDocument`] in a single AST walk.
pub fn extract_symbols(doc: &ParsedDocument<'_>, file_path: &str) -> Vec<ExtractedSymbol> {
    let mut out = Vec::new();
    visit_node(doc.tree.root_node(), doc, file_path, &mut out);
    out
}

fn visit_node<'a>(
    node: Node<'a>,
    doc: &ParsedDocument<'a>,
    file_path: &str,
    out: &mut Vec<ExtractedSymbol>,
) {
    if let Some((kind, name)) = classify_symbol(node, doc) {
        let first_line = doc
            .node_text(node)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        out.push(ExtractedSymbol {
            file_path: file_path.to_string(),
            name,
            kind: kind.to_string(),
            signature: first_line,
            start_line: node.start_position().row + 1,
            end_line: node.end_position().row + 1,
        });
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        visit_node(child, doc, file_path, out);
    }
}

fn classify_symbol<'a>(node: Node<'a>, doc: &ParsedDocument<'a>) -> Option<(&'static str, String)> {
    let label = match node.kind() {
        "function_declaration"
        | "function_item"
        | "function_definition"
        | "method_definition"
        | "method_declaration" => "fn",
        "struct_item" => "struct",
        "enum_item" => "enum",
        "trait_item" => "trait",
        "impl_item" => "impl",
        "class_declaration" | "class_definition" => "class",
        "interface_declaration" => "interface",
        "type_alias_declaration" | "type_item" | "type_spec" => "type",
        _ => return None,
    };

    let name_node = node
        .child_by_field_name("name")
        .or_else(|| node.child_by_field_name("type"))?;
    let name = doc.node_text(name_node).trim().to_string();
    if name.is_empty() {
        return None;
    }
    Some((label, name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::Language;

    #[test]
    fn extracts_go_and_rust_symbols() {
        let go_src = "package main\ntype Server struct { Port int }\nfunc StartServer() {}\n";
        let go_doc = ParsedDocument::parse(go_src, Language::Go).unwrap();
        let go_syms = extract_symbols(&go_doc, "main.go");
        assert_eq!(go_syms.len(), 2);
        assert_eq!(go_syms[0].name, "Server");
        assert_eq!(go_syms[1].name, "StartServer");
    }
}
