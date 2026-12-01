use std::path::Path;

use serde::{Deserialize, Serialize};
use tree_sitter::{Parser, Tree};

use crate::error::ChiselError;

/// Supported source code languages for single-pass AST analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    TypeScript,
    Tsx,
    JavaScript,
    Rust,
    Python,
    Go,
}

impl Language {
    /// Detect language from a file path extension.
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?;
        Self::from_extension(ext)
    }

    /// Detect language from a file extension string (without leading dot).
    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext.to_ascii_lowercase().as_str() {
            "ts" | "mts" | "cts" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "js" | "mjs" | "cjs" | "jsx" => Some(Self::JavaScript),
            "rs" => Some(Self::Rust),
            "py" | "pyi" => Some(Self::Python),
            "go" => Some(Self::Go),
            _ => None,
        }
    }

    /// Return the Tree-sitter [`tree_sitter::Language`] grammar.
    pub fn tree_sitter_language(self) -> tree_sitter::Language {
        match self {
            Self::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Self::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Self::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            Self::Rust => tree_sitter_rust::LANGUAGE.into(),
            Self::Python => tree_sitter_python::LANGUAGE.into(),
            Self::Go => tree_sitter_go::LANGUAGE.into(),
        }
    }

    /// Human-readable language name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TypeScript => "typescript",
            Self::Tsx => "tsx",
            Self::JavaScript => "javascript",
            Self::Rust => "rust",
            Self::Python => "python",
            Self::Go => "go",
        }
    }
}

/// A parsed source document holding both the original text and its single-pass AST.
#[derive(Debug)]
pub struct ParsedDocument<'a> {
    pub source: &'a str,
    pub language: Language,
    pub tree: Tree,
}

impl<'a> ParsedDocument<'a> {
    /// Parse `source` once into a Tree-sitter AST for the given [`Language`].
    pub fn parse(source: &'a str, language: Language) -> Result<Self, ChiselError> {
        let mut parser = Parser::new();
        parser
            .set_language(&language.tree_sitter_language())
            .map_err(|_| ChiselError::GrammarLoad(language.as_str().to_string()))?;

        let tree = parser.parse(source, None).ok_or(ChiselError::ParseFailed)?;
        Ok(Self {
            source,
            language,
            tree,
        })
    }

    /// Extract the UTF-8 slice of a Tree-sitter node.
    pub fn node_text(&self, node: tree_sitter::Node<'_>) -> &'a str {
        &self.source[node.byte_range()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_supported_extensions() {
        assert_eq!(Language::from_extension("ts"), Some(Language::TypeScript));
        assert_eq!(Language::from_extension("tsx"), Some(Language::Tsx));
        assert_eq!(Language::from_extension("js"), Some(Language::JavaScript));
        assert_eq!(Language::from_extension("rs"), Some(Language::Rust));
        assert_eq!(Language::from_extension("py"), Some(Language::Python));
        assert_eq!(Language::from_extension("txt"), None);
    }

    #[test]
    fn parses_all_supported_languages() {
        let samples = [
            (
                Language::TypeScript,
                "export function add(a: number, b: number): number { return a + b; }",
            ),
            (Language::Tsx, "export const App = () => <div>Hello</div>;"),
            (
                Language::JavaScript,
                "function greet(name) { return `hi ${name}`; }",
            ),
            (
                Language::Rust,
                "pub fn add(a: i32, b: i32) -> i32 { a + b }",
            ),
            (
                Language::Python,
                "def add(a: int, b: int) -> int:\n    return a + b\n",
            ),
        ];

        for (lang, src) in samples {
            let doc = ParsedDocument::parse(src, lang).expect("should parse sample");
            assert!(
                !doc.tree.root_node().has_error(),
                "syntax error for {lang:?}"
            );
        }
    }
}
