use thiserror::Error;

/// Errors returned by `codechisel-core` operations.
#[derive(Debug, Error)]
pub enum ChiselError {
    /// The provided file extension or language identifier is not supported.
    #[error("unsupported language: {0}")]
    UnsupportedLanguage(String),

    /// Tree-sitter failed to initialize the requested language grammar.
    #[error("failed to load tree-sitter grammar for {0}")]
    GrammarLoad(String),

    /// Tree-sitter failed to produce a syntax tree for the input source.
    #[error("failed to parse source code")]
    ParseFailed,
}
