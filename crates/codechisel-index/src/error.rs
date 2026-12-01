use thiserror::Error;

/// Errors returned by `codechisel-index` operations.
#[derive(Debug, Error)]
pub enum IndexError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("AST error: {0}")]
    Ast(#[from] codechisel_core::ChiselError),
}
