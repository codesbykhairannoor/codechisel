pub mod deslop;
pub mod distill;
pub mod error;
pub mod parser;
pub mod pipeline;
pub mod secret;
pub mod shrink;
pub mod symbols;

pub use deslop::{scan_slop_comments, strip_slop_comments, CommentFinding, DeslopResult};
pub use distill::{distill_context, estimate_tokens, DistillOptions, DistillResult};
pub use error::ChiselError;
pub use parser::{Language, ParsedDocument};
pub use pipeline::{run_pipeline, PipelineConfig, PipelineReport};
pub use secret::{
    scan_secrets, scan_secrets_with_config, shannon_entropy, SecretConfig, SecretFinding,
};
pub use shrink::{shrink_terminal_output, strip_ansi, ShrinkProfile, ShrinkResult};
pub use symbols::{extract_symbols, ExtractedSymbol};
