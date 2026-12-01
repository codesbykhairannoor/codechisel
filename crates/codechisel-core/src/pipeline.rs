use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::deslop::{strip_slop_comments, DeslopResult};
use crate::distill::{distill_context, DistillOptions, DistillResult};
use crate::parser::ParsedDocument;
use crate::secret::{scan_secrets, SecretFinding};
use crate::symbols::{extract_symbols, ExtractedSymbol};

/// Configuration for the unified single-pass AST pipeline.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PipelineConfig {
    pub run_secrets: bool,
    pub run_deslop: bool,
    pub run_distill: bool,
    pub run_symbols: bool,
    pub distill_options: DistillOptions,
}

impl PipelineConfig {
    /// Enable all four AST passes.
    pub fn all() -> Self {
        Self {
            run_secrets: true,
            run_deslop: true,
            run_distill: true,
            run_symbols: true,
            distill_options: DistillOptions::default(),
        }
    }
}

/// Combined output from running multiple passes over a single parsed AST.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineReport {
    pub secrets: Vec<SecretFinding>,
    pub deslop: Option<DeslopResult>,
    pub distill: Option<DistillResult>,
    pub symbols: Vec<ExtractedSymbol>,
}

/// Execute enabled passes over an already-parsed [`ParsedDocument`] without re-parsing.
pub fn run_pipeline(
    doc: &ParsedDocument<'_>,
    file_path: Option<&Path>,
    config: &PipelineConfig,
) -> PipelineReport {
    let secrets = if config.run_secrets {
        scan_secrets(doc, file_path)
    } else {
        Vec::new()
    };

    let deslop = if config.run_deslop {
        Some(strip_slop_comments(doc))
    } else {
        None
    };

    let distill = if config.run_distill {
        Some(distill_context(doc, &config.distill_options))
    } else {
        None
    };

    let symbols = if config.run_symbols {
        let path_str = file_path
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "<memory>".to_string());
        extract_symbols(doc, &path_str)
    } else {
        Vec::new()
    };

    PipelineReport {
        secrets,
        deslop,
        distill,
        symbols,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::Language;

    #[test]
    fn runs_all_passes_in_single_parse() {
        let src = r#"
/// Greets user.
pub fn greet(name: &str) -> String {
    // Here we format the greeting
    let api_key = "sk-proj-1234567890abcdef1234567890abcdef";
    let msg = format!("hi {name} {api_key}");
    msg
}
"#;
        let doc = ParsedDocument::parse(src, Language::Rust).unwrap();
        let report = run_pipeline(
            &doc,
            Some(Path::new("src/greet.rs")),
            &PipelineConfig::all(),
        );
        assert_eq!(report.secrets.len(), 1);
        assert_eq!(report.deslop.as_ref().unwrap().removed_count, 1);
        assert_eq!(report.distill.as_ref().unwrap().folded_bodies, 1);
        assert_eq!(report.symbols.len(), 1);
        assert_eq!(report.symbols[0].name, "greet");
    }
}
