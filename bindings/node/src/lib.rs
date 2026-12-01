use std::path::Path;

use codechisel_core::{
    distill_context as core_distill, extract_symbols as core_extract_symbols,
    scan_secrets as core_scan_secrets, shrink_terminal_output as core_shrink,
    strip_slop_comments as core_deslop, DistillOptions, Language, ParsedDocument,
};
use napi::bindgen_prelude::*;
use napi_derive::napi;

#[napi(object)]
pub struct JsSecretFinding {
    pub line: u32,
    pub column: u32,
    pub rule: String,
    pub identifier: Option<String>,
    pub redacted_preview: String,
}

#[napi(object)]
pub struct JsCommentFinding {
    pub line: u32,
    pub reason: String,
    pub text: String,
}

#[napi(object)]
pub struct JsDeslopResult {
    pub cleaned_source: String,
    pub removed_count: u32,
    pub findings: Vec<JsCommentFinding>,
}

#[napi(object)]
pub struct JsDistillResult {
    pub distilled_source: String,
    pub folded_bodies: u32,
    pub original_bytes: u32,
    pub distilled_bytes: u32,
    pub original_tokens: u32,
    pub distilled_tokens: u32,
    pub tokens_saved: u32,
    pub reduction_percent: f64,
}

#[napi(object)]
pub struct JsShrinkResult {
    pub compacted: String,
    pub original_lines: u32,
    pub compacted_lines: u32,
}

#[napi(object)]
pub struct JsSymbolRecord {
    pub file_path: String,
    pub name: String,
    pub kind: String,
    pub signature: String,
    pub start_line: u32,
    pub end_line: u32,
}

fn parse_lang(language: &str) -> Result<Language> {
    Language::from_extension(language)
        .or_else(|| match language.to_ascii_lowercase().as_str() {
            "typescript" => Some(Language::TypeScript),
            "tsx" => Some(Language::Tsx),
            "javascript" => Some(Language::JavaScript),
            "rust" => Some(Language::Rust),
            "python" => Some(Language::Python),
            "go" => Some(Language::Go),
            _ => None,
        })
        .ok_or_else(|| Error::from_reason(format!("unsupported language: {language}")))
}

#[napi]
pub fn scan_secrets(
    source: String,
    language: String,
    file_path: Option<String>,
) -> Result<Vec<JsSecretFinding>> {
    let lang = parse_lang(&language)?;
    let doc = ParsedDocument::parse(&source, lang)
        .map_err(|e| Error::from_reason(e.to_string()))?;
    let findings = core_scan_secrets(&doc, file_path.as_deref().map(Path::new));

    Ok(findings
        .into_iter()
        .map(|f| JsSecretFinding {
            line: f.line as u32,
            column: f.column as u32,
            rule: f.rule,
            identifier: f.identifier,
            redacted_preview: f.redacted_preview,
        })
        .collect())
}

#[napi]
pub fn strip_slop_comments(source: String, language: String) -> Result<JsDeslopResult> {
    let lang = parse_lang(&language)?;
    let doc = ParsedDocument::parse(&source, lang)
        .map_err(|e| Error::from_reason(e.to_string()))?;
    let res = core_deslop(&doc);

    Ok(JsDeslopResult {
        cleaned_source: res.cleaned_source,
        removed_count: res.removed_count as u32,
        findings: res
            .findings
            .into_iter()
            .map(|f| JsCommentFinding {
                line: f.line as u32,
                reason: f.reason,
                text: f.text,
            })
            .collect(),
    })
}

#[napi]
pub fn distill_context(
    source: String,
    language: String,
    focus_symbols: Option<Vec<String>>,
    neighborhood_depth: Option<u32>,
) -> Result<JsDistillResult> {
    let lang = parse_lang(&language)?;
    let doc = ParsedDocument::parse(&source, lang)
        .map_err(|e| Error::from_reason(e.to_string()))?;
    let res = core_distill(
        &doc,
        &DistillOptions {
            focus_symbols: focus_symbols.unwrap_or_default(),
            neighborhood_depth: neighborhood_depth.unwrap_or(0) as usize,
        },
    );

    let tokens_saved = res.tokens_saved() as u32;
    let reduction_percent = res.reduction_percent();

    Ok(JsDistillResult {
        distilled_source: res.distilled_source,
        folded_bodies: res.folded_bodies as u32,
        original_bytes: res.original_bytes as u32,
        distilled_bytes: res.distilled_bytes as u32,
        original_tokens: res.original_tokens as u32,
        distilled_tokens: res.distilled_tokens as u32,
        tokens_saved,
        reduction_percent,
    })
}

#[napi]
pub fn shrink_output(output: String, max_lines: Option<u32>) -> JsShrinkResult {
    let res = core_shrink(&output, max_lines.unwrap_or(80) as usize);
    JsShrinkResult {
        compacted: res.compacted,
        original_lines: res.original_lines as u32,
        compacted_lines: res.compacted_lines as u32,
    }
}

#[napi]
pub fn extract_symbols(
    source: String,
    language: String,
    file_path: Option<String>,
) -> Result<Vec<JsSymbolRecord>> {
    let lang = parse_lang(&language)?;
    let doc = ParsedDocument::parse(&source, lang)
        .map_err(|e| Error::from_reason(e.to_string()))?;
    let syms = core_extract_symbols(&doc, file_path.as_deref().unwrap_or("<memory>"));

    Ok(syms
        .into_iter()
        .map(|s| JsSymbolRecord {
            file_path: s.file_path,
            name: s.name,
            kind: s.kind,
            signature: s.signature,
            start_line: s.start_line as u32,
            end_line: s.end_line as u32,
        })
        .collect())
}
