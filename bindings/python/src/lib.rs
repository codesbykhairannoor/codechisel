use std::path::Path;

use codechisel_core::{
    distill_context as core_distill, extract_symbols as core_extract_symbols,
    scan_secrets as core_scan_secrets, shrink_terminal_output as core_shrink,
    strip_slop_comments as core_deslop, DistillOptions, Language, ParsedDocument,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};

fn parse_lang(language: &str) -> PyResult<Language> {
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
        .ok_or_else(|| PyValueError::new_err(format!("unsupported language: {language}")))
}

#[pyfunction]
#[pyo3(signature = (source, language, file_path=None))]
fn scan_secrets<'py>(
    py: Python<'py>,
    source: &str,
    language: &str,
    file_path: Option<&str>,
) -> PyResult<Bound<'py, PyList>> {
    let lang = parse_lang(language)?;
    let doc = ParsedDocument::parse(source, lang)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let findings = core_scan_secrets(&doc, file_path.map(Path::new));

    let list = PyList::empty(py);
    for f in findings {
        let d = PyDict::new(py);
        d.set_item("line", f.line)?;
        d.set_item("column", f.column)?;
        d.set_item("rule", f.rule)?;
        d.set_item("identifier", f.identifier)?;
        d.set_item("redacted_preview", f.redacted_preview)?;
        list.append(d)?;
    }
    Ok(list)
}

#[pyfunction]
fn strip_slop_comments<'py>(
    py: Python<'py>,
    source: &str,
    language: &str,
) -> PyResult<Bound<'py, PyDict>> {
    let lang = parse_lang(language)?;
    let doc = ParsedDocument::parse(source, lang)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let res = core_deslop(&doc);

    let out = PyDict::new(py);
    out.set_item("cleaned_source", res.cleaned_source)?;
    out.set_item("removed_count", res.removed_count)?;
    let findings = PyList::empty(py);
    for f in res.findings {
        let d = PyDict::new(py);
        d.set_item("line", f.line)?;
        d.set_item("reason", f.reason)?;
        d.set_item("text", f.text)?;
        findings.append(d)?;
    }
    out.set_item("findings", findings)?;
    Ok(out)
}

#[pyfunction]
#[pyo3(signature = (source, language, focus_symbols=vec![], neighborhood_depth=0))]
fn distill_context<'py>(
    py: Python<'py>,
    source: &str,
    language: &str,
    focus_symbols: Vec<String>,
    neighborhood_depth: usize,
) -> PyResult<Bound<'py, PyDict>> {
    let lang = parse_lang(language)?;
    let doc = ParsedDocument::parse(source, lang)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let res = core_distill(
        &doc,
        &DistillOptions {
            focus_symbols,
            neighborhood_depth,
        },
    );

    let out = PyDict::new(py);
    out.set_item("distilled_source", &res.distilled_source)?;
    out.set_item("folded_bodies", res.folded_bodies)?;
    out.set_item("original_bytes", res.original_bytes)?;
    out.set_item("distilled_bytes", res.distilled_bytes)?;
    out.set_item("original_tokens", res.original_tokens)?;
    out.set_item("distilled_tokens", res.distilled_tokens)?;
    out.set_item("tokens_saved", res.tokens_saved())?;
    out.set_item("reduction_percent", res.reduction_percent())?;
    Ok(out)
}

#[pyfunction]
#[pyo3(signature = (output, max_lines=80))]
fn shrink_output<'py>(
    py: Python<'py>,
    output: &str,
    max_lines: usize,
) -> PyResult<Bound<'py, PyDict>> {
    let res = core_shrink(output, max_lines);
    let out = PyDict::new(py);
    out.set_item("compacted", res.compacted)?;
    out.set_item("original_lines", res.original_lines)?;
    out.set_item("compacted_lines", res.compacted_lines)?;
    Ok(out)
}

#[pyfunction]
#[pyo3(signature = (source, language, file_path="<memory>"))]
fn extract_symbols<'py>(
    py: Python<'py>,
    source: &str,
    language: &str,
    file_path: &str,
) -> PyResult<Bound<'py, PyList>> {
    let lang = parse_lang(language)?;
    let doc = ParsedDocument::parse(source, lang)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let syms = core_extract_symbols(&doc, file_path);

    let list = PyList::empty(py);
    for s in syms {
        let d = PyDict::new(py);
        d.set_item("file_path", s.file_path)?;
        d.set_item("name", s.name)?;
        d.set_item("kind", s.kind)?;
        d.set_item("signature", s.signature)?;
        d.set_item("start_line", s.start_line)?;
        d.set_item("end_line", s.end_line)?;
        list.append(d)?;
    }
    Ok(list)
}

#[pymodule]
fn codechisel(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(scan_secrets, m)?)?;
    m.add_function(wrap_pyfunction!(strip_slop_comments, m)?)?;
    m.add_function(wrap_pyfunction!(distill_context, m)?)?;
    m.add_function(wrap_pyfunction!(shrink_output, m)?)?;
    m.add_function(wrap_pyfunction!(extract_symbols, m)?)?;
    Ok(())
}
