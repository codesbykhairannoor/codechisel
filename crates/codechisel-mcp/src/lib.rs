use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use codechisel_core::{
    distill_context, run_pipeline, scan_secrets, shrink_terminal_output, strip_slop_comments,
    DistillOptions, Language, ParsedDocument, PipelineConfig,
};
use codechisel_index::{
    index_directory, read_symbol_source, save_observation, search_memory, search_symbols,
    ChiselStore,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

/// Run the MCP stdio JSON-RPC 2.0 server loop until EOF.
pub fn run_stdio_server() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Some(response) = handle_json_rpc_line(&line) {
            writeln!(out, "{response}")?;
            out.flush()?;
        }
    }
    Ok(())
}

/// Process a single JSON-RPC request line and return an optional serialized response.
pub fn handle_json_rpc_line(line: &str) -> Option<String> {
    let req: JsonRpcRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(e) => {
            let err = JsonRpcResponse {
                jsonrpc: "2.0",
                id: Value::Null,
                result: None,
                error: Some(JsonRpcError {
                    code: -32700,
                    message: format!("parse error: {e}"),
                }),
            };
            return serde_json::to_string(&err).ok();
        }
    };

    let id = req.id?;

    let result = match req.method.as_str() {
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": { "tools": {} },
            "serverInfo": {
                "name": "codechisel-mcp",
                "version": env!("CARGO_PKG_VERSION")
            }
        })),
        "tools/list" => Ok(tools_list()),
        "tools/call" => call_tool(&req.params),
        "ping" => Ok(json!({})),
        other => Err((-32601, format!("method not found: {other}"))),
    };

    let resp = match result {
        Ok(val) => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(val),
            error: None,
        },
        Err((code, message)) => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError { code, message }),
        },
    };

    serde_json::to_string(&resp).ok()
}

fn tools_list() -> Value {
    json!({
        "tools": [
            {
                "name": "chisel_read_distilled",
                "description": "Read a source file with irrelevant function bodies folded to save 60-75% tokens.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "focus_symbols": { "type": "array", "items": { "type": "string" } },
                        "depth": { "type": "integer" }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "chisel_check_secrets",
                "description": "Scan a source file for hardcoded API keys, tokens, and high-entropy secrets.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "path": { "type": "string" } },
                    "required": ["path"]
                }
            },
            {
                "name": "chisel_clean_comments",
                "description": "Detect or strip redundant AI-generated inline comments while preserving docstrings and TODOs.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "write": { "type": "boolean" }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "chisel_check_all",
                "description": "Run single-pass AST secret guard and slop comment detection on a file.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "path": { "type": "string" } },
                    "required": ["path"]
                }
            },
            {
                "name": "chisel_shrink_output",
                "description": "Compress noisy terminal/CLI output while preserving errors and key context.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "output": { "type": "string" },
                        "max_lines": { "type": "integer" }
                    },
                    "required": ["output"]
                }
            },
            {
                "name": "chisel_find_symbol",
                "description": "Search the local SQLite FTS5 symbol index without reading full files.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string" },
                        "root": { "type": "string" },
                        "limit": { "type": "integer" }
                    },
                    "required": ["query"]
                }
            },
            {
                "name": "chisel_read_symbol",
                "description": "Find a symbol and return only its exact source lines from disk.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string" },
                        "root": { "type": "string" }
                    },
                    "required": ["query"]
                }
            },
            {
                "name": "chisel_memory_save",
                "description": "Save a persistent architectural decision or session observation across agent sessions.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "category": { "type": "string" },
                        "title": { "type": "string" },
                        "content": { "type": "string" },
                        "session_id": { "type": "string" }
                    },
                    "required": ["category", "title", "content"]
                }
            },
            {
                "name": "chisel_memory_recall",
                "description": "Recall persistent observations and project context from previous sessions.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string" },
                        "limit": { "type": "integer" }
                    },
                    "required": ["query"]
                }
            }
        ]
    })
}

fn call_tool(params: &Value) -> Result<Value, (i64, String)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or((-32602, "missing tool name".to_string()))?;
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let workspace_root = std::env::current_dir().map_err(err_msg)?;

    let text = match name {
        "chisel_read_distilled" => {
            let path = req_str(&args, "path")?;
            let safe_path = resolve_safe_path(&workspace_root, path)?;
            let focus: Vec<String> = args
                .get("focus_symbols")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let depth = args.get("depth").and_then(Value::as_u64).unwrap_or(0) as usize;

            let (src, lang) = read_and_detect(&safe_path)?;
            let doc = ParsedDocument::parse(&src, lang).map_err(err_msg)?;
            let res = distill_context(
                &doc,
                &DistillOptions {
                    focus_symbols: focus,
                    neighborhood_depth: depth,
                },
            );
            serde_json::to_string_pretty(&res).map_err(err_msg)?
        }
        "chisel_check_secrets" => {
            let path = req_str(&args, "path")?;
            let safe_path = resolve_safe_path(&workspace_root, path)?;
            let (src, lang) = read_and_detect(&safe_path)?;
            let doc = ParsedDocument::parse(&src, lang).map_err(err_msg)?;
            let findings = scan_secrets(&doc, Some(&safe_path));
            serde_json::to_string_pretty(&findings).map_err(err_msg)?
        }
        "chisel_clean_comments" => {
            let path = req_str(&args, "path")?;
            let safe_path = resolve_safe_path(&workspace_root, path)?;
            let write = args.get("write").and_then(Value::as_bool).unwrap_or(false);
            let (src, lang) = read_and_detect(&safe_path)?;
            let doc = ParsedDocument::parse(&src, lang).map_err(err_msg)?;
            let res = strip_slop_comments(&doc);
            if write && res.removed_count > 0 {
                std::fs::write(&safe_path, &res.cleaned_source).map_err(err_msg)?;
            }
            serde_json::to_string_pretty(&res).map_err(err_msg)?
        }
        "chisel_check_all" => {
            let path = req_str(&args, "path")?;
            let safe_path = resolve_safe_path(&workspace_root, path)?;
            let (src, lang) = read_and_detect(&safe_path)?;
            let doc = ParsedDocument::parse(&src, lang).map_err(err_msg)?;
            let report = run_pipeline(
                &doc,
                Some(&safe_path),
                &PipelineConfig {
                    run_secrets: true,
                    run_deslop: true,
                    run_distill: false,
                    run_symbols: false,
                    distill_options: DistillOptions::default(),
                },
            );
            serde_json::to_string_pretty(&report).map_err(err_msg)?
        }
        "chisel_shrink_output" => {
            let output = req_str(&args, "output")?;
            let max_lines = args.get("max_lines").and_then(Value::as_u64).unwrap_or(80) as usize;
            let res = shrink_terminal_output(output, max_lines);
            serde_json::to_string_pretty(&res).map_err(err_msg)?
        }
        "chisel_find_symbol" => {
            let query = req_str(&args, "query")?;
            let root = args.get("root").and_then(Value::as_str).unwrap_or(".");
            let safe_root = resolve_safe_path(&workspace_root, root)?;
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(10) as usize;
            let mut store = open_default_store(&safe_root)?;
            let _ = index_directory(&mut store, &safe_root).map_err(err_msg)?;
            let hits = search_symbols(&store, query, limit).map_err(err_msg)?;
            serde_json::to_string_pretty(&hits).map_err(err_msg)?
        }
        "chisel_read_symbol" => {
            let query = req_str(&args, "query")?;
            let root = args.get("root").and_then(Value::as_str).unwrap_or(".");
            let safe_root = resolve_safe_path(&workspace_root, root)?;
            let mut store = open_default_store(&safe_root)?;
            let _ = index_directory(&mut store, &safe_root).map_err(err_msg)?;
            let hits = search_symbols(&store, query, 1).map_err(err_msg)?;
            let Some(sym) = hits.into_iter().next() else {
                return Ok(json!({
                    "content": [{ "type": "text", "text": "[]" }]
                }));
            };
            let source = read_symbol_source(&safe_root, &sym).map_err(err_msg)?;
            serde_json::to_string_pretty(&json!({
                "symbol": sym,
                "source": source
            }))
            .map_err(err_msg)?
        }
        "chisel_memory_save" => {
            let category = req_str(&args, "category")?;
            let title = req_str(&args, "title")?;
            let content = req_str(&args, "content")?;
            let session_id = args.get("session_id").and_then(Value::as_str);
            let store = open_default_store(&workspace_root)?;
            let id =
                save_observation(&store, session_id, category, title, content).map_err(err_msg)?;
            json!({ "saved_id": id }).to_string()
        }
        "chisel_memory_recall" => {
            let query = req_str(&args, "query")?;
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(5) as usize;
            let store = open_default_store(&workspace_root)?;
            let hits = search_memory(&store, query, limit).map_err(err_msg)?;
            serde_json::to_string_pretty(&hits).map_err(err_msg)?
        }
        other => return Err((-32602, format!("unknown tool: {other}"))),
    };

    Ok(json!({
        "content": [{ "type": "text", "text": text }]
    }))
}

fn resolve_safe_path(root: &Path, user_path: &str) -> Result<PathBuf, (i64, String)> {
    let canon_root = root.canonicalize().map_err(err_msg)?;
    let candidate = Path::new(user_path);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        canon_root.join(candidate)
    };
    let canon_target = joined.canonicalize().map_err(err_msg)?;
    if !canon_target.starts_with(&canon_root) {
        return Err((-32602, format!("path escapes workspace root: {user_path}")));
    }
    Ok(canon_target)
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, (i64, String)> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or((-32602, format!("missing string argument: {key}")))
}

fn read_and_detect(path: &Path) -> Result<(String, Language), (i64, String)> {
    let lang = Language::from_path(path).ok_or_else(|| {
        (
            -32602,
            format!("unsupported file extension: {}", path.display()),
        )
    })?;
    let src = std::fs::read_to_string(path).map_err(err_msg)?;
    Ok((src, lang))
}

fn open_default_store(root: &Path) -> Result<ChiselStore, (i64, String)> {
    let db_path: PathBuf = root.join(".codechisel").join("index.db");
    ChiselStore::open(&db_path).map_err(err_msg)
}

fn err_msg(e: impl std::fmt::Display) -> (i64, String) {
    (-32000, e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_initialize_tools_list_and_shrink_call() {
        let init_req = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let init_resp = handle_json_rpc_line(init_req).unwrap();
        assert!(init_resp.contains("codechisel-mcp"));

        let list_req = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#;
        let list_resp = handle_json_rpc_line(list_req).unwrap();
        assert!(list_resp.contains("chisel_read_symbol"));
        assert!(list_resp.contains("chisel_check_all"));

        let shrink_req = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"chisel_shrink_output","arguments":{"output":"line1\nline1\nline2"}}}"#;
        let shrink_resp = handle_json_rpc_line(shrink_req).unwrap();
        assert!(shrink_resp.contains("repeated 1 more times"));
    }

    #[test]
    fn blocks_path_traversal_outside_workspace_root() {
        let root = std::env::temp_dir().join(format!("codechisel_mcp_sec_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let err = resolve_safe_path(&root, "../../etc/passwd").unwrap_err();
        assert_eq!(err.0, -32602);

        let err_abs = resolve_safe_path(&root, "/etc/passwd").unwrap_err();
        assert_eq!(err_abs.0, -32602);
        assert!(err_abs.1.contains("escapes workspace root"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn exercises_ast_tools_on_workspace_file() {
        let cwd = std::env::current_dir().unwrap();
        if cwd.join("src/lib.rs").exists() {
            for tool in [
                "chisel_check_all",
                "chisel_check_secrets",
                "chisel_read_distilled",
                "chisel_clean_comments",
            ] {
                let req = format!(
                    r#"{{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{{"name":"{tool}","arguments":{{"path":"src/lib.rs"}}}}}}"#
                );
                let resp = handle_json_rpc_line(&req).unwrap();
                assert!(!resp.contains("\"error\""), "tool {tool} failed: {resp}");
            }
        }
    }
}
