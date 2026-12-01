use std::collections::HashSet;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use codechisel_core::{extract_symbols, Language, ParsedDocument};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use walkdir::{DirEntry, WalkDir};

use crate::db::ChiselStore;
use crate::error::IndexError;

/// A code symbol indexed from a source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolRecord {
    pub file_path: String,
    pub name: String,
    pub kind: String,
    pub signature: String,
    pub start_line: usize,
    pub end_line: usize,
}

/// Summary of an incremental directory indexing run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexStats {
    pub files_scanned: usize,
    pub files_updated: usize,
    pub files_pruned: usize,
    pub symbols_indexed: usize,
}

/// Incrementally index all supported source files under `root` and prune deleted files.
pub fn index_directory(store: &mut ChiselStore, root: &Path) -> Result<IndexStats, IndexError> {
    if !root.exists() {
        return Err(IndexError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("index root does not exist: {}", root.display()),
        )));
    }

    let mut stats = IndexStats {
        files_scanned: 0,
        files_updated: 0,
        files_pruned: 0,
        symbols_indexed: 0,
    };

    let mut seen_paths = HashSet::new();
    let single_file_root = root.is_file();

    let walker = WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| !is_ignored_dir(e));

    for entry in walker.filter_map(Result::ok) {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let Some(lang) = Language::from_path(path) else {
            continue;
        };

        stats.files_scanned += 1;
        let rel_path = if single_file_root {
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.to_string_lossy().into_owned())
        } else {
            path.strip_prefix(root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/")
        };
        seen_paths.insert(rel_path.clone());

        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };
        let hash = sha256_hex(&content);

        let existing_hash: Option<String> = store
            .conn
            .query_row(
                "SELECT sha256 FROM files WHERE path = ?1",
                params![&rel_path],
                |row| row.get(0),
            )
            .ok();

        if existing_hash.as_deref() == Some(hash.as_str()) {
            continue;
        }

        let doc = ParsedDocument::parse(&content, lang)?;
        let extracted = extract_symbols(&doc, &rel_path);
        let symbol_count = extracted.len();

        let tx = store.conn.transaction()?;
        tx.execute(
            "DELETE FROM symbols WHERE file_path = ?1",
            params![&rel_path],
        )?;
        for sym in &extracted {
            tx.execute(
                "INSERT INTO symbols (file_path, name, kind, signature, start_line, end_line)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    sym.file_path,
                    sym.name,
                    sym.kind,
                    sym.signature,
                    sym.start_line as i64,
                    sym.end_line as i64
                ],
            )?;
        }

        let now = unix_now();
        tx.execute(
            "INSERT INTO files (path, sha256, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(path) DO UPDATE SET sha256 = excluded.sha256, updated_at = excluded.updated_at",
            params![&rel_path, &hash, now],
        )?;
        tx.commit()?;

        stats.files_updated += 1;
        stats.symbols_indexed += symbol_count;
    }

    let tracked_paths: Vec<String> = {
        let mut stmt = store.conn.prepare("SELECT path FROM files")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.filter_map(Result::ok).collect()
    };

    for tracked in tracked_paths {
        if !seen_paths.contains(&tracked) {
            let tx = store.conn.transaction()?;
            tx.execute(
                "DELETE FROM symbols WHERE file_path = ?1",
                params![&tracked],
            )?;
            tx.execute("DELETE FROM files WHERE path = ?1", params![&tracked])?;
            tx.commit()?;
            stats.files_pruned += 1;
        }
    }

    Ok(stats)
}

/// Read only the exact line range of a [`SymbolRecord`] from disk.
pub fn read_symbol_source(root: &Path, symbol: &SymbolRecord) -> Result<String, IndexError> {
    let full_path = root.join(&symbol.file_path);
    let content = std::fs::read_to_string(full_path)?;
    let start_idx = symbol.start_line.saturating_sub(1);
    let count = symbol.end_line.saturating_sub(start_idx);
    let slice: Vec<&str> = content.lines().skip(start_idx).take(count).collect();
    Ok(slice.join("\n"))
}

/// Search indexed symbols using SQLite FTS5 (with LIKE fallback for special characters).
pub fn search_symbols(
    store: &ChiselStore,
    query: &str,
    limit: usize,
) -> Result<Vec<SymbolRecord>, IndexError> {
    let fts_query = sanitize_fts_query(query);
    if !fts_query.is_empty() {
        let mut stmt = store.conn.prepare(
            "SELECT s.file_path, s.name, s.kind, s.signature, s.start_line, s.end_line
             FROM symbols_fts f
             JOIN symbols s ON s.id = f.rowid
             WHERE symbols_fts MATCH ?1
             ORDER BY rank
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![fts_query, limit as i64], map_symbol_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        if !out.is_empty() {
            return Ok(out);
        }
    }

    let escaped = escape_like(query);
    let like = format!("%{escaped}%");
    let mut stmt = store.conn.prepare(
        "SELECT file_path, name, kind, signature, start_line, end_line
         FROM symbols
         WHERE name LIKE ?1 ESCAPE '\\' OR signature LIKE ?1 ESCAPE '\\'
         LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![like, limit as i64], map_symbol_row)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn escape_like(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn map_symbol_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SymbolRecord> {
    Ok(SymbolRecord {
        file_path: row.get(0)?,
        name: row.get(1)?,
        kind: row.get(2)?,
        signature: row.get(3)?,
        start_line: row.get::<_, i64>(4)? as usize,
        end_line: row.get::<_, i64>(5)? as usize,
    })
}

fn is_ignored_dir(entry: &DirEntry) -> bool {
    if !entry.file_type().is_dir() {
        return false;
    }
    let name = entry.file_name().to_string_lossy();
    matches!(
        name.as_ref(),
        ".git"
            | "target"
            | "node_modules"
            | ".codechisel"
            | "dist"
            | "build"
            | "__pycache__"
            | ".venv"
    )
}

fn sha256_hex(content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    format!("{:x}", hasher.finalize())
}

fn sanitize_fts_query(raw: &str) -> String {
    raw.split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .map(|t| format!("\"{t}\"*"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_nonexistent_root_without_wiping_existing_index() {
        let mut store = ChiselStore::open_in_memory().unwrap();
        let err =
            index_directory(&mut store, Path::new("/nonexistent/path/codechisel_xyz")).unwrap_err();
        assert!(matches!(err, IndexError::Io(_)));
    }

    #[test]
    fn handles_fts_reserved_keywords_and_like_wildcards_safely() {
        let dir = std::env::temp_dir().join(format!("codechisel_sym_fts_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("lib.rs");
        std::fs::write(&file, "pub fn not_and_or() {}\n").unwrap();

        let mut store = ChiselStore::open_in_memory().unwrap();
        let stats = index_directory(&mut store, &file).unwrap();
        assert_eq!(stats.files_scanned, 1);

        let _ = search_symbols(&store, "NOT", 5).unwrap();
        let _ = search_symbols(&store, "AND OR", 5).unwrap();
        let hits = search_symbols(&store, "not_and_or", 5).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].file_path, "lib.rs");

        assert!(search_symbols(&store, "%", 5).unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
