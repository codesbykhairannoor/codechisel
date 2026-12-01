use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::db::ChiselStore;
use crate::error::IndexError;

/// A persistent observation or architectural decision stored across agent sessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryRecord {
    pub id: i64,
    pub session_id: Option<String>,
    pub category: String,
    pub title: String,
    pub content: String,
    pub created_at: i64,
}

/// Save a distilled observation or decision into persistent memory.
pub fn save_observation(
    store: &ChiselStore,
    session_id: Option<&str>,
    category: &str,
    title: &str,
    content: &str,
) -> Result<i64, IndexError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);

    store.conn.execute(
        "INSERT INTO memories (session_id, category, title, content, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![session_id, category, title, content, now],
    )?;

    Ok(store.conn.last_insert_rowid())
}

/// Delete a memory entry by its row ID. Returns `true` if a row was deleted.
pub fn delete_memory(store: &ChiselStore, id: i64) -> Result<bool, IndexError> {
    let affected = store
        .conn
        .execute("DELETE FROM memories WHERE id = ?1", params![id])?;
    Ok(affected > 0)
}

/// Return total number of stored memory records.
pub fn memory_count(store: &ChiselStore) -> Result<usize, IndexError> {
    let count: i64 = store
        .conn
        .query_row("SELECT COUNT(*) FROM memories", [], |row| row.get(0))?;
    Ok(count as usize)
}

/// Recall relevant memories using SQLite FTS5 search.
pub fn search_memory(
    store: &ChiselStore,
    query: &str,
    limit: usize,
) -> Result<Vec<MemoryRecord>, IndexError> {
    let fts = query
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .map(|t| format!("\"{t}\"*"))
        .collect::<Vec<_>>()
        .join(" ");

    if fts.is_empty() {
        return recent_memories(store, limit);
    }

    let mut stmt = store.conn.prepare(
        "SELECT m.id, m.session_id, m.category, m.title, m.content, m.created_at
         FROM memories_fts f
         JOIN memories m ON m.id = f.rowid
         WHERE memories_fts MATCH ?1
         ORDER BY rank, m.created_at DESC
         LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![fts, limit as i64], map_memory_row)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

/// Return the most recent memories across sessions.
pub fn recent_memories(store: &ChiselStore, limit: usize) -> Result<Vec<MemoryRecord>, IndexError> {
    let mut stmt = store.conn.prepare(
        "SELECT id, session_id, category, title, content, created_at
         FROM memories
         ORDER BY created_at DESC, id DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit as i64], map_memory_row)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn map_memory_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MemoryRecord> {
    Ok(MemoryRecord {
        id: row.get(0)?,
        session_id: row.get(1)?,
        category: row.get(2)?,
        title: row.get(3)?,
        content: row.get(4)?,
        created_at: row.get(5)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_fts_keywords_and_empty_queries() {
        let store = ChiselStore::open_in_memory().unwrap();
        save_observation(
            &store,
            None,
            "note",
            "NOT OR AND",
            "Testing FTS reserved words",
        )
        .unwrap();

        let hits = search_memory(&store, "NOT", 5).unwrap();
        assert_eq!(hits.len(), 1);

        let recent = search_memory(&store, "!!!", 5).unwrap();
        assert_eq!(recent.len(), 1);

        assert!(!delete_memory(&store, 99999).unwrap());
    }
}
