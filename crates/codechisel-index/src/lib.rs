pub mod db;
pub mod error;
pub mod memory;
pub mod symbols;

pub use db::ChiselStore;
pub use error::IndexError;
pub use memory::{
    delete_memory, memory_count, recent_memories, save_observation, search_memory, MemoryRecord,
};
pub use symbols::{index_directory, read_symbol_source, search_symbols, IndexStats, SymbolRecord};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_recalls_and_deletes_session_memory() {
        let store = ChiselStore::open_in_memory().unwrap();
        let id = save_observation(
            &store,
            Some("sess-1"),
            "architecture",
            "Auth uses JWT RS256",
            "Moved session validation from cookies to stateless RS256 JWT tokens.",
        )
        .unwrap();

        assert_eq!(memory_count(&store).unwrap(), 1);
        let hits = search_memory(&store, "JWT", 5).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].title, "Auth uses JWT RS256");

        assert!(delete_memory(&store, id).unwrap());
        assert_eq!(memory_count(&store).unwrap(), 0);
    }

    #[test]
    fn indexes_prunes_and_reads_symbol_source() {
        let dir = std::env::temp_dir().join("codechisel_index_extreme_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file_a = dir.join("sample.rs");
        let file_b = dir.join("temp_deleted.go");
        std::fs::write(
            &file_a,
            "pub struct Engine;\npub fn ignite_core(x: i32) -> i32 {\n    x + 1\n}\n",
        )
        .unwrap();
        std::fs::write(&file_b, "package main\nfunc OldFunc() {}\n").unwrap();

        let mut store = ChiselStore::open_in_memory().unwrap();
        let stats1 = index_directory(&mut store, &dir).unwrap();
        assert_eq!(stats1.files_scanned, 2);
        assert_eq!(stats1.files_updated, 2);
        assert_eq!(stats1.files_pruned, 0);

        std::fs::remove_file(&file_b).unwrap();
        let stats2 = index_directory(&mut store, &dir).unwrap();
        assert_eq!(stats2.files_updated, 0);
        assert_eq!(stats2.files_pruned, 1);

        let hits = search_symbols(&store, "ignite", 5).unwrap();
        assert_eq!(hits.len(), 1);
        let snippet = read_symbol_source(&dir, &hits[0]).unwrap();
        assert!(snippet.contains("pub fn ignite_core"));
        assert!(!snippet.contains("pub struct Engine"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
