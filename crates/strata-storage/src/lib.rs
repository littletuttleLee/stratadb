//! Storage engine layer for StrataDB.
//!
//! Phase 0 provides [`InMemoryEngine`] as a thread-safe reference implementation
//! of [`strata_common::StorageEngine`]. Phase 1 implements the disk-backed
//! LSM-Tree engine with SkipList MemTable, CRC32C WAL, SSTables, Bloom filters,
//! LRU block cache, and leveled compaction.

#![forbid(unsafe_code)]

pub mod bloom;
pub mod cache;
pub mod checksum;
pub mod compaction;
pub mod engine;
pub mod key;
pub mod manifest;
pub mod memory;
pub mod memtable;
pub mod merge_iter;
pub mod options;
pub mod skiplist;
pub mod sstable;
pub mod wal;

pub use engine::LsmEngine;
pub use memory::InMemoryEngine;
pub use options::{LsmOptions, LsmStats};

/// Returns metadata describing this crate.
pub fn module_info() -> &'static str {
    "strata-storage (Phase 0: InMemoryEngine; Phase 1: LSM-Tree)"
}
