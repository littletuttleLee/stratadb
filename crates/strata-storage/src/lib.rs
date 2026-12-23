//! Storage engine layer for StrataDB.
//!
//! Phase 0 provides [`InMemoryEngine`] as a thread-safe reference implementation
//! of [`StorageEngine`]. Phase 1 will add the disk-backed LSM-Tree engine with
//! SkipList MemTable, CRC32 WAL, SSTables, Bloom filters, and leveled compaction.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::RwLock;

use strata_common::{Key, KvPair, Result, StorageEngine, StrataError, Value};

/// Thread-safe in-memory reference implementation of [`StorageEngine`].
#[derive(Debug, Default)]
pub struct InMemoryEngine {
    inner: RwLock<BTreeMap<Key, Value>>,
}

impl InMemoryEngine {
    /// Creates an empty [`InMemoryEngine`].
    pub fn new() -> Self {
        Self::default()
    }
}

impl StorageEngine for InMemoryEngine {
    fn get(&self, key: &[u8]) -> Result<Option<Value>> {
        let guard = self
            .inner
            .read()
            .map_err(|_| StrataError::Internal("storage lock poisoned".to_string()))?;
        Ok(guard.get(key).cloned())
    }

    fn put(&self, key: Key, value: Value) -> Result<()> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| StrataError::Internal("storage lock poisoned".to_string()))?;
        guard.insert(key, value);
        Ok(())
    }

    fn delete(&self, key: &[u8]) -> Result<()> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| StrataError::Internal("storage lock poisoned".to_string()))?;
        guard.remove(key);
        Ok(())
    }

    fn scan(&self, start: &[u8], end: &[u8]) -> Result<Vec<KvPair>> {
        if start >= end {
            return Ok(Vec::new());
        }
        let guard = self
            .inner
            .read()
            .map_err(|_| StrataError::Internal("storage lock poisoned".to_string()))?;
        let pairs = guard
            .range::<[u8], _>((Bound::Included(start), Bound::Excluded(end)))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        Ok(pairs)
    }

    fn flush(&self) -> Result<()> {
        // In-memory storage has no buffered disk writes to flush.
        Ok(())
    }
}

/// Returns metadata describing this crate.
pub fn module_info() -> &'static str {
    "strata-storage (Phase 0: InMemoryEngine; Phase 1: LSM-Tree)"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_get_overwrite_and_delete() -> Result<()> {
        let engine = InMemoryEngine::new();
        assert_eq!(engine.get(b"alpha")?, None);

        engine.put(b"alpha".to_vec(), b"one".to_vec())?;
        assert_eq!(engine.get(b"alpha")?, Some(b"one".to_vec()));

        engine.put(b"alpha".to_vec(), b"two".to_vec())?;
        assert_eq!(engine.get(b"alpha")?, Some(b"two".to_vec()));

        engine.delete(b"alpha")?;
        assert_eq!(engine.get(b"alpha")?, None);
        engine.flush()?;
        Ok(())
    }

    #[test]
    fn scan_respects_half_open_bounds() -> Result<()> {
        let engine = InMemoryEngine::new();
        engine.put(b"a".to_vec(), b"1".to_vec())?;
        engine.put(b"b".to_vec(), b"2".to_vec())?;
        engine.put(b"c".to_vec(), b"3".to_vec())?;
        engine.put(b"d".to_vec(), b"4".to_vec())?;

        let result = engine.scan(b"b", b"d")?;
        assert_eq!(
            result,
            vec![
                (b"b".to_vec(), b"2".to_vec()),
                (b"c".to_vec(), b"3".to_vec()),
            ]
        );

        assert!(engine.scan(b"d", b"b")?.is_empty());
        assert!(engine.scan(b"b", b"b")?.is_empty());
        Ok(())
    }
}
