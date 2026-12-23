use std::ops::Bound;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::key::{InternalKey, KeyKind, SequenceNumber};
use crate::skiplist::SkipList;

/// Computes the exclusive lexicographic upper bound for all byte slices sharing `prefix`.
///
/// - `b""` -> `Bound::Unbounded`
/// - `b"ab"` -> `Bound::Excluded(b"ac".to_vec())`
/// - `b"a\xff"` -> `Bound::Excluded(b"b".to_vec())`
/// - `b"\xff"` / `b"\xff\xff"` -> `Bound::Unbounded` (overflow-safe)
pub(crate) fn prefix_upper_bound(prefix: &[u8]) -> Bound<Vec<u8>> {
    let mut upper = prefix.to_vec();
    while let Some(last) = upper.pop() {
        if last < u8::MAX {
            upper.push(last + 1);
            return Bound::Excluded(upper);
        }
    }
    Bound::Unbounded
}

/// Active writable MemTable backed by a thread-safe [`SkipList`].
///
/// Maintains zero locks of its own; sequence bounds are updated with lock-free
/// atomics strictly after `SkipList::insert` returns.
#[derive(Debug)]
pub struct MemTable {
    wal_id: u64,
    entries: SkipList,
    has_entries: AtomicBool,
    min_seq: AtomicU64,
    max_seq: AtomicU64,
}

impl MemTable {
    /// Creates an empty [`MemTable`] associated with `wal_id` and seeded with `rng_seed`.
    pub fn new(wal_id: u64, rng_seed: u64) -> Self {
        Self {
            wal_id,
            entries: SkipList::new(rng_seed),
            has_entries: AtomicBool::new(false),
            min_seq: AtomicU64::new(u64::MAX),
            max_seq: AtomicU64::new(0),
        }
    }

    fn record_seq(&self, seq: SequenceNumber) {
        self.min_seq.fetch_min(seq, Ordering::AcqRel);
        self.max_seq.fetch_max(seq, Ordering::AcqRel);
        self.has_entries.store(true, Ordering::Release);
    }

    /// Returns the WAL segment ID backing this MemTable.
    pub fn wal_id(&self) -> u64 {
        self.wal_id
    }

    /// Returns the smallest sequence number inserted into this MemTable, if non-empty.
    pub fn min_seq(&self) -> Option<SequenceNumber> {
        if !self.has_entries.load(Ordering::Acquire) {
            return None;
        }
        Some(self.min_seq.load(Ordering::Acquire))
    }

    /// Returns the largest sequence number inserted into this MemTable, if non-empty.
    pub fn max_seq(&self) -> Option<SequenceNumber> {
        if !self.has_entries.load(Ordering::Acquire) {
            return None;
        }
        Some(self.max_seq.load(Ordering::Acquire))
    }

    /// Inserts a `Put` entry at `seq`.
    pub fn put(&self, key: Vec<u8>, value: Vec<u8>, seq: SequenceNumber) {
        self.entries.insert(InternalKey::put(key, seq), value);
        self.record_seq(seq);
    }

    /// Inserts a `Delete` tombstone at `seq`.
    pub fn delete(&self, key: Vec<u8>, seq: SequenceNumber) {
        self.entries
            .insert(InternalKey::delete(key, seq), Vec::new());
        self.record_seq(seq);
    }

    /// Returns the newest `(kind, value)` entry for `user_key`, if present.
    pub fn get(&self, user_key: &[u8]) -> Option<(KeyKind, Vec<u8>)> {
        self.entries.get(user_key)
    }

    /// Returns the newest `(kind, value)` entry for `user_key` with `seq <= read_seq`.
    pub fn get_at(&self, user_key: &[u8], read_seq: SequenceNumber) -> Option<(KeyKind, Vec<u8>)> {
        self.entries.get_at(user_key, read_seq)
    }

    /// Returns all raw `(InternalKey, value)` entries matching the specified `user_key` bounds.
    pub fn scan_bounds(
        &self,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Vec<(InternalKey, Vec<u8>)> {
        self.entries.scan_bounds(start, end)
    }

    /// Returns all raw `(InternalKey, value)` entries whose `user_key` begins with `prefix`.
    pub fn scan_prefix(&self, prefix: &[u8]) -> Vec<(InternalKey, Vec<u8>)> {
        let upper = prefix_upper_bound(prefix);
        let end = upper.as_ref().map(Vec::as_slice);
        self.entries.scan_bounds(Bound::Included(prefix), end)
    }

    /// Snapshots all entries in strict [`InternalKey`] order into an owned iterator.
    pub fn iter(&self) -> std::vec::IntoIter<(InternalKey, Vec<u8>)> {
        self.entries.iter()
    }

    /// Returns the number of unique `InternalKey` entries in this MemTable.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if this MemTable contains no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the approximate byte footprint of this MemTable.
    pub fn approx_bytes(&self) -> usize {
        self.entries.approx_bytes()
    }

    /// Freezes this writable MemTable into a read-only [`FrozenMemTable`].
    pub fn freeze(self) -> FrozenMemTable {
        let min_seq = self.min_seq();
        let max_seq = self.max_seq();
        FrozenMemTable {
            wal_id: self.wal_id,
            entries: self.entries,
            min_seq,
            max_seq,
        }
    }
}

/// Immutable frozen MemTable awaiting flush to an L0 SSTable.
///
/// Exposes read-only operations only (no `put` or `delete`).
#[derive(Debug)]
pub struct FrozenMemTable {
    wal_id: u64,
    entries: SkipList,
    min_seq: Option<SequenceNumber>,
    max_seq: Option<SequenceNumber>,
}

impl FrozenMemTable {
    /// Returns the WAL segment ID backing this frozen MemTable.
    pub fn wal_id(&self) -> u64 {
        self.wal_id
    }

    /// Returns the smallest sequence number present in this frozen MemTable, if non-empty.
    pub fn min_seq(&self) -> Option<SequenceNumber> {
        self.min_seq
    }

    /// Returns the largest sequence number present in this frozen MemTable, if non-empty.
    pub fn max_seq(&self) -> Option<SequenceNumber> {
        self.max_seq
    }

    /// Returns the newest `(kind, value)` entry for `user_key`, if present.
    pub fn get(&self, user_key: &[u8]) -> Option<(KeyKind, Vec<u8>)> {
        self.entries.get(user_key)
    }

    /// Returns the newest `(kind, value)` entry for `user_key` with `seq <= read_seq`.
    pub fn get_at(&self, user_key: &[u8], read_seq: SequenceNumber) -> Option<(KeyKind, Vec<u8>)> {
        self.entries.get_at(user_key, read_seq)
    }

    /// Returns all raw `(InternalKey, value)` entries matching the specified `user_key` bounds.
    pub fn scan_bounds(
        &self,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Vec<(InternalKey, Vec<u8>)> {
        self.entries.scan_bounds(start, end)
    }

    /// Returns all raw `(InternalKey, value)` entries whose `user_key` begins with `prefix`.
    pub fn scan_prefix(&self, prefix: &[u8]) -> Vec<(InternalKey, Vec<u8>)> {
        let upper = prefix_upper_bound(prefix);
        let end = upper.as_ref().map(Vec::as_slice);
        self.entries.scan_bounds(Bound::Included(prefix), end)
    }

    /// Snapshots all entries in strict [`InternalKey`] order into an owned iterator.
    pub fn iter(&self) -> std::vec::IntoIter<(InternalKey, Vec<u8>)> {
        self.entries.iter()
    }

    /// Returns the number of unique `InternalKey` entries in this frozen MemTable.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if this frozen MemTable contains no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the approximate byte footprint of this frozen MemTable.
    pub fn approx_bytes(&self) -> usize {
        self.entries.approx_bytes()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::thread;

    use super::*;

    #[test]
    fn empty_memtable_and_empty_freeze() {
        let mem = MemTable::new(7, 42);
        assert_eq!(mem.wal_id(), 7);
        assert_eq!(mem.min_seq(), None);
        assert_eq!(mem.max_seq(), None);
        assert_eq!(mem.len(), 0);
        assert!(mem.is_empty());
        assert_eq!(mem.approx_bytes(), 0);

        let frozen = mem.freeze();
        assert_eq!(frozen.wal_id(), 7);
        assert_eq!(frozen.min_seq(), None);
        assert_eq!(frozen.max_seq(), None);
        assert_eq!(frozen.len(), 0);
        assert!(frozen.is_empty());
        assert_eq!(frozen.approx_bytes(), 0);
    }

    #[test]
    fn seq_bounds_handle_zero_max_and_mixed_orders() {
        let only_zero = MemTable::new(1, 1);
        only_zero.put(b"a".to_vec(), b"1".to_vec(), 0);
        assert_eq!(only_zero.min_seq(), Some(0));
        assert_eq!(only_zero.max_seq(), Some(0));
        let f0 = only_zero.freeze();
        assert_eq!(f0.min_seq(), Some(0));
        assert_eq!(f0.max_seq(), Some(0));

        let only_max = MemTable::new(2, 1);
        only_max.delete(b"a".to_vec(), u64::MAX);
        assert_eq!(only_max.min_seq(), Some(u64::MAX));
        assert_eq!(only_max.max_seq(), Some(u64::MAX));
        let fm = only_max.freeze();
        assert_eq!(fm.min_seq(), Some(u64::MAX));
        assert_eq!(fm.max_seq(), Some(u64::MAX));

        // Mixed 0 and u64::MAX inserted in both orders.
        let m1 = MemTable::new(3, 1);
        m1.put(b"a".to_vec(), b"0".to_vec(), 0);
        m1.put(b"b".to_vec(), b"max".to_vec(), u64::MAX);
        assert_eq!(m1.min_seq(), Some(0));
        assert_eq!(m1.max_seq(), Some(u64::MAX));

        let m2 = MemTable::new(4, 1);
        m2.put(b"b".to_vec(), b"max".to_vec(), u64::MAX);
        m2.put(b"a".to_vec(), b"0".to_vec(), 0);
        assert_eq!(m2.min_seq(), Some(0));
        assert_eq!(m2.max_seq(), Some(u64::MAX));
    }

    #[test]
    fn empty_value_tombstone_and_absent_are_distinct() {
        let mem = MemTable::new(10, 99);
        mem.put(b"empty_val".to_vec(), Vec::new(), 1);
        mem.delete(b"tombstone".to_vec(), 2);

        assert_eq!(mem.get(b"empty_val"), Some((KeyKind::Put, Vec::new())));
        assert_eq!(mem.get(b"tombstone"), Some((KeyKind::Delete, Vec::new())));
        assert_eq!(mem.get(b"absent"), None);

        let frozen = mem.freeze();
        assert_eq!(frozen.get(b"empty_val"), Some((KeyKind::Put, Vec::new())));
        assert_eq!(
            frozen.get(b"tombstone"),
            Some((KeyKind::Delete, Vec::new()))
        );
        assert_eq!(frozen.get(b"absent"), None);
    }

    #[test]
    fn prefix_upper_bound_and_scan_prefix_edge_cases() {
        assert_eq!(prefix_upper_bound(b""), Bound::Unbounded);
        assert_eq!(prefix_upper_bound(b"ab"), Bound::Excluded(b"ac".to_vec()));
        assert_eq!(prefix_upper_bound(b"a\xff"), Bound::Excluded(b"b".to_vec()));
        assert_eq!(prefix_upper_bound(b"\xff"), Bound::Unbounded);
        assert_eq!(prefix_upper_bound(b"\xff\xff"), Bound::Unbounded);
        assert_eq!(
            prefix_upper_bound(b"\x00\xff"),
            Bound::Excluded(b"\x01".to_vec())
        );

        let mem = MemTable::new(11, 123);
        mem.put(b"aa".to_vec(), b"1".to_vec(), 1);
        mem.put(b"ab".to_vec(), b"2".to_vec(), 2);
        mem.put(b"ab\x00".to_vec(), b"3".to_vec(), 3);
        mem.put(b"ab\xff".to_vec(), b"4".to_vec(), 4);
        mem.put(b"ac".to_vec(), b"5".to_vec(), 5);
        mem.put(b"a\xff".to_vec(), b"6".to_vec(), 6);
        mem.put(b"b".to_vec(), b"7".to_vec(), 7);
        mem.put(b"\xfe".to_vec(), b"8".to_vec(), 8);
        mem.put(b"\xff\xff".to_vec(), b"9".to_vec(), 9);
        mem.put(b"\xff\xff\x01".to_vec(), b"10".to_vec(), 10);

        let keys_of = |items: Vec<(InternalKey, Vec<u8>)>| -> Vec<Vec<u8>> {
            items.into_iter().map(|(k, _)| k.user_key).collect()
        };

        assert_eq!(keys_of(mem.scan_prefix(b"")).len(), 10);
        assert_eq!(
            keys_of(mem.scan_prefix(b"ab")),
            vec![b"ab".to_vec(), b"ab\x00".to_vec(), b"ab\xff".to_vec()]
        );
        assert_eq!(keys_of(mem.scan_prefix(b"a\xff")), vec![b"a\xff".to_vec()]);
        assert_eq!(
            keys_of(mem.scan_prefix(b"\xff\xff")),
            vec![b"\xff\xff".to_vec(), b"\xff\xff\x01".to_vec()]
        );

        let frozen = mem.freeze();
        assert_eq!(
            keys_of(frozen.scan_prefix(b"ab")),
            vec![b"ab".to_vec(), b"ab\x00".to_vec(), b"ab\xff".to_vec()]
        );
        assert_eq!(
            keys_of(frozen.scan_prefix(b"\xff")),
            vec![b"\xff\xff".to_vec(), b"\xff\xff\x01".to_vec()]
        );
        assert_eq!(frozen.get_at(b"ab", 2), Some((KeyKind::Put, b"2".to_vec())));
        assert_eq!(
            frozen
                .scan_bounds(Bound::Included(b"ac"), Bound::Excluded(b"b"))
                .len(),
            2
        );
        assert_eq!(frozen.iter().len(), 10);
    }

    #[test]
    fn concurrent_puts_and_deletes_track_seq_bounds_and_len() {
        let mem = Arc::new(MemTable::new(55, 777));
        let threads = 4u64;
        let per_thread = 150u64;

        let mut handles = Vec::new();
        for tid in 0..threads {
            let m = Arc::clone(&mem);
            handles.push(thread::spawn(move || {
                for i in 0..per_thread {
                    let seq = tid * per_thread + i;
                    let key = format!("key-{seq:06}").into_bytes();
                    if i.is_multiple_of(3) {
                        m.delete(key, seq);
                    } else {
                        m.put(key, b"val".to_vec(), seq);
                    }
                }
            }));
        }
        for handle in handles {
            handle.join().expect("memtable worker panicked");
        }

        assert_eq!(mem.len(), (threads * per_thread) as usize);
        assert_eq!(mem.min_seq(), Some(0));
        assert_eq!(mem.max_seq(), Some(threads * per_thread - 1));
    }
}
