use std::cmp::Ordering;
use std::ops::Bound;
use std::sync::RwLock;

use crate::checksum::splitmix64_next;
use crate::key::{compare_internal_key, InternalKey, KeyKind, SequenceNumber};

const MAX_HEIGHT: usize = 12; // p = 1/4 => expected capacity 4^12 = 16,777,216 entries

/// Per-entry internal metadata bytes added to `approx_bytes`: `seq (8B) + kind (1B)`.
const INTERNAL_META_BYTES: usize = 9;

/// Deterministic SplitMix64 PRNG (DST-compliant; safe for `seed == 0`).
#[derive(Debug, Clone)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        splitmix64_next(&mut self.state)
    }
}

#[derive(Debug)]
struct Node {
    key: InternalKey,
    value: Vec<u8>,
    forward: Vec<Option<usize>>,
}

#[derive(Debug)]
struct SkipListInner {
    /// Sentinel head node at index 0 (never read, compared, or returned).
    nodes: Vec<Node>,
    /// Current maximum active tower height across inserted nodes (`1..=MAX_HEIGHT`).
    height: usize,
    /// Number of unique `InternalKey` entries currently stored.
    len: usize,
    /// Exact sum of `user_key.len() + value.len() + INTERNAL_META_BYTES` across live entries.
    approx_bytes: usize,
    /// Deterministic PRNG for tower heights.
    rng: SplitMix64,
}

impl SkipListInner {
    fn random_height(&mut self) -> usize {
        let mut height = 1;
        while height < MAX_HEIGHT && (self.rng.next_u64() & 0b11) == 0 {
            height += 1;
        }
        height
    }

    fn insert(&mut self, key: InternalKey, value: Vec<u8>) {
        let mut update = [0usize; MAX_HEIGHT];
        let mut curr = 0usize;

        for level in (0..self.height).rev() {
            while let Some(next_idx) = self.nodes[curr].forward[level] {
                let next_key = &self.nodes[next_idx].key;
                if compare_internal_key(
                    &next_key.user_key,
                    next_key.seq,
                    next_key.kind,
                    &key.user_key,
                    key.seq,
                    key.kind,
                ) == Ordering::Less
                {
                    curr = next_idx;
                } else {
                    break;
                }
            }
            update[level] = curr;
        }

        if let Some(next_idx) = self.nodes[curr].forward[0] {
            if self.nodes[next_idx].key == key {
                let old_len = self.nodes[next_idx].value.len();
                let new_len = value.len();
                self.nodes[next_idx].value = value;
                if new_len >= old_len {
                    self.approx_bytes += new_len - old_len;
                } else {
                    self.approx_bytes -= old_len - new_len;
                }
                return;
            }
        }

        let node_height = self.random_height();
        if node_height > self.height {
            for slot in update.iter_mut().take(node_height).skip(self.height) {
                *slot = 0;
            }
            self.height = node_height;
        }

        let added_bytes = key.user_key.len() + value.len() + INTERNAL_META_BYTES;
        let new_idx = self.nodes.len();
        let mut forward = vec![None; node_height];
        for (level, &pred_idx) in update.iter().enumerate().take(node_height) {
            forward[level] = self.nodes[pred_idx].forward[level];
            self.nodes[pred_idx].forward[level] = Some(new_idx);
        }
        self.nodes.push(Node {
            key,
            value,
            forward,
        });
        self.len += 1;
        self.approx_bytes += added_bytes;
    }

    fn get_at(&self, user_key: &[u8], read_seq: SequenceNumber) -> Option<(KeyKind, Vec<u8>)> {
        let mut curr = 0usize;
        for level in (0..self.height).rev() {
            while let Some(next_idx) = self.nodes[curr].forward[level] {
                let next_key = &self.nodes[next_idx].key;
                if compare_internal_key(
                    &next_key.user_key,
                    next_key.seq,
                    next_key.kind,
                    user_key,
                    read_seq,
                    KeyKind::Put,
                ) == Ordering::Less
                {
                    curr = next_idx;
                } else {
                    break;
                }
            }
        }

        let next_idx = self.nodes[curr].forward[0]?;
        let node = &self.nodes[next_idx];
        if node.key.user_key == user_key && node.key.seq <= read_seq {
            Some((node.key.kind, node.value.clone()))
        } else {
            None
        }
    }

    fn lower_bound_start(&self, start: Bound<&[u8]>) -> Option<usize> {
        match start {
            Bound::Unbounded => self.nodes[0].forward[0],
            Bound::Included(target) => {
                let mut curr = 0usize;
                for level in (0..self.height).rev() {
                    while let Some(next_idx) = self.nodes[curr].forward[level] {
                        if self.nodes[next_idx].key.user_key.as_slice() < target {
                            curr = next_idx;
                        } else {
                            break;
                        }
                    }
                }
                self.nodes[curr].forward[0]
            }
            Bound::Excluded(target) => {
                let mut curr = 0usize;
                for level in (0..self.height).rev() {
                    while let Some(next_idx) = self.nodes[curr].forward[level] {
                        if self.nodes[next_idx].key.user_key.as_slice() <= target {
                            curr = next_idx;
                        } else {
                            break;
                        }
                    }
                }
                self.nodes[curr].forward[0]
            }
        }
    }

    fn scan_bounds(&self, start: Bound<&[u8]>, end: Bound<&[u8]>) -> Vec<(InternalKey, Vec<u8>)> {
        let mut curr = self.lower_bound_start(start);
        let mut out = Vec::new();
        while let Some(idx) = curr {
            let node = &self.nodes[idx];
            let key_bytes = node.key.user_key.as_slice();
            let past_end = match end {
                Bound::Unbounded => false,
                Bound::Included(limit) => key_bytes > limit,
                Bound::Excluded(limit) => key_bytes >= limit,
            };
            if past_end {
                break;
            }
            out.push((node.key.clone(), node.value.clone()));
            curr = node.forward[0];
        }
        out
    }
}

/// Thread-safe, arena-indexed SkipList written in pure safe Rust and ordered by [`InternalKey`].
#[derive(Debug)]
pub struct SkipList {
    inner: RwLock<SkipListInner>,
}

impl SkipList {
    /// Creates an empty [`SkipList`] seeded with `rng_seed` for deterministic tower heights.
    pub fn new(rng_seed: u64) -> Self {
        let sentinel = Node {
            key: InternalKey::new(Vec::new(), 0, KeyKind::Delete),
            value: Vec::new(),
            forward: vec![None; MAX_HEIGHT],
        };
        Self {
            inner: RwLock::new(SkipListInner {
                nodes: vec![sentinel],
                height: 1,
                len: 0,
                approx_bytes: 0,
                rng: SplitMix64::new(rng_seed),
            }),
        }
    }

    /// Inserts an `(InternalKey, value)` pair, overwriting in place on identical `InternalKey`.
    pub fn insert(&self, key: InternalKey, value: Vec<u8>) {
        let mut guard = self.inner.write().expect("skiplist lock poisoned");
        guard.insert(key, value);
    }

    /// Returns the newest entry `(kind, value)` for `user_key`, if any.
    pub fn get(&self, user_key: &[u8]) -> Option<(KeyKind, Vec<u8>)> {
        self.get_at(user_key, SequenceNumber::MAX)
    }

    /// Returns the newest entry `(kind, value)` for `user_key` with `seq <= read_seq`.
    pub fn get_at(&self, user_key: &[u8], read_seq: SequenceNumber) -> Option<(KeyKind, Vec<u8>)> {
        let guard = self.inner.read().expect("skiplist lock poisoned");
        guard.get_at(user_key, read_seq)
    }

    /// Returns all raw `(InternalKey, value)` entries in half-open `[start, end)`.
    pub fn scan(&self, start: &[u8], end: &[u8]) -> Vec<(InternalKey, Vec<u8>)> {
        if start >= end {
            return Vec::new();
        }
        self.scan_bounds(Bound::Included(start), Bound::Excluded(end))
    }

    /// Returns all raw `(InternalKey, value)` entries matching the specified `user_key` bounds.
    ///
    /// Includes tombstones and shadowed versions in strict [`InternalKey`] order so
    /// merging iterators can mask older SSTable entries correctly.
    pub fn scan_bounds(
        &self,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Vec<(InternalKey, Vec<u8>)> {
        let guard = self.inner.read().expect("skiplist lock poisoned");
        guard.scan_bounds(start, end)
    }

    /// Snapshots all entries in strict [`InternalKey`] order into an owned iterator.
    pub fn iter(&self) -> std::vec::IntoIter<(InternalKey, Vec<u8>)> {
        let guard = self.inner.read().expect("skiplist lock poisoned");
        guard
            .scan_bounds(Bound::Unbounded, Bound::Unbounded)
            .into_iter()
    }

    /// Returns the number of unique `InternalKey` entries stored.
    pub fn len(&self) -> usize {
        self.inner.read().expect("skiplist lock poisoned").len
    }

    /// Returns `true` if no entries are stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the exact accounted byte footprint (`user_key + value + 9` per live entry).
    pub fn approx_bytes(&self) -> usize {
        self.inner
            .read()
            .expect("skiplist lock poisoned")
            .approx_bytes
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::thread;

    use super::*;

    #[test]
    fn empty_skiplist_returns_empty_results() {
        let list = SkipList::new(0);
        assert_eq!(list.len(), 0);
        assert!(list.is_empty());
        assert_eq!(list.approx_bytes(), 0);
        assert_eq!(list.get(b"a"), None);
        assert_eq!(list.get_at(b"a", 0), None);
        assert_eq!(list.get_at(b"a", u64::MAX), None);
        assert!(list.scan(b"a", b"z").is_empty());
        assert!(list
            .scan_bounds(Bound::Unbounded, Bound::Unbounded)
            .is_empty());
        assert_eq!(list.iter().len(), 0);
    }

    #[test]
    fn deterministic_heights_and_seed_zero_safety() {
        for seed in [0u64, 42u64] {
            let a = SkipList::new(seed);
            let b = SkipList::new(seed);
            for i in 0..200u64 {
                let k = InternalKey::put(format!("k{i:04}").into_bytes(), i);
                let v = vec![i as u8; 3];
                a.insert(k.clone(), v.clone());
                b.insert(k, v);
            }
            let ga = a.inner.read().expect("lock");
            let gb = b.inner.read().expect("lock");
            assert_eq!(ga.height, gb.height);
            assert_eq!(ga.len, gb.len);
            assert_eq!(ga.approx_bytes, gb.approx_bytes);
            assert_eq!(ga.nodes.len(), gb.nodes.len());
            for (na, nb) in ga.nodes.iter().zip(gb.nodes.iter()) {
                assert_eq!(na.key, nb.key);
                assert_eq!(na.value, nb.value);
                assert_eq!(na.forward, nb.forward);
            }
        }
    }

    #[test]
    fn ordering_and_get_at_mvcc_snapshots() {
        let list = SkipList::new(7);
        list.insert(InternalKey::put(b"k".to_vec(), 0), b"v0".to_vec());
        list.insert(InternalKey::put(b"k".to_vec(), 1), b"v1".to_vec());
        list.insert(InternalKey::delete(b"k".to_vec(), 10), Vec::new());
        list.insert(InternalKey::put(b"k".to_vec(), 10), b"v10".to_vec());
        list.insert(InternalKey::put(b"k".to_vec(), u64::MAX), b"vmax".to_vec());

        // Strict InternalKey order: Put(10) precedes Delete(10) at equal seq.
        let entries: Vec<_> = list.iter().collect();
        let seqs_and_kinds: Vec<_> = entries.iter().map(|(k, _)| (k.seq, k.kind)).collect();
        assert_eq!(
            seqs_and_kinds,
            vec![
                (u64::MAX, KeyKind::Put),
                (10, KeyKind::Put),
                (10, KeyKind::Delete),
                (1, KeyKind::Put),
                (0, KeyKind::Put),
            ]
        );

        assert_eq!(list.get(b"k"), Some((KeyKind::Put, b"vmax".to_vec())));
        assert_eq!(
            list.get_at(b"k", u64::MAX),
            Some((KeyKind::Put, b"vmax".to_vec()))
        );
        assert_eq!(list.get_at(b"k", 11), Some((KeyKind::Put, b"v10".to_vec())));
        assert_eq!(list.get_at(b"k", 10), Some((KeyKind::Put, b"v10".to_vec())));
        assert_eq!(list.get_at(b"k", 9), Some((KeyKind::Put, b"v1".to_vec())));
        assert_eq!(list.get_at(b"k", 0), Some((KeyKind::Put, b"v0".to_vec())));

        // Tombstone at seq 20 masks older Put at >= 20 but not < 20.
        list.insert(InternalKey::delete(b"m".to_vec(), 20), Vec::new());
        list.insert(InternalKey::put(b"m".to_vec(), 5), b"old".to_vec());
        assert_eq!(list.get_at(b"m", 20), Some((KeyKind::Delete, Vec::new())));
        assert_eq!(list.get_at(b"m", 100), Some((KeyKind::Delete, Vec::new())));
        assert_eq!(list.get_at(b"m", 19), Some((KeyKind::Put, b"old".to_vec())));
        assert_eq!(list.get_at(b"m", 4), None);
    }

    #[test]
    fn duplicate_internal_key_overwrites_without_growing_arena() {
        let list = SkipList::new(11);
        let key = InternalKey::put(b"dup".to_vec(), 5);
        list.insert(key.clone(), b"abc".to_vec());
        assert_eq!(list.len(), 1);
        assert_eq!(list.approx_bytes(), 3 + 3 + INTERNAL_META_BYTES);
        assert_eq!(list.inner.read().expect("lock").nodes.len(), 2);

        // Longer overwrite increases approx_bytes by exact delta.
        list.insert(key.clone(), b"abcdefghij".to_vec());
        assert_eq!(list.len(), 1);
        assert_eq!(list.approx_bytes(), 3 + 10 + INTERNAL_META_BYTES);
        assert_eq!(list.inner.read().expect("lock").nodes.len(), 2);
        assert_eq!(
            list.get(b"dup"),
            Some((KeyKind::Put, b"abcdefghij".to_vec()))
        );

        // Shorter overwrite decreases approx_bytes by exact delta.
        list.insert(key.clone(), b"z".to_vec());
        assert_eq!(list.len(), 1);
        assert_eq!(list.approx_bytes(), 3 + 1 + INTERNAL_META_BYTES);
        assert_eq!(list.inner.read().expect("lock").nodes.len(), 2);

        // Empty value overwrite works cleanly.
        list.insert(key, Vec::new());
        assert_eq!(list.len(), 1);
        assert_eq!(list.approx_bytes(), 3 + INTERNAL_META_BYTES);
        assert_eq!(list.get(b"dup"), Some((KeyKind::Put, Vec::new())));
    }

    #[test]
    fn scan_bounds_all_combinations_and_binary_keys() {
        let list = SkipList::new(19);
        list.insert(InternalKey::put(Vec::new(), 1), b"empty".to_vec());
        list.insert(InternalKey::put(vec![0x00], 1), b"nul".to_vec());
        list.insert(InternalKey::put(b"a".to_vec(), 2), b"a2".to_vec());
        list.insert(InternalKey::delete(b"a".to_vec(), 1), Vec::new());
        list.insert(InternalKey::put(b"a\x00b".to_vec(), 1), b"mid".to_vec());
        list.insert(InternalKey::put(b"b".to_vec(), 3), b"b3".to_vec());
        list.insert(InternalKey::delete(b"b".to_vec(), 2), Vec::new());
        list.insert(InternalKey::put(b"c".to_vec(), 1), b"c1".to_vec());
        list.insert(InternalKey::put(vec![0xFF, 0xFF], 1), b"max".to_vec());

        // Excluded start skips ALL versions (Put and Delete) of `b"a"`.
        let excl_start = list.scan_bounds(Bound::Excluded(b"a"), Bound::Included(b"b"));
        let keys: Vec<_> = excl_start
            .iter()
            .map(|(k, _)| (k.user_key.as_slice(), k.seq, k.kind))
            .collect();
        assert_eq!(
            keys,
            vec![
                (&b"a\x00b"[..], 1, KeyKind::Put),
                (&b"b"[..], 3, KeyKind::Put),
                (&b"b"[..], 2, KeyKind::Delete),
            ]
        );

        // Verify remaining Bound combinations.
        assert_eq!(
            list.scan_bounds(Bound::Unbounded, Bound::Unbounded).len(),
            9
        );
        assert_eq!(
            list.scan_bounds(Bound::Unbounded, Bound::Included(b"a"))
                .len(),
            4
        );
        assert_eq!(
            list.scan_bounds(Bound::Unbounded, Bound::Excluded(b"a"))
                .len(),
            2
        );
        assert_eq!(
            list.scan_bounds(Bound::Included(b"b"), Bound::Unbounded)
                .len(),
            4
        );
        assert_eq!(
            list.scan_bounds(Bound::Included(b"b"), Bound::Included(b"c"))
                .len(),
            3
        );
        assert_eq!(
            list.scan_bounds(Bound::Included(b"b"), Bound::Excluded(b"c"))
                .len(),
            2
        );
        assert_eq!(
            list.scan_bounds(Bound::Excluded(b"b"), Bound::Unbounded)
                .len(),
            2
        );
        assert_eq!(
            list.scan_bounds(Bound::Excluded(b"a"), Bound::Excluded(b"b"))
                .len(),
            1
        );

        // Inverted / empty bounds return empty.
        assert!(list
            .scan_bounds(Bound::Included(b"b"), Bound::Excluded(b"b"))
            .is_empty());
        assert!(list
            .scan_bounds(Bound::Excluded(b"b"), Bound::Included(b"b"))
            .is_empty());
        assert!(list
            .scan_bounds(Bound::Included(b"c"), Bound::Included(b"b"))
            .is_empty());
        assert!(list.scan(b"c", b"b").is_empty());
        assert!(list.scan(b"b", b"b").is_empty());
    }

    #[test]
    fn concurrent_writers_and_readers_match_btreemap() {
        let list = Arc::new(SkipList::new(12345));
        let threads = 4u64;
        let per_thread = 200u64;

        let mut handles = Vec::new();
        for tid in 0..threads {
            let sl = Arc::clone(&list);
            handles.push(thread::spawn(move || {
                for i in 0..per_thread {
                    let seq = tid * per_thread + i;
                    let key = format!("k{:05}", seq % 80).into_bytes();
                    let val = format!("v{seq}").into_bytes();
                    if seq.is_multiple_of(5) {
                        sl.insert(InternalKey::delete(key.clone(), seq), Vec::new());
                    } else {
                        sl.insert(InternalKey::put(key.clone(), seq), val);
                    }
                    let _ = sl.get(&key);
                }
            }));
        }
        for handle in handles {
            handle.join().expect("skiplist worker panicked");
        }

        let mut expected = BTreeMap::new();
        for seq in 0..(threads * per_thread) {
            let key = format!("k{:05}", seq % 80).into_bytes();
            if seq.is_multiple_of(5) {
                expected.insert(InternalKey::delete(key, seq), Vec::new());
            } else {
                expected.insert(InternalKey::put(key, seq), format!("v{seq}").into_bytes());
            }
        }

        let actual: Vec<_> = list.iter().collect();
        let expected_vec: Vec<_> = expected.into_iter().collect();
        assert_eq!(actual, expected_vec);
        assert_eq!(list.len(), expected_vec.len());
    }
}
