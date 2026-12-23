use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;
use std::ops::Bound;
use std::sync::Arc;

use strata_common::{KvPair, Result, Value};

use crate::key::{compare_internal_key, InternalKey, KeyKind, SequenceNumber};
use crate::memtable::{FrozenMemTable, MemTable};
use crate::sstable::{SstIterator, SstReader};

/// One raw internal key-value item flowing through a [`MergingIterator`].
pub type MergeItem = (InternalKey, Value);

/// Fallible, owned, `Send` sorted source stream ordered by canonical `InternalKey`.
pub type MergeSource = Box<dyn Iterator<Item = Result<MergeItem>> + Send>;

struct HeapItem {
    key: InternalKey,
    value: Value,
    source_idx: usize,
}

impl PartialEq for HeapItem {
    fn eq(&self, other: &Self) -> bool {
        self.source_idx == other.source_idx && self.key == other.key
    }
}

impl Eq for HeapItem {}

impl Ord for HeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        compare_internal_key(
            &self.key.user_key,
            self.key.seq,
            self.key.kind,
            &other.key.user_key,
            other.key.seq,
            other.key.kind,
        )
        .then_with(|| self.source_idx.cmp(&other.source_idx))
    }
}

impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Wraps a [`MemTable`] snapshot iterator as a [`MergeSource`] (lock already released).
pub fn from_memtable(mem: &MemTable) -> MergeSource {
    Box::new(mem.iter().map(Ok))
}

/// Wraps a [`FrozenMemTable`] snapshot iterator as a [`MergeSource`] (lock already released).
pub fn from_frozen_memtable(frozen: &FrozenMemTable) -> MergeSource {
    Box::new(frozen.iter().map(Ok))
}

/// Wraps an `Arc<SstReader>` via [`SstIterator`] as a [`MergeSource`].
pub fn from_sst(reader: Arc<SstReader>) -> MergeSource {
    Box::new(SstIterator::new(reader))
}

/// Wraps an already-sorted `Vec<MergeItem>` as a [`MergeSource`].
pub fn from_vec(entries: Vec<MergeItem>) -> MergeSource {
    Box::new(entries.into_iter().map(Ok))
}

/// Multi-way min-heap merge iterator over sorted [`MergeSource`] streams (`Send + 'static`).
///
/// Ties on identical `InternalKey` break by lowest `source_idx` (newer layer first).
/// Lazily primes sources on the first `next()` call and poisons immediately on error,
/// dropping all retained source handles (including `Arc<SstReader>`).
pub struct MergingIterator {
    sources: Vec<MergeSource>,
    heap: BinaryHeap<Reverse<HeapItem>>,
    primed: bool,
    poisoned: bool,
}

impl MergingIterator {
    /// Creates a raw merging iterator over `sources` (lower index = newer layer).
    pub fn from_sources(sources: Vec<MergeSource>) -> Self {
        Self {
            sources,
            heap: BinaryHeap::new(),
            primed: false,
            poisoned: false,
        }
    }

    /// Converts into a deduplicating snapshot live-view iterator at `read_seq`.
    pub fn into_live(self, read_seq: SequenceNumber) -> LiveMergingIterator {
        LiveMergingIterator {
            inner: self,
            read_seq,
            start_bound: Bound::Unbounded,
            end_bound: Bound::Unbounded,
            last_seen_user_key: None,
            finished: false,
        }
    }

    /// Converts into a bounded deduplicating snapshot live-view iterator at `read_seq`.
    pub fn into_live_bounded(
        self,
        read_seq: SequenceNumber,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> LiveMergingIterator {
        let start_bound = start.map(|s| s.to_vec());
        let end_bound = end.map(|e| e.to_vec());
        LiveMergingIterator {
            inner: self,
            read_seq,
            start_bound,
            end_bound,
            last_seen_user_key: None,
            finished: false,
        }
    }

    fn poison(&mut self) {
        self.poisoned = true;
        self.heap.clear();
        self.sources.clear();
    }
}

impl Iterator for MergingIterator {
    type Item = Result<MergeItem>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.poisoned {
            return None;
        }
        if !self.primed {
            self.primed = true;
            for source_idx in 0..self.sources.len() {
                match self.sources[source_idx].next() {
                    Some(Ok((key, value))) => {
                        self.heap.push(Reverse(HeapItem {
                            key,
                            value,
                            source_idx,
                        }));
                    }
                    Some(Err(e)) => {
                        self.poison();
                        return Some(Err(e));
                    }
                    None => {}
                }
            }
        }

        let Reverse(item) = self.heap.pop()?;
        match self.sources[item.source_idx].next() {
            Some(Ok((key, value))) => {
                self.heap.push(Reverse(HeapItem {
                    key,
                    value,
                    source_idx: item.source_idx,
                }));
            }
            Some(Err(e)) => {
                self.poison();
                return Some(Err(e));
            }
            None => {}
        }
        Some(Ok((item.key, item.value)))
    }
}

/// Snapshot-isolated, deduplicating live-view iterator yielding visible `KvPair`s.
///
/// Filters entries with `seq <= read_seq`, collapses duplicate/older versions per
/// `user_key`, suppresses `KeyKind::Delete` tombstones, preserves `Put(k, b"")`,
/// and short-circuits upon passing `end_bound`.
pub struct LiveMergingIterator {
    inner: MergingIterator,
    read_seq: SequenceNumber,
    start_bound: Bound<Vec<u8>>,
    end_bound: Bound<Vec<u8>>,
    last_seen_user_key: Option<Vec<u8>>,
    finished: bool,
}

impl Iterator for LiveMergingIterator {
    type Item = Result<KvPair>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        loop {
            let (key, value) = match self.inner.next() {
                Some(Ok(item)) => item,
                Some(Err(e)) => {
                    self.finished = true;
                    return Some(Err(e));
                }
                None => {
                    self.finished = true;
                    return None;
                }
            };

            // Upper bound short-circuit.
            match &self.end_bound {
                Bound::Included(limit) if key.user_key.as_slice() > limit.as_slice() => {
                    self.finished = true;
                    self.inner.poison();
                    return None;
                }
                Bound::Excluded(limit) if key.user_key.as_slice() >= limit.as_slice() => {
                    self.finished = true;
                    self.inner.poison();
                    return None;
                }
                _ => {}
            }

            // Lower bound filter.
            match &self.start_bound {
                Bound::Included(start) if key.user_key.as_slice() < start.as_slice() => continue,
                Bound::Excluded(start) if key.user_key.as_slice() <= start.as_slice() => continue,
                _ => {}
            }

            // MVCC visibility filter (do NOT record `last_seen_user_key` when skipping future seq).
            if key.seq > self.read_seq {
                continue;
            }

            // Per-user_key deduplication.
            if self.last_seen_user_key.as_deref() == Some(key.user_key.as_slice()) {
                continue;
            }
            self.last_seen_user_key = Some(key.user_key.clone());

            match key.kind {
                KeyKind::Delete => continue,
                KeyKind::Put => return Some(Ok((key.user_key, value))),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use strata_common::StrataError;

    use super::*;
    use crate::sstable::{sst_file_name, SstBuilder};

    static NEXT_TEST_DIR_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "stratadb-merge-iter-test-{label}-{}-{id}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn assert_send_static<T: Send + 'static>() {}

    #[test]
    fn send_static_assertions() {
        assert_send_static::<MergingIterator>();
        assert_send_static::<LiveMergingIterator>();
    }

    #[test]
    fn empty_and_mixed_empty_sources() -> Result<()> {
        let empty: Vec<MergeItem> =
            MergingIterator::from_sources(vec![]).collect::<Result<Vec<_>>>()?;
        assert!(empty.is_empty());

        let item = (InternalKey::put(b"only".to_vec(), 1), b"val".to_vec());
        let mixed: Vec<MergeItem> = MergingIterator::from_sources(vec![
            from_vec(vec![]),
            from_vec(vec![item.clone()]),
            from_vec(vec![]),
        ])
        .collect::<Result<Vec<_>>>()?;
        assert_eq!(mixed, vec![item]);
        Ok(())
    }

    #[test]
    fn multi_layer_merge_and_live_view_across_mem_frozen_and_sst() -> Result<()> {
        let dir = TempDir::new("layers");

        // Source 0: Active MemTable (newest layer).
        let mem = MemTable::new(3, 1);
        mem.put(b"a".to_vec(), b"mem-future".to_vec(), 20);
        mem.put(b"dup".to_vec(), b"from-mem".to_vec(), 5);
        mem.put(b"empty_val".to_vec(), Vec::new(), 6);
        mem.delete(b"gone".to_vec(), 10);
        mem.put(b"tie".to_vec(), b"tie-put".to_vec(), 7);

        // Source 1: Frozen MemTable.
        let m_frozen = MemTable::new(2, 2);
        m_frozen.put(b"a".to_vec(), b"frozen-visible".to_vec(), 10);
        m_frozen.put(b"a\x00".to_vec(), b"prefix".to_vec(), 9);
        m_frozen.put(b"dup".to_vec(), b"from-frozen".to_vec(), 5);
        m_frozen.delete(b"tie".to_vec(), 7);
        let frozen = m_frozen.freeze();

        // Source 2: SSTable (oldest layer).
        let mut builder = SstBuilder::create(dir.path(), 1, 64, 10)?;
        let sst_entries = vec![
            (InternalKey::put(b"".to_vec(), 0), b"zero".to_vec()),
            (InternalKey::put(b"a".to_vec(), 1), b"sst-old".to_vec()),
            (
                InternalKey::put(b"gone".to_vec(), 2),
                b"resurrected-not".to_vec(),
            ),
            (
                InternalKey::put(b"max_seq".to_vec(), u64::MAX),
                b"max".to_vec(),
            ),
        ];
        for (k, v) in &sst_entries {
            builder.add_owned(k, v)?;
        }
        builder.finish()?;
        let sst = Arc::new(SstReader::open(
            dir.path().join(sst_file_name(1)),
            1,
            0,
            None,
        )?);

        // Raw merge keeps every version & tombstone, with tie-break favoring source 0.
        let raw = MergingIterator::from_sources(vec![
            from_memtable(&mem),
            from_frozen_memtable(&frozen),
            from_sst(Arc::clone(&sst)),
        ])
        .collect::<Result<Vec<_>>>()?;
        let dup_values: Vec<&[u8]> = raw
            .iter()
            .filter(|(k, _)| k.user_key == b"dup")
            .map(|(_, v)| v.as_slice())
            .collect();
        assert_eq!(
            dup_values,
            vec![b"from-mem".as_slice(), b"from-frozen".as_slice()]
        );

        // Live view at read_seq = 10 hides seq 20 ("a") and u64::MAX ("max_seq"),
        // suppresses "gone", preserves Put("empty_val", b""), emits Put over Delete for "tie".
        let live_10 = MergingIterator::from_sources(vec![
            from_memtable(&mem),
            from_frozen_memtable(&frozen),
            from_sst(Arc::clone(&sst)),
        ])
        .into_live(10)
        .collect::<Result<Vec<_>>>()?;
        assert_eq!(
            live_10,
            vec![
                (b"".to_vec(), b"zero".to_vec()),
                (b"a".to_vec(), b"frozen-visible".to_vec()),
                (b"a\x00".to_vec(), b"prefix".to_vec()),
                (b"dup".to_vec(), b"from-mem".to_vec()),
                (b"empty_val".to_vec(), Vec::new()),
                (b"tie".to_vec(), b"tie-put".to_vec()),
            ]
        );

        // Live view at read_seq = 0 only sees seq == 0.
        let live_0 = MergingIterator::from_sources(vec![
            from_memtable(&mem),
            from_frozen_memtable(&frozen),
            from_sst(Arc::clone(&sst)),
        ])
        .into_live(0)
        .collect::<Result<Vec<_>>>()?;
        assert_eq!(live_0, vec![(b"".to_vec(), b"zero".to_vec())]);

        // Live view at read_seq = u64::MAX sees "a" at 20 and "max_seq" at u64::MAX.
        let live_max = MergingIterator::from_sources(vec![
            from_memtable(&mem),
            from_frozen_memtable(&frozen),
            from_sst(sst),
        ])
        .into_live(u64::MAX)
        .collect::<Result<Vec<_>>>()?;
        assert!(live_max.contains(&(b"a".to_vec(), b"mem-future".to_vec())));
        assert!(live_max.contains(&(b"max_seq".to_vec(), b"max".to_vec())));
        Ok(())
    }

    #[test]
    fn bounded_live_merge_covers_all_bound_combinations() -> Result<()> {
        let keys = [b"a", b"b", b"c", b"d"];
        let make_entries = || -> Vec<MergeItem> {
            keys.iter()
                .map(|k| (InternalKey::put(k.to_vec(), 1), k.to_vec()))
                .collect()
        };

        let run = |start: Bound<&[u8]>, end: Bound<&[u8]>| -> Result<Vec<Vec<u8>>> {
            MergingIterator::from_sources(vec![from_vec(make_entries())])
                .into_live_bounded(10, start, end)
                .map(|r| r.map(|(k, _)| k))
                .collect()
        };

        assert_eq!(
            run(Bound::Unbounded, Bound::Unbounded)?,
            vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec(), b"d".to_vec()]
        );
        assert_eq!(
            run(Bound::Unbounded, Bound::Included(b"b"))?,
            vec![b"a".to_vec(), b"b".to_vec()]
        );
        assert_eq!(
            run(Bound::Unbounded, Bound::Excluded(b"b"))?,
            vec![b"a".to_vec()]
        );
        assert_eq!(
            run(Bound::Included(b"b"), Bound::Unbounded)?,
            vec![b"b".to_vec(), b"c".to_vec(), b"d".to_vec()]
        );
        assert_eq!(
            run(Bound::Included(b"b"), Bound::Included(b"c"))?,
            vec![b"b".to_vec(), b"c".to_vec()]
        );
        assert_eq!(
            run(Bound::Included(b"b"), Bound::Excluded(b"c"))?,
            vec![b"b".to_vec()]
        );
        assert_eq!(
            run(Bound::Excluded(b"b"), Bound::Unbounded)?,
            vec![b"c".to_vec(), b"d".to_vec()]
        );
        assert_eq!(
            run(Bound::Excluded(b"b"), Bound::Included(b"d"))?,
            vec![b"c".to_vec(), b"d".to_vec()]
        );
        assert_eq!(
            run(Bound::Excluded(b"b"), Bound::Excluded(b"d"))?,
            vec![b"c".to_vec()]
        );

        // Inverted / empty bounds.
        assert!(run(Bound::Included(b"b"), Bound::Excluded(b"b"))?.is_empty());
        assert!(run(Bound::Included(b"c"), Bound::Included(b"b"))?.is_empty());
        Ok(())
    }

    #[test]
    fn error_propagation_and_poisoning_on_prime_and_advance() {
        // Error on very first entry of source 1 (lazy priming).
        let err_prime: MergeSource = Box::new(std::iter::once(Err(StrataError::Corruption(
            "prime boom".into(),
        ))));
        let mut iter = MergingIterator::from_sources(vec![
            from_vec(vec![(InternalKey::put(b"a".to_vec(), 1), b"v".to_vec())]),
            err_prime,
        ]);
        assert!(matches!(iter.next(), Some(Err(StrataError::Corruption(_)))));
        assert!(iter.next().is_none());
        assert!(iter.next().is_none());

        // Error mid-stream when advancing source 0.
        let items = vec![
            Ok((InternalKey::put(b"a".to_vec(), 1), b"v".to_vec())),
            Err(StrataError::Io("disk boom".into())),
        ];
        let mut live =
            MergingIterator::from_sources(vec![Box::new(items.into_iter())]).into_live(10);
        assert!(matches!(live.next(), Some(Err(StrataError::Io(_)))));
        assert!(live.next().is_none());
        assert!(live.next().is_none());
    }
}
