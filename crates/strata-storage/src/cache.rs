use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

/// Cache key identifying a block within an SSTable: `(sst_id, block_offset)`.
pub type BlockCacheKey = (u64, u64);

#[derive(Debug)]
struct CacheNode {
    key: BlockCacheKey,
    value: Arc<[u8]>,
    prev: Option<usize>, // toward MRU head
    next: Option<usize>, // toward LRU tail
}

#[derive(Debug, Default)]
struct CacheInner {
    map: HashMap<BlockCacheKey, usize>,
    /// Slab storage of nodes. Vacant slots hold `None` so evicted/invalidated
    /// `Arc<[u8]>` buffers are dropped immediately and never pinned on `free_list`.
    nodes: Vec<Option<CacheNode>>,
    free_list: Vec<usize>,
    head: Option<usize>, // Most Recently Used (MRU)
    tail: Option<usize>, // Least Recently Used (LRU)
    bytes_used: usize,
}

impl CacheInner {
    fn unlink(&mut self, idx: usize) {
        let (prev, next) = {
            let node = self.nodes[idx].as_mut().expect("unlinking live cache node");
            (node.prev.take(), node.next.take())
        };
        match prev {
            Some(p) => {
                self.nodes[p].as_mut().expect("prev node must be live").next = next;
            }
            None => {
                debug_assert_eq!(self.head, Some(idx));
                self.head = next;
            }
        }
        match next {
            Some(n) => {
                self.nodes[n].as_mut().expect("next node must be live").prev = prev;
            }
            None => {
                debug_assert_eq!(self.tail, Some(idx));
                self.tail = prev;
            }
        }
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        {
            let node = self.nodes[idx].as_mut().expect("pushing live cache node");
            debug_assert!(node.prev.is_none() && node.next.is_none());
            node.prev = None;
            node.next = old_head;
        }
        match old_head {
            Some(h) => {
                self.nodes[h].as_mut().expect("old head must be live").prev = Some(idx);
            }
            None => {
                debug_assert!(self.tail.is_none());
                self.tail = Some(idx);
            }
        }
        self.head = Some(idx);
    }

    fn move_to_front(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.unlink(idx);
        self.push_front(idx);
    }

    fn alloc_node(&mut self, key: BlockCacheKey, value: Arc<[u8]>) -> usize {
        self.bytes_used += value.len();
        let node = CacheNode {
            key,
            value,
            prev: None,
            next: None,
        };
        if let Some(idx) = self.free_list.pop() {
            debug_assert!(self.nodes[idx].is_none());
            self.nodes[idx] = Some(node);
            idx
        } else {
            let idx = self.nodes.len();
            self.nodes.push(Some(node));
            idx
        }
    }

    fn release_node(&mut self, idx: usize) {
        let node = self.nodes[idx].take().expect("releasing live cache node");
        debug_assert!(node.prev.is_none() && node.next.is_none());
        self.bytes_used -= node.value.len();
        self.free_list.push(idx);
    }
}

/// Thread-safe, byte-budgeted LRU block cache written in pure safe Rust.
///
/// Capacity accounts for payload bytes (`sum(value.len())` across live entries).
#[derive(Debug)]
pub struct BlockCache {
    capacity_bytes: usize,
    inner: Mutex<CacheInner>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl BlockCache {
    /// Creates a new [`BlockCache`] bounded to `capacity_bytes`.
    pub fn new(capacity_bytes: usize) -> Self {
        Self {
            capacity_bytes,
            inner: Mutex::new(CacheInner::default()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    fn lock_inner(&self) -> MutexGuard<'_, CacheInner> {
        self.inner.lock().expect("block cache lock poisoned")
    }

    /// Looks up `key`, promoting it to MRU on hit.
    pub fn get(&self, key: BlockCacheKey) -> Option<Arc<[u8]>> {
        if self.capacity_bytes == 0 {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let result = {
            let mut inner = self.lock_inner();
            if let Some(&idx) = inner.map.get(&key) {
                inner.move_to_front(idx);
                let val = inner.nodes[idx]
                    .as_ref()
                    .expect("mapped cache node must be live")
                    .value
                    .clone();
                Some(val)
            } else {
                None
            }
        };
        if result.is_some() {
            self.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.misses.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    /// Inserts or replaces `key`, evicting least-recently-used entries as needed.
    ///
    /// Existing entries for `key` are removed *before* checking whether the new
    /// `value` exceeds `capacity_bytes`, preventing stale cached bytes.
    /// Note: real SSTable blocks always include the 5-byte trailer and are never 0 bytes;
    /// a 0-byte value is stored with 0 accounted bytes when `capacity_bytes > 0`.
    pub fn insert(&self, key: BlockCacheKey, value: Arc<[u8]>) {
        if self.capacity_bytes == 0 {
            return;
        }
        let mut inner = self.lock_inner();
        if let Some(old_idx) = inner.map.remove(&key) {
            inner.unlink(old_idx);
            inner.release_node(old_idx);
        }
        let entry_len = value.len();
        if entry_len > self.capacity_bytes {
            return;
        }
        let max_existing = self.capacity_bytes - entry_len;
        while inner.bytes_used > max_existing {
            let Some(victim_idx) = inner.tail else {
                break;
            };
            let victim_key = inner.nodes[victim_idx]
                .as_ref()
                .expect("tail node must be live")
                .key;
            inner.map.remove(&victim_key);
            inner.unlink(victim_idx);
            inner.release_node(victim_idx);
        }
        let idx = inner.alloc_node(key, value);
        inner.push_front(idx);
        inner.map.insert(key, idx);
    }

    /// Removes all cached blocks belonging to `sst_id` and returns the count removed.
    pub fn invalidate_file(&self, sst_id: u64) -> usize {
        let mut inner = self.lock_inner();
        let victims: Vec<(BlockCacheKey, usize)> = inner
            .map
            .iter()
            .filter(|(k, _)| k.0 == sst_id)
            .map(|(&k, &idx)| (k, idx))
            .collect();
        let removed = victims.len();
        for (key, idx) in victims {
            inner.map.remove(&key);
            inner.unlink(idx);
            inner.release_node(idx);
        }
        if inner.map.is_empty() {
            inner.nodes.clear();
            inner.free_list.clear();
        }
        removed
    }

    /// Removes all cached entries without resetting cumulative hit/miss counters.
    pub fn clear(&self) {
        let mut inner = self.lock_inner();
        inner.map.clear();
        inner.nodes.clear();
        inner.free_list.clear();
        inner.head = None;
        inner.tail = None;
        inner.bytes_used = 0;
    }

    /// Returns the total payload bytes currently held in the cache.
    pub fn bytes_used(&self) -> usize {
        self.lock_inner().bytes_used
    }

    /// Returns the configured byte budget.
    pub fn capacity_bytes(&self) -> usize {
        self.capacity_bytes
    }

    /// Returns the number of live cached entries.
    pub fn len(&self) -> usize {
        self.lock_inner().map.len()
    }

    /// Returns `true` if the cache holds no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns cumulative cache hits.
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    /// Returns cumulative cache misses.
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::thread;

    use super::*;

    fn assert_invariants(cache: &BlockCache) {
        let inner = cache.lock_inner();
        assert!(inner.bytes_used <= cache.capacity_bytes);
        assert_eq!(inner.head.is_none(), inner.tail.is_none());
        assert_eq!(inner.head.is_none(), inner.map.is_empty());

        let live_slots = inner.nodes.iter().filter(|slot| slot.is_some()).count();
        assert_eq!(inner.map.len(), live_slots);
        assert_eq!(inner.nodes.len(), live_slots + inner.free_list.len());

        let mut free_seen = HashSet::new();
        for &idx in &inner.free_list {
            assert!(idx < inner.nodes.len());
            assert!(inner.nodes[idx].is_none());
            assert!(free_seen.insert(idx));
        }

        let mut visited = HashSet::new();
        let mut prev = None;
        let mut curr = inner.head;
        let mut summed_bytes = 0usize;
        let mut last = None;
        while let Some(idx) = curr {
            assert!(visited.insert(idx));
            let node = inner.nodes[idx].as_ref().expect("live node in list");
            assert_eq!(node.prev, prev);
            assert_eq!(inner.map.get(&node.key), Some(&idx));
            summed_bytes += node.value.len();
            last = Some(idx);
            prev = Some(idx);
            curr = node.next;
        }
        assert_eq!(visited.len(), inner.map.len());
        assert_eq!(last, inner.tail);
        assert_eq!(summed_bytes, inner.bytes_used);
    }

    fn bytes(data: &[u8]) -> Arc<[u8]> {
        Arc::from(data)
    }

    #[test]
    fn zero_capacity_cache_never_stores_and_counts_misses() {
        let cache = BlockCache::new(0);
        cache.insert((1, 0), bytes(b"abc"));
        cache.insert((1, 1), bytes(b""));
        assert!(cache.is_empty());
        assert_eq!(cache.bytes_used(), 0);
        assert_eq!(cache.get((1, 0)), None);
        assert_eq!(cache.hits(), 0);
        assert_eq!(cache.misses(), 1);
        assert_invariants(&cache);
    }

    #[test]
    fn oversized_exact_and_zero_byte_entries() {
        let cache = BlockCache::new(10);
        cache.insert((1, 0), bytes(b"12345"));
        assert_eq!(cache.bytes_used(), 5);

        // Entry larger than capacity is ignored without evicting existing entries.
        cache.insert((1, 10), bytes(b"0123456789X"));
        assert_eq!(cache.get((1, 0)), Some(bytes(b"12345")));
        assert_eq!(cache.get((1, 10)), None);
        assert_invariants(&cache);

        // 0-byte value fits when capacity > 0.
        cache.insert((1, 20), bytes(b""));
        assert_eq!(cache.get((1, 20)), Some(bytes(b"")));
        assert_eq!(cache.bytes_used(), 5);
        assert_invariants(&cache);

        // Entry equal to capacity evicts positive-sized entries until bytes_used == 0;
        // the synthetic 0-byte entry contributes 0 bytes and therefore remains within budget.
        cache.insert((1, 30), bytes(b"0123456789"));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.bytes_used(), 10);
        assert_eq!(cache.get((1, 0)), None);
        assert_eq!(cache.get((1, 20)), Some(bytes(b"")));
        assert_eq!(cache.get((1, 30)), Some(bytes(b"0123456789")));
        assert_invariants(&cache);

        // With only positive-sized entries (as with real SSTable blocks), an entry
        // equal to capacity evicts every existing entry leaving len() == 1.
        cache.clear();
        cache.insert((2, 0), bytes(b"aaaa"));
        cache.insert((2, 1), bytes(b"bbbb"));
        cache.insert((2, 2), bytes(b"0123456789"));
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.bytes_used(), 10);
        assert_eq!(cache.get((2, 0)), None);
        assert_eq!(cache.get((2, 1)), None);
        assert_eq!(cache.get((2, 2)), Some(bytes(b"0123456789")));
        assert_invariants(&cache);
    }

    #[test]
    fn overwrite_updates_bytes_and_oversized_overwrite_drops_stale_value() {
        let cache = BlockCache::new(10);
        cache.insert((1, 0), bytes(b"123456"));
        cache.insert((1, 4), bytes(b"abcd"));
        assert_eq!(cache.bytes_used(), 10);

        // Smaller overwrite frees bytes.
        cache.insert((1, 0), bytes(b"12"));
        assert_eq!(cache.bytes_used(), 6);
        assert_eq!(cache.get((1, 0)), Some(bytes(b"12")));
        assert_invariants(&cache);

        // Larger overwrite evicts LRU entry (1, 4).
        cache.insert((1, 0), bytes(b"12345678"));
        assert_eq!(cache.bytes_used(), 8);
        assert_eq!(cache.get((1, 4)), None);
        assert_eq!(cache.get((1, 0)), Some(bytes(b"12345678")));
        assert_invariants(&cache);

        // Oversized overwrite removes old key and stores nothing.
        cache.insert((1, 0), bytes(b"0123456789OVER"));
        assert!(cache.is_empty());
        assert_eq!(cache.bytes_used(), 0);
        assert_eq!(cache.get((1, 0)), None);
        assert_invariants(&cache);
    }

    #[test]
    fn lru_promotion_and_unlink_all_positions() {
        let cache = BlockCache::new(12);
        // Single node get (head == tail).
        cache.insert((1, 0), bytes(b"aaaa"));
        assert_eq!(cache.get((1, 0)), Some(bytes(b"aaaa")));
        assert_invariants(&cache);

        cache.insert((1, 1), bytes(b"bbbb"));
        cache.insert((1, 2), bytes(b"cccc"));
        // Order MRU->LRU: (1,2), (1,1), (1,0).
        // Hit head (fast path).
        assert_eq!(cache.get((1, 2)), Some(bytes(b"cccc")));
        // Hit tail -> promotes to head: (1,0), (1,2), (1,1).
        assert_eq!(cache.get((1, 0)), Some(bytes(b"aaaa")));
        // Hit middle -> promotes to head: (1,2), (1,0), (1,1).
        assert_eq!(cache.get((1, 2)), Some(bytes(b"cccc")));
        assert_invariants(&cache);

        // Insert new 4-byte entry evicts true LRU (1, 1).
        cache.insert((1, 3), bytes(b"dddd"));
        assert_eq!(cache.get((1, 1)), None);
        assert_eq!(cache.get((1, 0)), Some(bytes(b"aaaa")));
        assert_eq!(cache.get((1, 2)), Some(bytes(b"cccc")));
        assert_eq!(cache.get((1, 3)), Some(bytes(b"dddd")));
        assert_invariants(&cache);
    }

    #[test]
    fn invalidate_file_and_clear_drop_arcs_and_preserve_counters() {
        let cache = BlockCache::new(40);
        let a = bytes(b"aaaa");
        let b = bytes(b"bbbb");
        let c = bytes(b"cccc");
        let d = bytes(b"dddd");
        let e = bytes(b"eeee");

        cache.insert((1, 0), Arc::clone(&a)); // tail
        cache.insert((2, 0), Arc::clone(&b));
        cache.insert((1, 1), Arc::clone(&c)); // middle
        cache.insert((2, 1), Arc::clone(&d));
        cache.insert((1, 2), Arc::clone(&e)); // head
        assert_eq!(Arc::strong_count(&a), 2);
        assert_eq!(Arc::strong_count(&c), 2);
        assert_eq!(Arc::strong_count(&e), 2);

        assert_eq!(cache.invalidate_file(999), 0);
        assert_eq!(cache.invalidate_file(1), 3);
        // Evicted/invalidated Arc buffers must be dropped immediately.
        assert_eq!(Arc::strong_count(&a), 1);
        assert_eq!(Arc::strong_count(&c), 1);
        assert_eq!(Arc::strong_count(&e), 1);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.bytes_used(), 8);
        assert_invariants(&cache);

        // Removing remaining entries clears slab and free list.
        assert_eq!(cache.invalidate_file(2), 2);
        assert_eq!(Arc::strong_count(&b), 1);
        assert_eq!(Arc::strong_count(&d), 1);
        {
            let inner = cache.lock_inner();
            assert!(inner.nodes.is_empty());
            assert!(inner.free_list.is_empty());
        }

        // Clear preserves cumulative hits/misses.
        cache.insert((3, 0), bytes(b"xxxx"));
        assert!(cache.get((3, 0)).is_some());
        assert!(cache.get((3, 9)).is_none());
        let (hits_before, misses_before) = (cache.hits(), cache.misses());
        cache.clear();
        assert!(cache.is_empty());
        assert_eq!(cache.bytes_used(), 0);
        assert_eq!(cache.hits(), hits_before);
        assert_eq!(cache.misses(), misses_before);
        assert_invariants(&cache);
    }

    #[test]
    fn free_list_reuse_keeps_slab_bounded() {
        let cache = BlockCache::new(16);
        for i in 0..500u64 {
            cache.insert((i % 3, i), bytes(b"1234"));
            if i.is_multiple_of(7) {
                cache.invalidate_file(i % 3);
            }
            assert_invariants(&cache);
        }
        let slab_len = cache.lock_inner().nodes.len();
        assert!(
            slab_len <= 8,
            "expected bounded slab via free_list reuse, got {slab_len}"
        );
    }

    #[test]
    fn concurrent_get_insert_invalidate_stress() {
        let cache = Arc::new(BlockCache::new(64));
        let mut handles = Vec::new();
        for tid in 0..6u64 {
            let c = Arc::clone(&cache);
            handles.push(thread::spawn(move || {
                for i in 0..250u64 {
                    let key = ((tid + i) % 4, i % 16);
                    let payload: Arc<[u8]> = Arc::from(vec![tid as u8; 8]);
                    c.insert(key, payload);
                    let _ = c.get(key);
                    if i.is_multiple_of(25) {
                        let _ = c.invalidate_file(i % 4);
                    }
                    assert!(c.bytes_used() <= c.capacity_bytes());
                }
            }));
        }
        for handle in handles {
            handle.join().expect("cache worker panicked");
        }
        assert_invariants(&cache);
    }
}
