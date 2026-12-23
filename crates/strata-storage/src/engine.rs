use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io::ErrorKind;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::thread::{self, JoinHandle};

use strata_common::{Key, KvPair, Result, StorageEngine, StrataError, Value};

use crate::cache::BlockCache;
use crate::checksum::splitmix64_next;
use crate::compaction::{
    execute_compaction, level_target_bytes, pick_compaction, pick_full_compaction_step,
    plan_full_compaction_bottom_pass, CompactionTask,
};
use crate::key::{KeyKind, SequenceNumber, MAX_USER_KEY_LEN};
use crate::manifest::{
    cleanup_orphans, parse_manifest_id, parse_sst_id, parse_wal_id, Manifest, ManifestCommitError,
    VersionEdit, VersionState,
};
use crate::memtable::MemTable;
use crate::merge_iter::{from_memtable, from_sst, MergeSource, MergingIterator};
use crate::options::{LsmOptions, LsmStats};
use crate::sstable::{sst_file_name, SstBuilder, SstMeta, SstReader};
use crate::wal::{
    sync_dir, wal_file_name, wal_replay, ReplayFilter, WalRecord, WalWriter, MAX_VALUE_LEN,
};

struct ManagedMemTable {
    mem: Arc<MemTable>,
    min_wal_id: u64,
}

impl Clone for ManagedMemTable {
    fn clone(&self) -> Self {
        Self {
            mem: Arc::clone(&self.mem),
            min_wal_id: self.min_wal_id,
        }
    }
}

#[derive(Clone)]
struct LevelFile {
    meta: SstMeta,
    reader: Arc<SstReader>,
}

struct WriteState {
    wal_writer: Option<WalWriter>,
    wal_broken: bool,
    wal_is_fresh_empty: bool,
}

struct DbState {
    active_memtable: ManagedMemTable,
    /// Ordered newest-first (`push_front` on freeze, flush from back).
    immutables: VecDeque<ManagedMemTable>,
    /// L0 sorted `(max_seq DESC, file_id DESC)`; L1+ sorted `(min_user_key ASC, file_id ASC)`.
    levels: Vec<Vec<LevelFile>>,
    next_seq: SequenceNumber,
    next_file_id: u64,
    manifest_id: u64,
    manifest_next_seq: SequenceNumber,
    manifest_min_wal_id: u64,
    rng_state: u64,
    flushes_completed: u64,
    compactions_completed: u64,
    /// Single SST file ID in the bottommost level known tombstone-free from this session.
    clean_bottom_sst_id: Option<u64>,
}

impl DbState {
    fn to_version_state(&self, max_levels: usize) -> Result<VersionState> {
        let mut vs = VersionState::new(max_levels)?;
        if self.levels.len() != max_levels {
            return Err(StrataError::Internal(format!(
                "DbState level count {} does not match max_levels {max_levels}",
                self.levels.len()
            )));
        }
        vs.next_file_id = self.next_file_id;
        vs.next_seq = self.manifest_next_seq;
        vs.min_wal_id = self.manifest_min_wal_id;
        let total_files: usize = self.levels.iter().map(Vec::len).sum();
        let mut seen_ids = HashSet::with_capacity(total_files);
        for (level_idx, files) in self.levels.iter().enumerate() {
            let out_level = &mut vs.levels[level_idx];
            out_level.reserve(files.len());
            for f in files {
                if !seen_ids.insert(f.meta.file_id) {
                    return Err(StrataError::Corruption(format!(
                        "duplicate SSTable file_id {} in DbState",
                        f.meta.file_id
                    )));
                }
                out_level.push(f.meta.clone());
            }
            if level_idx == 0 {
                // VersionState expects L0 ordered by file_id ASC; DbState stores (max_seq DESC, file_id DESC).
                out_level.sort_by_key(|m| m.file_id);
            }
            // Non-L0 levels are already maintained strictly sorted and non-overlapping.
        }
        Ok(vs)
    }

    fn level_bytes(&self, level: usize) -> u64 {
        self.levels[level]
            .iter()
            .fold(0u64, |acc, f| acc.saturating_add(f.meta.file_size))
    }

    /// O(max_levels) trigger check matching `pick_compaction` without cloning SST metadata.
    fn needs_compaction(&self, options: &LsmOptions) -> bool {
        let max_levels = self.levels.len();
        if max_levels < 2 {
            return false;
        }
        if self.levels[0].len() >= options.l0_compaction_trigger {
            return true;
        }
        let bottom = max_levels - 1;
        for level in 1..bottom {
            if !self.levels[level].is_empty()
                && self.level_bytes(level) > level_target_bytes(options, level)
            {
                return true;
            }
        }
        false
    }
}

struct SuperVersion {
    active: Arc<MemTable>,
    immutables: Vec<Arc<MemTable>>,
    levels: Vec<Vec<LevelFile>>,
    read_seq: Option<SequenceNumber>,
}

struct BgControl {
    stop: bool,
    pending_flush: bool,
    pending_compaction: bool,
    /// Mirrored strictly while holding `state.write()` (lock level 3 -> 4).
    immutable_count: usize,
}

/// Internal shared state referenced by both `LsmEngine` and the background thread.
///
/// Strict acyclic lock hierarchy (ADR 0002 §1.8):
/// - Level 0: `LsmEngine::bg_handle`
/// - Level 1: `write_lock` (NO disk I/O under `state`)
/// - Level 2: `compaction_lock` (never nested with `write_lock`)
/// - Level 3: `state` (in-memory metadata & Arcs only; ZERO disk I/O)
/// - Level 4 (leaves): `bg_mutex`, `bg_error`, `BlockCache::inner`, `SkipList::inner`
struct LsmEngineInner {
    dir: PathBuf,
    options: LsmOptions,
    cache: Arc<BlockCache>,
    write_lock: Mutex<WriteState>,
    compaction_lock: Mutex<()>,
    state: RwLock<DbState>,
    bg_mutex: Mutex<BgControl>,
    bg_cond: Condvar,
    stall_cond: Condvar,
    bg_error: Mutex<Option<String>>,
    bg_failed: AtomicBool,
    closed: AtomicBool,
}

/// Durable, crash-recoverable, pure-`std` Leveled LSM-Tree storage engine.
///
/// Phase 1 assumes single-process ownership of the database directory (no
/// advisory `LOCK` file is created; do not open the same directory concurrently
/// from multiple `LsmEngine` instances or processes).
pub struct LsmEngine {
    inner: Arc<LsmEngineInner>,
    bg_handle: Mutex<Option<JoinHandle<()>>>,
}

impl LsmEngine {
    /// Opens (or creates) an [`LsmEngine`] at `dir` with default [`LsmOptions`].
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_options(dir, LsmOptions::default())
    }

    /// Opens (or creates) an [`LsmEngine`] at `dir` using custom `options`.
    pub fn open_with_options(dir: impl AsRef<Path>, options: LsmOptions) -> Result<Self> {
        options.validate()?;
        u32::try_from(options.max_levels)
            .map_err(|_| StrataError::Internal("max_levels exceeds u32::MAX".to_string()))?;
        let dir = dir.as_ref().to_path_buf();

        let dir_existed = dir.exists();
        fs::create_dir_all(&dir)?;
        if !dir_existed {
            sync_dir(&dir)?;
        }

        // Scan directory for existing regular WALs and maximum seen file IDs across all DB files.
        let mut max_seen_id: Option<u64> = None;
        let mut wal_ids: Vec<u64> = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if !entry.file_type().ok().is_some_and(|ft| ft.is_file()) {
                continue;
            }
            let os_name = entry.file_name();
            let Some(name) = os_name.to_str() else {
                continue;
            };
            if name.ends_with(".tmp") {
                continue;
            }
            if let Some(id) = parse_manifest_id(name) {
                max_seen_id = Some(max_seen_id.map_or(id, |m| m.max(id)));
            } else if let Some(id) = parse_sst_id(name) {
                max_seen_id = Some(max_seen_id.map_or(id, |m| m.max(id)));
            } else if let Some(id) = parse_wal_id(name) {
                max_seen_id = Some(max_seen_id.map_or(id, |m| m.max(id)));
                wal_ids.push(id);
            }
        }
        wal_ids.sort_unstable();
        wal_ids.dedup();

        // Load Manifest (rejects missing CURRENT if any live DB file exists).
        let cache = Arc::new(BlockCache::new(options.block_cache_bytes));
        let (mut version_state, manifest_id) = match Manifest::load(&dir, options.max_levels)? {
            Some((vs, id)) => (vs, id),
            None => {
                // Brand-new empty database: commit initial Manifest + CURRENT BEFORE creating first WAL.
                let mut initial = VersionState::new(options.max_levels)?;
                initial.next_file_id = 1;
                initial.next_seq = 0;
                initial.min_wal_id = 0;
                let id = Manifest::commit_snapshot(&dir, &mut initial, None)
                    .map_err(ManifestCommitError::into_error)?;
                (initial, id)
            }
        };

        // Ensure next_file_id is strictly greater than every existing DB file ID.
        if let Some(max_id) = max_seen_id {
            let min_next = max_id
                .checked_add(1)
                .ok_or_else(|| StrataError::Internal("file ID space exhausted".to_string()))?;
            version_state.next_file_id = version_state.next_file_id.max(min_next);
        }

        // Open and strictly verify all live SSTable readers against Manifest metadata.
        let mut levels: Vec<Vec<LevelFile>> = vec![Vec::new(); options.max_levels];
        for (level_idx, metas) in version_state.levels.iter().enumerate() {
            let level_u32 = u32::try_from(level_idx)
                .map_err(|_| StrataError::Internal("level index exceeds u32::MAX".to_string()))?;
            let mut level_files = Vec::with_capacity(metas.len());
            for meta in metas {
                let path = dir.join(sst_file_name(meta.file_id));
                let reader = Arc::new(SstReader::open(
                    &path,
                    meta.file_id,
                    level_u32,
                    Some(Arc::clone(&cache)),
                )?);
                if reader.file_size() != meta.file_size {
                    return Err(StrataError::Corruption(format!(
                        "SSTable {} file_size mismatch: disk {}, manifest {}",
                        meta.file_id,
                        reader.file_size(),
                        meta.file_size
                    )));
                }
                if reader.min_key() != meta.min_user_key.as_slice() {
                    return Err(StrataError::Corruption(format!(
                        "SSTable {} min_user_key mismatch against manifest",
                        meta.file_id
                    )));
                }
                if reader.max_key() != meta.max_user_key.as_slice() {
                    return Err(StrataError::Corruption(format!(
                        "SSTable {} max_user_key mismatch against manifest",
                        meta.file_id
                    )));
                }
                level_files.push(LevelFile {
                    meta: meta.clone(),
                    reader,
                });
            }
            if level_idx == 0 {
                sort_l0_files(&mut level_files);
            } else {
                sort_non_l0_files(&mut level_files);
            }
            levels[level_idx] = level_files;
        }

        // Replay all WAL segments with wal_id >= manifest_min_wal_id in ascending order.
        let manifest_next_seq = version_state.next_seq;
        let manifest_min_wal_id = version_state.min_wal_id;
        let mut next_seq = manifest_next_seq;
        let mut replayed_records: Vec<WalRecord> = Vec::new();
        let mut min_replayed_wal_id: Option<u64> = None;

        for wal_id in wal_ids {
            if wal_id < manifest_min_wal_id {
                continue;
            }
            let path = dir.join(wal_file_name(wal_id));
            let replay = wal_replay(&path, ReplayFilter::FromInclusive(manifest_next_seq), true)?;
            next_seq = replay.checked_next_seq(next_seq)?;
            if !replay.records.is_empty() {
                if min_replayed_wal_id.is_none() {
                    min_replayed_wal_id = Some(wal_id);
                }
                replayed_records.extend(replay.records);
            }
        }

        // Create a fresh active WAL segment before cleanup so it is strictly newer than replayed WALs.
        let mut next_file_id = version_state.next_file_id;
        let new_wal_id = next_file_id;
        if new_wal_id < manifest_min_wal_id {
            return Err(StrataError::Corruption(format!(
                "allocated WAL id {new_wal_id} < manifest min_wal_id {manifest_min_wal_id}"
            )));
        }
        next_file_id = new_wal_id
            .checked_add(1)
            .ok_or_else(|| StrataError::Internal("file ID space exhausted".to_string()))?;
        let new_wal_path = dir.join(wal_file_name(new_wal_id));
        let wal_writer = WalWriter::create(&new_wal_path, new_wal_id, options.sync_on_write)?;

        // Build active MemTable seeded deterministically via SplitMix64.
        let mut rng_state = options.rng_seed;
        let initial_seed = splitmix64_next(&mut rng_state);
        let active_mem = Arc::new(MemTable::new(new_wal_id, initial_seed));
        for rec in replayed_records {
            match rec.kind {
                KeyKind::Put => active_mem.put(rec.key, rec.value, rec.seq),
                KeyKind::Delete => active_mem.delete(rec.key, rec.seq),
            }
        }
        let active_min_wal_id = min_replayed_wal_id.unwrap_or(new_wal_id);

        // Orphan cleanup runs strictly after Manifest load, WAL replay, and new WAL creation succeed.
        cleanup_orphans(&dir, &version_state, manifest_id)?;

        let inner = Arc::new(LsmEngineInner {
            dir,
            options: options.clone(),
            cache,
            write_lock: Mutex::new(WriteState {
                wal_writer: Some(wal_writer),
                wal_broken: false,
                wal_is_fresh_empty: true,
            }),
            compaction_lock: Mutex::new(()),
            state: RwLock::new(DbState {
                active_memtable: ManagedMemTable {
                    mem: active_mem,
                    min_wal_id: active_min_wal_id,
                },
                immutables: VecDeque::new(),
                levels,
                next_seq,
                next_file_id,
                manifest_id,
                manifest_next_seq,
                manifest_min_wal_id,
                rng_state,
                flushes_completed: 0,
                compactions_completed: 0,
                clean_bottom_sst_id: None,
            }),
            bg_mutex: Mutex::new(BgControl {
                stop: false,
                pending_flush: false,
                pending_compaction: false,
                immutable_count: 0,
            }),
            bg_cond: Condvar::new(),
            stall_cond: Condvar::new(),
            bg_error: Mutex::new(None),
            bg_failed: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        });

        let bg_handle = if options.enable_background_compaction {
            let bg_inner = Arc::clone(&inner);
            let handle = thread::Builder::new()
                .name("strata-compaction".to_string())
                .spawn(move || bg_loop(bg_inner))
                .map_err(|e| {
                    StrataError::Internal(format!("failed to spawn compaction thread: {e}"))
                })?;
            Some(handle)
        } else {
            None
        };

        Ok(Self {
            inner,
            bg_handle: Mutex::new(bg_handle),
        })
    }

    /// Triggers a full manual leveled compaction down to the bottommost level,
    /// including a final bottommost pass that garbage-collects all tombstones.
    pub fn compact(&self) -> Result<()> {
        self.inner.check_usable()?;
        self.flush()?;

        let _compact_guard = self.inner.lock_compaction()?;
        self.inner.check_usable()?;
        self.inner.flush_immutables_locked()?;

        // Drain all levels 0..bottom (including consolidating L0 even below trigger).
        loop {
            if self.inner.closed.load(Ordering::Acquire) {
                return Err(StrataError::Internal("engine is closed".to_string()));
            }
            let task = {
                let st = self.inner.lock_state_read()?;
                let vs = st.to_version_state(self.inner.options.max_levels)?;
                pick_full_compaction_step(&vs, &self.inner.options)
            };
            let Some(task) = task else {
                break;
            };
            self.inner.run_compaction_task_locked(&task)?;
        }

        // Final bottommost self-compaction pass drops every remaining tombstone,
        // skipping redundant rewrites when the sole bottommost SST is already clean.
        let bottom_task = {
            let st = self.inner.lock_state_read()?;
            let bottom = self.inner.options.max_levels - 1;
            let already_clean_single = st.levels[bottom].len() == 1
                && st.clean_bottom_sst_id == Some(st.levels[bottom][0].meta.file_id);
            if already_clean_single {
                None
            } else {
                let vs = st.to_version_state(self.inner.options.max_levels)?;
                plan_full_compaction_bottom_pass(&vs, &self.inner.options)
            }
        };
        if let Some(task) = bottom_task {
            self.inner.check_usable()?;
            self.inner.run_compaction_task_locked(&task)?;
        }
        Ok(())
    }

    /// Scans all live key-value pairs in ascending `user_key` order.
    pub fn scan_all(&self) -> Result<Vec<KvPair>> {
        self.scan_bounds(Bound::Unbounded, Bound::Unbounded)
    }

    /// Scans all live key-value pairs matching arbitrary `start`/`end` key bounds.
    pub fn scan_bounds(&self, start: Bound<&[u8]>, end: Bound<&[u8]>) -> Result<Vec<KvPair>> {
        if bounds_are_empty(start, end) {
            return Ok(Vec::new());
        }
        let sv = self.inner.capture_super_version()?;
        let Some(read_seq) = sv.read_seq else {
            return Ok(Vec::new());
        };

        let mut sources: Vec<MergeSource> = Vec::new();
        sources.push(from_memtable(&sv.active));
        for imm in &sv.immutables {
            sources.push(from_memtable(imm));
        }
        for level in &sv.levels {
            for f in level {
                if sst_overlaps_bounds(&f.meta, start, end) {
                    sources.push(from_sst(Arc::clone(&f.reader)));
                }
            }
        }

        MergingIterator::from_sources(sources)
            .into_live_bounded(read_seq, start, end)
            .collect()
    }

    /// Returns a point-in-time snapshot of engine statistics (recovers from a
    /// poisoned engine state lock; leaf locks in `SkipList`/`BlockCache` remain fail-fast).
    pub fn stats(&self) -> LsmStats {
        let st = self.inner.state.read().unwrap_or_else(|e| e.into_inner());
        let level_file_counts = st.levels.iter().map(Vec::len).collect();
        let level_bytes = (0..st.levels.len()).map(|i| st.level_bytes(i)).collect();
        LsmStats {
            active_memtable_bytes: st.active_memtable.mem.approx_bytes(),
            immutable_memtables: st.immutables.len(),
            next_seq: st.next_seq,
            cache_hits: self.inner.cache.hits(),
            cache_misses: self.inner.cache.misses(),
            cache_bytes_used: self.inner.cache.bytes_used(),
            level_file_counts,
            level_bytes,
            compactions_completed: st.compactions_completed,
            flushes_completed: st.flushes_completed,
        }
    }

    /// Gracefully stops the background thread, syncs and closes the WAL, and releases resources.
    pub fn close(self) -> Result<()> {
        self.shutdown()
    }

    /// Idempotent shutdown shared by [`Self::close`] and [`Drop`].
    fn shutdown(&self) -> Result<()> {
        self.inner.closed.store(true, Ordering::Release);

        // Level 0 -> Level 4 signal & join background thread.
        let handle = {
            let mut guard = self
                .bg_handle
                .lock()
                .map_err(|_| StrataError::Internal("bg_handle lock poisoned".to_string()))?;
            if let Ok(mut bg) = self.inner.bg_mutex.lock() {
                bg.stop = true;
                self.inner.bg_cond.notify_all();
                self.inner.stall_cond.notify_all();
            }
            guard.take()
        };

        let mut first_err: Option<StrataError> = None;
        if let Some(h) = handle {
            if h.join().is_err() {
                first_err = Some(StrataError::Internal(
                    "background compaction thread panicked".to_string(),
                ));
            }
        }
        if first_err.is_none() && self.inner.bg_failed.load(Ordering::Acquire) {
            first_err = Some(self.inner.format_latched_error());
        }

        // Level 1: sync and drop active WAL writer (or prune untouched fresh empty WAL on clean close).
        match self.inner.write_lock.lock() {
            Ok(mut ws) => {
                if let Some(mut wal) = ws.wal_writer.take() {
                    let is_fresh_empty = ws.wal_is_fresh_empty
                        && !ws.wal_broken
                        && wal.file_size() == 0
                        && !wal.is_dirty();
                    ws.wal_is_fresh_empty = false;
                    let can_prune = first_err.is_none()
                        && !self.inner.bg_failed.load(Ordering::Acquire)
                        && is_fresh_empty;
                    if can_prune {
                        let wal_path = wal.path().to_path_buf();
                        drop(wal);
                        match fs::remove_file(&wal_path) {
                            Ok(()) => {
                                if let Err(e) = sync_dir(&self.inner.dir) {
                                    first_err = Some(e);
                                }
                            }
                            Err(e) if e.kind() == ErrorKind::NotFound => {}
                            Err(e) => {
                                first_err = Some(e.into());
                            }
                        }
                    } else if let Err(e) = wal.sync() {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                }
            }
            Err(_) => {
                if first_err.is_none() {
                    first_err = Some(StrataError::Internal("write_lock poisoned".to_string()));
                }
            }
        }

        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

impl StorageEngine for LsmEngine {
    fn get(&self, key: &[u8]) -> Result<Option<Value>> {
        let sv = self.inner.capture_super_version()?;
        let Some(read_seq) = sv.read_seq else {
            return Ok(None);
        };

        if let Some((kind, val)) = sv.active.get_at(key, read_seq) {
            return Ok(match kind {
                KeyKind::Put => Some(val),
                KeyKind::Delete => None,
            });
        }

        for imm in &sv.immutables {
            if let Some((kind, val)) = imm.get_at(key, read_seq) {
                return Ok(match kind {
                    KeyKind::Put => Some(val),
                    KeyKind::Delete => None,
                });
            }
        }

        if let Some(l0) = sv.levels.first() {
            for f in l0 {
                if key < f.meta.min_user_key.as_slice() || key > f.meta.max_user_key.as_slice() {
                    continue;
                }
                if let Some((kind, val)) = f.reader.get(key, read_seq)? {
                    return Ok(match kind {
                        KeyKind::Put => Some(val),
                        KeyKind::Delete => None,
                    });
                }
            }
        }

        for level in sv.levels.iter().skip(1) {
            let idx = level.partition_point(|f| f.meta.max_user_key.as_slice() < key);
            if let Some(f) = level.get(idx) {
                if f.meta.min_user_key.as_slice() <= key {
                    if let Some((kind, val)) = f.reader.get(key, read_seq)? {
                        return Ok(match kind {
                            KeyKind::Put => Some(val),
                            KeyKind::Delete => None,
                        });
                    }
                }
            }
        }

        Ok(None)
    }

    fn put(&self, key: Key, value: Value) -> Result<()> {
        self.inner.write_mutation(KeyKind::Put, key, value)
    }

    fn delete(&self, key: &[u8]) -> Result<()> {
        self.inner
            .write_mutation(KeyKind::Delete, key.to_vec(), Vec::new())
    }

    fn scan(&self, start: &[u8], end: &[u8]) -> Result<Vec<KvPair>> {
        if start >= end {
            return Ok(Vec::new());
        }
        self.scan_bounds(Bound::Included(start), Bound::Excluded(end))
    }

    fn flush(&self) -> Result<()> {
        self.inner.check_usable()?;
        {
            let mut ws = self.inner.lock_write()?;
            self.inner.check_usable()?;
            if ws.wal_broken {
                return Err(StrataError::Io(
                    "WAL is broken after previous write failure".to_string(),
                ));
            }
            if let Some(wal) = ws.wal_writer.as_mut() {
                wal.sync()?;
            }
            let active_empty = {
                let st = self.inner.lock_state_read()?;
                st.active_memtable.mem.is_empty()
            };
            if !active_empty {
                self.inner.rotate_wal_and_freeze_locked(&mut ws)?;
            }
        }
        let _compact_guard = self.inner.lock_compaction()?;
        self.inner.check_usable()?;
        self.inner.flush_immutables_locked()?;
        Ok(())
    }
}

impl Drop for LsmEngine {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

impl LsmEngineInner {
    fn lock_write(&self) -> Result<MutexGuard<'_, WriteState>> {
        self.write_lock
            .lock()
            .map_err(|_| StrataError::Internal("write_lock poisoned".to_string()))
    }

    fn lock_compaction(&self) -> Result<MutexGuard<'_, ()>> {
        self.compaction_lock
            .lock()
            .map_err(|_| StrataError::Internal("compaction_lock poisoned".to_string()))
    }

    fn lock_state_read(&self) -> Result<RwLockReadGuard<'_, DbState>> {
        self.state
            .read()
            .map_err(|_| StrataError::Internal("state read lock poisoned".to_string()))
    }

    fn lock_state_write(&self) -> Result<RwLockWriteGuard<'_, DbState>> {
        self.state
            .write()
            .map_err(|_| StrataError::Internal("state write lock poisoned".to_string()))
    }

    fn lock_bg(&self) -> Result<MutexGuard<'_, BgControl>> {
        self.bg_mutex
            .lock()
            .map_err(|_| StrataError::Internal("bg_mutex lock poisoned".to_string()))
    }

    fn record_fatal_error(&self, err: &StrataError) {
        if let Ok(mut slot) = self.bg_error.lock() {
            if slot.is_none() {
                *slot = Some(err.to_string());
            }
        }
        self.bg_failed.store(true, Ordering::Release);
    }

    fn latch_fatal_error(&self, err: &StrataError) {
        self.record_fatal_error(err);
        if let Ok(mut bg) = self.bg_mutex.lock() {
            bg.stop = true;
            self.stall_cond.notify_all();
            self.bg_cond.notify_all();
        }
    }

    fn format_latched_error(&self) -> StrataError {
        let msg = self
            .bg_error
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| "unknown flush/compaction error".to_string());
        StrataError::Io(format!("flush/compaction failed: {msg}"))
    }

    fn check_usable(&self) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(StrataError::Internal("engine is closed".to_string()));
        }
        if self.bg_failed.load(Ordering::Acquire) {
            return Err(self.format_latched_error());
        }
        Ok(())
    }

    fn capture_super_version(&self) -> Result<SuperVersion> {
        let st = self.lock_state_read()?;
        let read_seq = st.next_seq.checked_sub(1);
        let active = Arc::clone(&st.active_memtable.mem);
        let immutables = st.immutables.iter().map(|m| Arc::clone(&m.mem)).collect();
        let levels = st.levels.clone();
        Ok(SuperVersion {
            active,
            immutables,
            levels,
            read_seq,
        })
    }

    fn allocate_file_id(&self) -> Result<u64> {
        let mut st = self.lock_state_write()?;
        let id = st.next_file_id;
        st.next_file_id = id
            .checked_add(1)
            .ok_or_else(|| StrataError::Internal("file ID space exhausted".to_string()))?;
        Ok(id)
    }

    /// Reserves a globally unique numeric Manifest ID under `state.write()`,
    /// preventing collisions with concurrent WAL rotations (M3-1).
    fn reserve_manifest_id(&self) -> Result<u64> {
        let mut st = self.lock_state_write()?;
        let min_manifest_id = st
            .manifest_id
            .checked_add(1)
            .ok_or_else(|| StrataError::Internal("manifest file ID space exhausted".to_string()))?;
        let id = st.next_file_id.max(min_manifest_id);
        st.next_file_id = id
            .checked_add(1)
            .ok_or_else(|| StrataError::Internal("file ID space exhausted".to_string()))?;
        Ok(id)
    }

    fn write_mutation(&self, kind: KeyKind, key: Key, value: Value) -> Result<()> {
        if key.len() > MAX_USER_KEY_LEN {
            return Err(StrataError::Internal(format!(
                "key exceeds MAX_USER_KEY_LEN: {} > {MAX_USER_KEY_LEN}",
                key.len()
            )));
        }
        if value.len() > MAX_VALUE_LEN {
            return Err(StrataError::Internal(format!(
                "value exceeds MAX_VALUE_LEN: {} > {MAX_VALUE_LEN}",
                value.len()
            )));
        }

        loop {
            self.check_usable()?;
            let mut ws = self.lock_write()?;
            self.check_usable()?;
            if ws.wal_broken {
                return Err(StrataError::Io(
                    "WAL is broken after previous write failure".to_string(),
                ));
            }

            let imm_count = self.lock_state_read()?.immutables.len();
            if imm_count >= self.options.max_immutable_memtables {
                // Release write_lock BEFORE waiting or acquiring compaction_lock.
                drop(ws);
                if self.options.enable_background_compaction {
                    let mut bg = self.lock_bg()?;
                    while bg.immutable_count >= self.options.max_immutable_memtables
                        && !bg.stop
                        && !self.closed.load(Ordering::Acquire)
                        && !self.bg_failed.load(Ordering::Acquire)
                    {
                        bg = self.stall_cond.wait(bg).map_err(|_| {
                            StrataError::Internal("stall_cond poisoned".to_string())
                        })?;
                    }
                } else {
                    let _compact_guard = self.lock_compaction()?;
                    self.check_usable()?;
                    self.flush_immutables_locked()?;
                }
                continue;
            }

            let (active_mem, seq) = {
                let st = self.lock_state_read()?;
                (Arc::clone(&st.active_memtable.mem), st.next_seq)
            };
            let next_seq = seq
                .checked_add(1)
                .ok_or_else(|| StrataError::Internal("sequence number overflow".to_string()))?;

            // WAL append ALWAYS precedes MemTable mutation; on failure latch wal_broken.
            let record = WalRecord {
                seq,
                kind,
                key,
                value,
            };
            ws.wal_is_fresh_empty = false;
            let append_res = match ws.wal_writer.as_mut() {
                Some(wal) => wal.append(&record),
                None => Err(StrataError::Io("WAL writer is closed".to_string())),
            };
            if let Err(err) = append_res {
                let _ = ws.wal_writer.take();
                ws.wal_broken = true;
                return Err(err);
            }

            // Mutate MemTable BEFORE publishing next_seq to readers.
            match record.kind {
                KeyKind::Put => active_mem.put(record.key, record.value, seq),
                KeyKind::Delete => active_mem.delete(record.key, seq),
            }

            // Publish next_seq unconditionally before best-effort rotation so a
            // deferred rotation error (e.g., file_id == u64::MAX) can never cause
            // SequenceNumber reuse on the next write.
            {
                let mut st = self.lock_state_write()?;
                st.next_seq = next_seq;
            }

            let should_freeze = active_mem.approx_bytes() >= self.options.memtable_size_bytes;
            if should_freeze {
                if let Err(err) = self.rotate_wal_and_freeze_locked(&mut ws) {
                    if matches!(err, StrataError::Internal(ref msg) if msg.contains("poisoned")) {
                        return Err(err);
                    }
                    // Write is already durable in the active WAL and visible in
                    // active_mem; defer non-poison rotation errors so the next write
                    // or explicit flush() retries rotation.
                }
            }
            return Ok(());
        }
    }

    /// Rotates the active WAL and freezes `active_memtable` into `immutables`.
    ///
    /// Caller MUST hold `write_lock` (Level 1). Creates the new WAL file strictly
    /// OUTSIDE `state.write()` (M1 advisory #3).
    fn rotate_wal_and_freeze_locked(&self, ws: &mut WriteState) -> Result<()> {
        let (new_wal_id, new_rng_seed) = {
            let mut st = self.lock_state_write()?;
            let id = st.next_file_id;
            st.next_file_id = id
                .checked_add(1)
                .ok_or_else(|| StrataError::Internal("file ID space exhausted".to_string()))?;
            let seed = splitmix64_next(&mut st.rng_state);
            (id, seed)
        };

        let new_wal_path = self.dir.join(wal_file_name(new_wal_id));
        let new_wal = WalWriter::create(&new_wal_path, new_wal_id, self.options.sync_on_write)?;

        let new_active = ManagedMemTable {
            mem: Arc::new(MemTable::new(new_wal_id, new_rng_seed)),
            min_wal_id: new_wal_id,
        };

        match self.lock_state_write() {
            Ok(mut st) => {
                let frozen = std::mem::replace(&mut st.active_memtable, new_active);
                st.immutables.push_front(frozen);
                if let Ok(mut bg) = self.bg_mutex.lock() {
                    bg.immutable_count = st.immutables.len();
                    bg.pending_flush = true;
                    self.bg_cond.notify_one();
                }
            }
            Err(e) => {
                drop(new_wal);
                let _ = fs::remove_file(&new_wal_path);
                let _ = sync_dir(&self.dir);
                return Err(e);
            }
        }

        ws.wal_writer = Some(new_wal);
        ws.wal_is_fresh_empty = true;
        Ok(())
    }

    /// Flushes all currently queued immutable MemTables to L0 SSTables and commits Manifest.
    ///
    /// Caller MUST hold `compaction_lock` (Level 2).
    fn flush_immutables_locked(&self) -> Result<bool> {
        self.flush_immutables_locked_with(&sync_dir)
    }

    fn flush_immutables_locked_with(
        &self,
        post_commit_sync: &dyn Fn(&Path) -> Result<()>,
    ) -> Result<bool> {
        let (to_flush, prev_manifest_id, prev_manifest_next_seq, prev_manifest_min_wal_id) = {
            let st = self.lock_state_read()?;
            if st.immutables.is_empty() {
                return Ok(false);
            }
            // Oldest-first snapshot (immutables stores newest at front).
            let list: Vec<ManagedMemTable> = st.immutables.iter().rev().cloned().collect();
            (
                list,
                st.manifest_id,
                st.manifest_next_seq,
                st.manifest_min_wal_id,
            )
        };

        let mut created_paths: Vec<PathBuf> = Vec::new();
        let mut new_level_files: Vec<LevelFile> = Vec::new();
        let mut flushed_max_seq: Option<SequenceNumber> = None;

        let build_res: Result<()> = (|| {
            for managed in &to_flush {
                if managed.mem.is_empty() {
                    continue;
                }
                let file_id = self.allocate_file_id()?;
                let mut builder = SstBuilder::create(
                    &self.dir,
                    file_id,
                    self.options.block_size_bytes,
                    self.options.bloom_bits_per_key,
                )?;
                created_paths.push(self.dir.join(sst_file_name(file_id)));

                for (k, v) in managed.mem.iter() {
                    builder.add_owned(&k, &v)?;
                }
                let meta = builder.finish()?;
                flushed_max_seq =
                    Some(flushed_max_seq.map_or(meta.max_seq, |m| m.max(meta.max_seq)));

                let reader = Arc::new(SstReader::open(
                    self.dir.join(sst_file_name(file_id)),
                    file_id,
                    0,
                    Some(Arc::clone(&self.cache)),
                )?);
                new_level_files.push(LevelFile { meta, reader });
            }
            Ok(())
        })();

        if let Err(err) = build_res {
            drop(new_level_files);
            remove_files_best_effort(&self.dir, &created_paths);
            return Err(err);
        }

        // Compute new Manifest watermarks strictly from flushed SSTs and remaining MemTables.
        let (mut candidate, new_manifest_next_seq, new_min_wal_id, needs_manifest_commit) = {
            let st = self.lock_state_read()?;
            let remaining_count = st.immutables.len().saturating_sub(to_flush.len());
            let min_unflushed_wal = st
                .immutables
                .iter()
                .take(remaining_count)
                .map(|m| m.min_wal_id)
                .chain(std::iter::once(st.active_memtable.min_wal_id))
                .min()
                .unwrap_or(st.active_memtable.min_wal_id);
            let new_min_wal = st.manifest_min_wal_id.max(min_unflushed_wal);
            let new_next_seq = match flushed_max_seq {
                Some(max_s) => {
                    let cand = max_s.checked_add(1).ok_or_else(|| {
                        StrataError::Internal("flushed sequence number overflow".to_string())
                    })?;
                    prev_manifest_next_seq.max(cand)
                }
                None => prev_manifest_next_seq,
            };

            let mut vs = st.to_version_state(self.options.max_levels)?;
            vs.apply_edit(VersionEdit::SetNextSeq(new_next_seq))?;
            vs.apply_edit(VersionEdit::SetMinWalId(new_min_wal))?;
            for f in &new_level_files {
                vs.apply_edit(VersionEdit::AddFile {
                    level: 0,
                    meta: f.meta.clone(),
                })?;
            }
            let dirty = !new_level_files.is_empty()
                || new_next_seq != prev_manifest_next_seq
                || new_min_wal != prev_manifest_min_wal_id;
            (vs, new_next_seq, new_min_wal, dirty)
        };

        let (new_manifest_id, post_commit_err) = if needs_manifest_commit {
            let reserved_id = match self.reserve_manifest_id() {
                Ok(id) => id,
                Err(err) => {
                    drop(new_level_files);
                    remove_files_best_effort(&self.dir, &created_paths);
                    return Err(err);
                }
            };
            candidate.next_file_id = reserved_id;
            match Manifest::commit_snapshot_with_sync(
                &self.dir,
                &mut candidate,
                Some(prev_manifest_id),
                post_commit_sync,
            ) {
                Ok(id) => (id, None),
                Err(ManifestCommitError::PreCommit(err)) => {
                    drop(new_level_files);
                    remove_files_best_effort(&self.dir, &created_paths);
                    return Err(err);
                }
                Err(ManifestCommitError::PostCommitSync {
                    manifest_id,
                    next_file_id,
                    error,
                }) => {
                    // CURRENT rename already succeeded: keep created_paths, install
                    // new in-memory state, skip obsolete WAL removal, and latch fatal error.
                    candidate.next_file_id = next_file_id;
                    (manifest_id, Some(error))
                }
            }
        } else {
            (prev_manifest_id, None)
        };

        let did_write_sst = !new_level_files.is_empty();
        if let Some(ref err) = post_commit_err {
            // Latch fatal error strictly BEFORE acquiring state.write()/bg_mutex,
            // setting bg.stop = true, or notifying stall_cond/bg_cond (M3-3).
            self.record_fatal_error(err);
        }
        {
            let mut st = self.lock_state_write()?;
            for _ in 0..to_flush.len() {
                st.immutables.pop_back();
            }
            st.levels[0].extend(new_level_files);
            sort_l0_files(&mut st.levels[0]);
            #[cfg(debug_assertions)]
            debug_assert_levels_sorted(&st.levels);
            st.manifest_id = new_manifest_id;
            st.manifest_next_seq = new_manifest_next_seq;
            st.manifest_min_wal_id = new_min_wal_id;
            st.next_file_id = st.next_file_id.max(candidate.next_file_id);
            if did_write_sst {
                st.flushes_completed = st.flushes_completed.saturating_add(1);
            }
            let should_compact = post_commit_err.is_none() && st.needs_compaction(&self.options);

            // Level 3 -> Level 4: never miss stall_cond or bg_cond wakeup.
            if let Ok(mut bg) = self.bg_mutex.lock() {
                bg.immutable_count = st.immutables.len();
                bg.pending_flush = !st.immutables.is_empty();
                if post_commit_err.is_some() {
                    bg.stop = true;
                    self.bg_cond.notify_all();
                } else if should_compact {
                    bg.pending_compaction = true;
                    self.bg_cond.notify_one();
                }
                self.stall_cond.notify_all();
            }
        }

        if let Some(err) = post_commit_err {
            return Err(err);
        }

        // Delete WAL segments strictly older than new_min_wal_id after durable Manifest commit.
        remove_obsolete_wals(&self.dir, new_min_wal_id);
        Ok(did_write_sst)
    }

    /// Executes one compaction task, commits Manifest atomically, swaps readers,
    /// invalidates block cache, drops retired readers, and deletes obsolete SSTs.
    ///
    /// Caller MUST hold `compaction_lock` (Level 2).
    fn run_compaction_task_locked(&self, task: &CompactionTask) -> Result<()> {
        self.run_compaction_task_locked_with(task, &sync_dir)
    }

    fn run_compaction_task_locked_with(
        &self,
        task: &CompactionTask,
        post_commit_sync: &dyn Fn(&Path) -> Result<()>,
    ) -> Result<()> {
        let (input_readers, output_readers, deeper_levels, prev_manifest_id) = {
            let st = self.lock_state_read()?;
            let in_readers = find_readers(&st.levels[task.input_level], &task.input_files)?;
            let out_readers = find_readers(&st.levels[task.output_level], &task.output_files)?;
            let deeper_start = task.output_level.saturating_add(1);
            let deeper: Vec<Vec<SstMeta>> = if deeper_start < st.levels.len() {
                st.levels[deeper_start..]
                    .iter()
                    .map(|lvl| lvl.iter().map(|f| f.meta.clone()).collect())
                    .collect()
            } else {
                Vec::new()
            };
            (in_readers, out_readers, deeper, st.manifest_id)
        };

        let output = execute_compaction(
            &self.dir,
            task,
            input_readers,
            output_readers,
            &deeper_levels,
            &self.options,
            || self.allocate_file_id(),
        )?;

        let created_paths: Vec<PathBuf> = if output.is_trivial_move {
            Vec::new()
        } else {
            output
                .new_ssts
                .iter()
                .map(|m| self.dir.join(sst_file_name(m.file_id)))
                .collect()
        };

        // Open new readers (reopen on trivial move so reader.level() matches output_level).
        let out_level_u32 = u32::try_from(output.output_level)
            .map_err(|_| StrataError::Internal("output level exceeds u32::MAX".to_string()))?;
        let mut new_level_files: Vec<LevelFile> = Vec::with_capacity(output.new_ssts.len());
        let open_res: Result<()> = (|| {
            for meta in &output.new_ssts {
                let reader = Arc::new(SstReader::open(
                    self.dir.join(sst_file_name(meta.file_id)),
                    meta.file_id,
                    out_level_u32,
                    Some(Arc::clone(&self.cache)),
                )?);
                new_level_files.push(LevelFile {
                    meta: meta.clone(),
                    reader,
                });
            }
            Ok(())
        })();
        if let Err(err) = open_res {
            drop(new_level_files);
            remove_files_best_effort(&self.dir, &created_paths);
            return Err(err);
        }

        // Build and atomically commit Manifest snapshot (preserving next_seq & min_wal_id).
        let mut candidate = {
            let st = self.lock_state_read()?;
            let mut vs = st.to_version_state(self.options.max_levels)?;
            for edit in output.into_version_edits()? {
                vs.apply_edit(edit)?;
            }
            vs
        };
        let reserved_id = match self.reserve_manifest_id() {
            Ok(id) => id,
            Err(err) => {
                drop(new_level_files);
                remove_files_best_effort(&self.dir, &created_paths);
                return Err(err);
            }
        };
        candidate.next_file_id = reserved_id;

        let (new_manifest_id, post_commit_err) = match Manifest::commit_snapshot_with_sync(
            &self.dir,
            &mut candidate,
            Some(prev_manifest_id),
            post_commit_sync,
        ) {
            Ok(id) => (id, None),
            Err(ManifestCommitError::PreCommit(err)) => {
                drop(new_level_files);
                remove_files_best_effort(&self.dir, &created_paths);
                return Err(err);
            }
            Err(ManifestCommitError::PostCommitSync {
                manifest_id,
                next_file_id,
                error,
            }) => {
                // CURRENT rename already succeeded: keep both created_paths and retired
                // SSTs intact on disk, install the new in-memory state, and latch fatal error.
                candidate.next_file_id = next_file_id;
                (manifest_id, Some(error))
            }
        };

        // Swap in-memory level vectors and collect retired handles.
        let removed_in: HashSet<u64> = output.removed_input_files.iter().copied().collect();
        let removed_out: HashSet<u64> = output.removed_output_files.iter().copied().collect();
        let mut retired: Vec<LevelFile> = Vec::new();
        {
            let mut st = self.lock_state_write()?;
            extract_matching(
                &mut st.levels[output.input_level],
                &removed_in,
                &mut retired,
            );
            if output.output_level != output.input_level {
                #[cfg(debug_assertions)]
                debug_assert_level_sorted(output.input_level, &st.levels[output.input_level]);
                extract_matching(
                    &mut st.levels[output.output_level],
                    &removed_out,
                    &mut retired,
                );
            }
            st.levels[output.output_level].extend(new_level_files);
            if output.output_level == 0 {
                sort_l0_files(&mut st.levels[0]);
            } else {
                sort_non_l0_files(&mut st.levels[output.output_level]);
            }
            let bottom = st.levels.len() - 1;
            if output.output_level == bottom {
                if st.levels[bottom].len() == 1 && !output.is_trivial_move {
                    st.clean_bottom_sst_id = Some(st.levels[bottom][0].meta.file_id);
                } else {
                    st.clean_bottom_sst_id = None;
                }
            }
            #[cfg(debug_assertions)]
            debug_assert_levels_sorted(&st.levels);
            st.manifest_id = new_manifest_id;
            st.next_file_id = st.next_file_id.max(candidate.next_file_id);
            st.compactions_completed = st.compactions_completed.saturating_add(1);
        }

        if let Some(err) = post_commit_err {
            drop(retired);
            self.latch_fatal_error(&err);
            return Err(err);
        }

        // M2 advisory #6: invalidate cache -> drop retired readers -> unlink obsolete SSTs.
        // Note: a concurrent reader holding a pre-swap SuperVersion Arc<SstReader> may
        // transiently re-insert a retired block into BlockCache after invalidate_file;
        // this is bounded by block_cache_bytes and cannot serve stale reads because
        // file_id is strictly monotonic and never reused.
        if !output.is_trivial_move {
            for r in &retired {
                self.cache.invalidate_file(r.meta.file_id);
            }
            let obsolete_paths: Vec<PathBuf> = retired
                .iter()
                .map(|r| self.dir.join(sst_file_name(r.meta.file_id)))
                .collect();
            drop(retired);
            remove_files_best_effort(&self.dir, &obsolete_paths);
        } else {
            drop(retired);
        }

        Ok(())
    }
}

fn bg_loop(inner: Arc<LsmEngineInner>) {
    loop {
        let do_flush = {
            let Ok(mut bg) = inner.bg_mutex.lock() else {
                break;
            };
            while !bg.stop && !bg.pending_flush && !bg.pending_compaction {
                match inner.bg_cond.wait(bg) {
                    Ok(guard) => bg = guard,
                    Err(_) => return,
                }
            }
            if bg.stop {
                break;
            }
            let flush = bg.pending_flush;
            bg.pending_flush = false;
            bg.pending_compaction = false;
            flush
        };

        let result: Result<()> = (|| {
            let _compact_guard = inner.lock_compaction()?;
            if inner.closed.load(Ordering::Acquire) || inner.bg_failed.load(Ordering::Acquire) {
                return Ok(());
            }
            if do_flush {
                inner.flush_immutables_locked()?;
            }
            loop {
                if inner.closed.load(Ordering::Acquire) || inner.bg_failed.load(Ordering::Acquire) {
                    break;
                }
                let task = {
                    let st = inner.lock_state_read()?;
                    let vs = st.to_version_state(inner.options.max_levels)?;
                    pick_compaction(&vs, &inner.options)
                };
                let Some(task) = task else {
                    break;
                };
                inner.run_compaction_task_locked(&task)?;
            }
            Ok(())
        })();

        if let Err(err) = result {
            inner.latch_fatal_error(&err);
            break;
        }
    }
}

fn sort_l0_files(files: &mut [LevelFile]) {
    files.sort_by(|a, b| {
        b.meta
            .max_seq
            .cmp(&a.meta.max_seq)
            .then_with(|| b.meta.file_id.cmp(&a.meta.file_id))
    });
}

fn sort_non_l0_files(files: &mut [LevelFile]) {
    files.sort_by(|a, b| {
        a.meta
            .min_user_key
            .cmp(&b.meta.min_user_key)
            .then_with(|| a.meta.file_id.cmp(&b.meta.file_id))
    });
}

#[cfg(debug_assertions)]
fn debug_assert_level_sorted(level_idx: usize, files: &[LevelFile]) {
    if level_idx == 0 {
        for w in files.windows(2) {
            debug_assert!(
                (w[0].meta.max_seq, w[0].meta.file_id) > (w[1].meta.max_seq, w[1].meta.file_id),
                "L0 not strictly sorted DESC by (max_seq, file_id): ({}, {}) vs ({}, {})",
                w[0].meta.max_seq,
                w[0].meta.file_id,
                w[1].meta.max_seq,
                w[1].meta.file_id
            );
        }
    } else {
        for w in files.windows(2) {
            debug_assert!(
                w[0].meta.max_user_key < w[1].meta.min_user_key,
                "L{level_idx} not strictly ascending and non-overlapping"
            );
        }
    }
}

#[cfg(debug_assertions)]
fn debug_assert_levels_sorted(levels: &[Vec<LevelFile>]) {
    for (level_idx, files) in levels.iter().enumerate() {
        debug_assert_level_sorted(level_idx, files);
    }
}

fn find_readers(level: &[LevelFile], metas: &[SstMeta]) -> Result<Vec<Arc<SstReader>>> {
    let mut readers = Vec::with_capacity(metas.len());
    for meta in metas {
        let found = level
            .iter()
            .find(|f| f.meta.file_id == meta.file_id)
            .ok_or_else(|| {
                StrataError::Internal(format!(
                    "compaction input SSTable {} not found in current state",
                    meta.file_id
                ))
            })?;
        readers.push(Arc::clone(&found.reader));
    }
    Ok(readers)
}

/// Removes all entries whose `file_id` is in `remove_ids`, appending them to `out`
/// while preserving the exact relative order of all remaining entries in `level`.
fn extract_matching(
    level: &mut Vec<LevelFile>,
    remove_ids: &HashSet<u64>,
    out: &mut Vec<LevelFile>,
) {
    if level.is_empty() || remove_ids.is_empty() {
        return;
    }
    let old = std::mem::take(level);
    level.reserve(old.len().saturating_sub(remove_ids.len()));
    for item in old {
        if remove_ids.contains(&item.meta.file_id) {
            out.push(item);
        } else {
            level.push(item);
        }
    }
}

fn remove_files_best_effort(dir: &Path, paths: &[PathBuf]) {
    let mut removed_any = false;
    for path in paths {
        match fs::remove_file(path) {
            Ok(()) => removed_any = true,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => {}
        }
    }
    if removed_any {
        let _ = sync_dir(dir);
    }
}

fn remove_obsolete_wals(dir: &Path, min_wal_id: u64) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut removed_any = false;
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            continue;
        };
        if let Some(wal_id) = parse_wal_id(name) {
            if wal_id < min_wal_id {
                match fs::remove_file(entry.path()) {
                    Ok(()) => removed_any = true,
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(_) => {}
                }
            }
        }
    }
    if removed_any {
        let _ = sync_dir(dir);
    }
}

fn bounds_are_empty(start: Bound<&[u8]>, end: Bound<&[u8]>) -> bool {
    match (start, end) {
        (Bound::Included(s), Bound::Included(e)) => s > e,
        (Bound::Included(s), Bound::Excluded(e))
        | (Bound::Excluded(s), Bound::Included(e))
        | (Bound::Excluded(s), Bound::Excluded(e)) => s >= e,
        _ => false,
    }
}

fn sst_overlaps_bounds(meta: &SstMeta, start: Bound<&[u8]>, end: Bound<&[u8]>) -> bool {
    let min_k = meta.min_user_key.as_slice();
    let max_k = meta.max_user_key.as_slice();
    match start {
        Bound::Included(s) if max_k < s => return false,
        Bound::Excluded(s) if max_k <= s => return false,
        _ => {}
    }
    match end {
        Bound::Included(e) if min_k > e => return false,
        Bound::Excluded(e) if min_k >= e => return false,
        _ => {}
    }
    true
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    use strata_common::ManualClock;

    use super::*;
    use crate::checksum::splitmix64_next;
    use crate::manifest::CURRENT_FILE_NAME;

    static NEXT_TEST_DIR_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "stratadb-engine-test-{label}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn small_opts(bg: bool) -> LsmOptions {
        LsmOptions {
            memtable_size_bytes: 512,
            max_immutable_memtables: 2,
            block_size_bytes: 128,
            block_cache_bytes: 64 * 1024,
            bloom_bits_per_key: 10,
            l0_compaction_trigger: 3,
            max_levels: 4,
            l1_max_bytes: 1024,
            level_size_multiplier: 2,
            sync_on_write: false,
            enable_background_compaction: bg,
            ..LsmOptions::default()
        }
    }

    #[test]
    fn basic_crud_empty_binary_keys_and_btreemap_parity() -> Result<()> {
        let dir = TempDir::new("crud");
        let engine = LsmEngine::open_with_options(dir.path(), small_opts(false))?;
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();

        // Edge-case keys and empty value vs tombstone.
        let special = vec![
            (b"".to_vec(), b"".to_vec()),
            (b"\x00".to_vec(), b"nul".to_vec()),
            (b"a".to_vec(), b"".to_vec()),
            (b"a\x00".to_vec(), b"a-nul".to_vec()),
            (b"a\xff".to_vec(), b"a-ff".to_vec()),
            (b"\xff\xff".to_vec(), b"max".to_vec()),
        ];
        for (k, v) in special {
            engine.put(k.clone(), v.clone())?;
            model.insert(k, v);
        }
        assert_eq!(engine.get(b"")?, Some(Vec::new()));
        assert_eq!(engine.get(b"a")?, Some(Vec::new()));
        engine.delete(b"a")?;
        model.remove(b"a".as_slice());
        assert_eq!(engine.get(b"a")?, None);
        assert_eq!(engine.get(b"")?, Some(Vec::new()));
        assert_eq!(engine.get(b"a\x00")?, Some(b"a-nul".to_vec()));

        // Deterministic randomized workload across multiple flushes.
        let mut rng = 0xCAFE_BABE_1234_5678u64;
        for _ in 0..250 {
            let r = splitmix64_next(&mut rng);
            let k = format!("k{:03}", r % 40).into_bytes();
            match (r >> 8) % 3 {
                0 => {
                    let v = format!("v{r}").into_bytes();
                    engine.put(k.clone(), v.clone())?;
                    model.insert(k, v);
                }
                1 => {
                    engine.delete(&k)?;
                    model.remove(&k);
                }
                _ => {
                    assert_eq!(engine.get(&k)?, model.get(&k).cloned());
                }
            }
        }

        let expected: Vec<KvPair> = model.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        assert_eq!(engine.scan_all()?, expected);
        assert_eq!(engine.scan(b"k010", b"k020")?, {
            model
                .range(b"k010".to_vec()..b"k020".to_vec())
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<Vec<_>>()
        });
        assert!(engine.scan(b"z", b"a")?.is_empty());
        assert!(engine
            .scan_bounds(Bound::Excluded(b"b"), Bound::Included(b"b"))?
            .is_empty());
        assert_eq!(
            engine.scan_bounds(Bound::Included(b"k010"), Bound::Included(b"k012"))?,
            model
                .range(b"k010".to_vec()..=b"k012".to_vec())
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<Vec<_>>()
        );

        engine.flush()?;
        assert_eq!(engine.scan_all()?, expected);
        engine.compact()?;
        assert_eq!(engine.scan_all()?, expected);
        engine.close()?;
        Ok(())
    }

    #[test]
    fn persistence_reopen_wal_replay_and_sync_on_write() -> Result<()> {
        for sync_on_write in [false, true] {
            let dir = TempDir::new(&format!("persist_{sync_on_write}"));
            let mut opts = small_opts(false);
            opts.sync_on_write = sync_on_write;
            opts.memtable_size_bytes = 64 * 1024; // Keep writes in WAL without auto-flush.

            {
                let engine = LsmEngine::open_with_options(dir.path(), opts.clone())?;
                engine.put(b"flushed".to_vec(), b"one".to_vec())?;
                engine.flush()?;
                engine.put(b"wal_only".to_vec(), b"two".to_vec())?;
                engine.put(b"empty_val".to_vec(), Vec::new())?;
                engine.delete(b"flushed")?;
                // Drop without explicit close() to simulate ungraceful process exit.
            }

            let reopened = LsmEngine::open_with_options(dir.path(), opts)?;
            assert_eq!(reopened.get(b"flushed")?, None);
            assert_eq!(reopened.get(b"wal_only")?, Some(b"two".to_vec()));
            assert_eq!(reopened.get(b"empty_val")?, Some(Vec::new()));
            reopened.close()?;
        }
        Ok(())
    }

    #[test]
    fn torn_wal_tail_recovers_while_mid_log_corruption_fails() -> Result<()> {
        let dir = TempDir::new("wal_recovery");
        let opts = LsmOptions {
            memtable_size_bytes: 64 * 1024,
            enable_background_compaction: false,
            ..LsmOptions::default()
        };
        {
            let engine = LsmEngine::open_with_options(dir.path(), opts.clone())?;
            engine.put(b"good".to_vec(), b"value".to_vec())?;
        }

        // Find active WAL and append 5 truncated bytes (torn header at EOF).
        let wal_path = fs::read_dir(dir.path())?
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|s| s.to_str()) == Some("wal"))
            .expect("wal file exists");
        let mut bytes = fs::read(&wal_path)?;
        bytes.extend_from_slice(&[0x12, 0x34, 0x56, 0x78, 0x9A]);
        fs::write(&wal_path, &bytes)?;

        {
            let engine = LsmEngine::open_with_options(dir.path(), opts.clone())?;
            assert_eq!(engine.get(b"good")?, Some(b"value".to_vec()));
            engine.flush()?;
        }

        // Now corrupt a mid-log byte in a fresh WAL -> must return Corruption.
        let dir2 = TempDir::new("wal_corrupt");
        {
            let engine = LsmEngine::open_with_options(dir2.path(), opts.clone())?;
            engine.put(b"k1".to_vec(), b"v1".to_vec())?;
            engine.put(b"k2".to_vec(), b"v2".to_vec())?;
        }
        let wal_path2 = fs::read_dir(dir2.path())?
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|s| s.to_str()) == Some("wal"))
            .expect("wal file exists");
        let mut bytes2 = fs::read(&wal_path2)?;
        bytes2[10] ^= 0xFF;
        fs::write(&wal_path2, &bytes2)?;
        assert!(matches!(
            LsmEngine::open_with_options(dir2.path(), opts),
            Err(StrataError::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn missing_current_with_existing_db_files_returns_corruption() -> Result<()> {
        let dir = TempDir::new("missing_current");
        let opts = small_opts(false);
        {
            let engine = LsmEngine::open_with_options(dir.path(), opts.clone())?;
            engine.put(b"k".to_vec(), b"v".to_vec())?;
            engine.flush()?;
        }
        fs::remove_file(dir.path().join(CURRENT_FILE_NAME))?;
        assert!(matches!(
            LsmEngine::open_with_options(dir.path(), opts),
            Err(StrataError::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn zombie_key_prevention_and_manual_clock_backward_jump() -> Result<()> {
        let dir = TempDir::new("zombie_clock");
        let clock = Arc::new(ManualClock::new(1000));
        let mut opts = small_opts(false);
        opts.clock = Arc::clone(&clock) as Arc<dyn strata_common::Clock>;

        let engine = LsmEngine::open_with_options(dir.path(), opts)?;
        engine.put(b"victim".to_vec(), b"old-value".to_vec())?;
        engine.flush()?;
        engine.compact()?; // Push "victim" into bottommost level (L3).

        // Move clock backwards dramatically; sequence numbers must stay authoritative.
        clock.set(1);
        engine.delete(b"victim")?;
        engine.flush()?;
        assert_eq!(engine.get(b"victim")?, None);

        // Partial compaction still must not resurrect "victim".
        engine.put(b"filler".to_vec(), b"x".to_vec())?;
        engine.flush()?;
        engine.compact()?;
        assert_eq!(engine.get(b"victim")?, None);
        assert_eq!(engine.get(b"filler")?, Some(b"x".to_vec()));

        // Verify bottommost level is the only non-empty level after compact().
        let st = engine.stats();
        assert_eq!(&st.level_file_counts[..3], &[0, 0, 0]);
        assert!(st.compactions_completed >= 1);
        engine.close()?;
        Ok(())
    }

    #[test]
    fn partial_flush_preserves_concurrent_writes_on_reopen() -> Result<()> {
        let dir = TempDir::new("partial_flush");
        let mut opts = small_opts(false);
        opts.memtable_size_bytes = 256;

        let expected: BTreeMap<Vec<u8>, Vec<u8>> = {
            let engine = LsmEngine::open_with_options(dir.path(), opts.clone())?;
            let mut map = BTreeMap::new();
            for i in 0..20u32 {
                let k = format!("key-{i:03}").into_bytes();
                let v = vec![b'A' + (i as u8 % 26); 64];
                engine.put(k.clone(), v.clone())?;
                map.insert(k, v);
            }
            // Write one more small key that remains in the active MemTable without flush().
            engine.put(b"in_active_wal".to_vec(), b"must_survive".to_vec())?;
            map.insert(b"in_active_wal".to_vec(), b"must_survive".to_vec());
            map
        };

        let reopened = LsmEngine::open_with_options(dir.path(), opts)?;
        for (k, v) in expected {
            assert_eq!(reopened.get(&k)?, Some(v), "missing key {:?}", k);
        }
        reopened.close()?;
        Ok(())
    }

    #[test]
    fn backpressure_with_bg_disabled_and_enabled() -> Result<()> {
        for bg in [false, true] {
            let dir = TempDir::new(&format!("bp_{bg}"));
            let mut opts = small_opts(bg);
            opts.memtable_size_bytes = 128;
            opts.max_immutable_memtables = 1;
            let engine = LsmEngine::open_with_options(dir.path(), opts)?;
            for i in 0..60u32 {
                engine.put(format!("bp-{i:03}").into_bytes(), vec![b'Z'; 48])?;
            }
            assert_eq!(engine.scan_all()?.len(), 60);
            engine.close()?;
        }
        Ok(())
    }

    #[test]
    fn wal_broken_latches_errors_without_mutating_memtable() -> Result<()> {
        let dir = TempDir::new("wal_broken");
        let engine = LsmEngine::open_with_options(dir.path(), small_opts(false))?;
        engine.put(b"ok".to_vec(), b"1".to_vec())?;
        let seq_before = engine.stats().next_seq;

        // Drop the active WAL writer WITHOUT setting wal_broken so put() exercises
        // the real append_res = Err(...) latching path.
        {
            let mut ws = engine.inner.lock_write()?;
            let _ = ws.wal_writer.take();
        }
        assert!(matches!(
            engine.put(b"bad".to_vec(), b"2".to_vec()),
            Err(StrataError::Io(_))
        ));
        {
            let ws = engine.inner.lock_write()?;
            assert!(ws.wal_broken);
        }
        assert_eq!(engine.stats().next_seq, seq_before);
        assert!(matches!(engine.delete(b"ok"), Err(StrataError::Io(_))));
        assert!(matches!(engine.flush(), Err(StrataError::Io(_))));
        assert_eq!(engine.get(b"ok")?, Some(b"1".to_vec()));
        assert_eq!(engine.get(b"bad")?, None);
        engine.close()?;
        Ok(())
    }

    #[test]
    fn concurrent_read_write_scan_flush_compact_stress() -> Result<()> {
        let dir = TempDir::new("concurrent");
        let engine = Arc::new(LsmEngine::open_with_options(dir.path(), small_opts(true))?);

        let mut handles = Vec::new();
        for tid in 0..4u32 {
            let e = Arc::clone(&engine);
            handles.push(thread::spawn(move || -> Result<()> {
                for i in 0..100u32 {
                    let k = format!("t{tid}-k{:02}", i % 25).into_bytes();
                    if i % 5 == 0 {
                        e.delete(&k)?;
                    } else {
                        e.put(k.clone(), format!("v{tid}-{i}").into_bytes())?;
                    }
                    let _ = e.get(&k)?;
                    if i % 15 == 0 {
                        let _ = e.scan(b"t0", b"t9")?;
                    }
                    if i % 40 == 0 {
                        e.flush()?;
                    }
                }
                Ok(())
            }));
        }

        // Dedicated compaction trigger thread.
        let ec = Arc::clone(&engine);
        let compactor = thread::spawn(move || -> Result<()> {
            for _ in 0..3 {
                ec.compact()?;
            }
            Ok(())
        });

        for h in handles {
            h.join().expect("worker thread panicked")?;
        }
        compactor.join().expect("compactor thread panicked")?;

        // Verify scan_all matches individual get() calls with no inconsistencies.
        let all = engine.scan_all()?;
        for (k, v) in &all {
            assert_eq!(engine.get(k)?, Some(v.clone()));
        }
        assert!(engine.stats().flushes_completed >= 1);
        Arc::try_unwrap(engine)
            .unwrap_or_else(|_| panic!("stray Arc reference"))
            .close()?;
        Ok(())
    }

    #[test]
    fn cache_invalidation_and_obsolete_sst_cleanup_on_compaction() -> Result<()> {
        let dir = TempDir::new("cache_inv");
        let engine = LsmEngine::open_with_options(dir.path(), small_opts(false))?;
        for round in 0..4u8 {
            for i in 0..10u8 {
                engine.put(vec![b'a' + i], vec![round; 32])?;
            }
            engine.flush()?;
        }
        // Populate block cache.
        for i in 0..10u8 {
            assert_eq!(engine.get(&[b'a' + i])?, Some(vec![3u8; 32]));
        }
        let before = engine.stats();
        assert!(before.cache_bytes_used > 0);

        engine.compact()?;
        let after = engine.stats();
        assert!(after.cache_bytes_used < before.cache_bytes_used);

        // No unreferenced .sst files may remain on disk.
        let live_count: usize = after.level_file_counts.iter().sum();
        let disk_ssts = fs::read_dir(dir.path())?
            .flatten()
            .filter(|e| e.file_name().to_str().and_then(parse_sst_id).is_some())
            .count();
        assert_eq!(disk_ssts, live_count);
        engine.close()?;
        Ok(())
    }

    #[test]
    fn shutdown_idempotency_and_drop_cleanup() -> Result<()> {
        let dir = TempDir::new("shutdown");
        let engine = LsmEngine::open_with_options(dir.path(), small_opts(true))?;
        engine.put(b"a".to_vec(), b"1".to_vec())?;
        engine.shutdown()?;
        engine.shutdown()?;
        assert!(engine.put(b"b".to_vec(), b"2".to_vec()).is_err());
        drop(engine);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn no_fd_leak_across_repeated_open_write_flush_compact_drop() -> Result<()> {
        fn open_fds_under(dir: &Path) -> usize {
            let prefix = dir.canonicalize().expect("canonicalize temp dir");
            fs::read_dir("/proc/self/fd")
                .expect("read /proc/self/fd")
                .flatten()
                .filter_map(|entry| fs::read_link(entry.path()).ok())
                .filter(|target| target.starts_with(&prefix))
                .count()
        }

        let dir = TempDir::new("fd_leak");
        let opts = small_opts(true);
        assert_eq!(open_fds_under(dir.path()), 0);

        for cycle in 0..10u32 {
            let e = LsmEngine::open_with_options(dir.path(), opts.clone())?;
            for i in 0..15u32 {
                e.put(format!("fd-{cycle}-{i}").into_bytes(), vec![b'x'; 32])?;
            }
            e.flush()?;
            e.compact()?;
            assert!(open_fds_under(dir.path()) >= 1);
            drop(e);
            assert_eq!(
                open_fds_under(dir.path()),
                0,
                "FD leak detected after cycle {cycle}"
            );
        }
        Ok(())
    }

    fn run_one_picked_compaction(engine: &LsmEngine) -> Result<()> {
        let _guard = engine.inner.lock_compaction()?;
        let task = {
            let st = engine.inner.lock_state_read()?;
            let vs = st.to_version_state(engine.inner.options.max_levels)?;
            pick_compaction(&vs, &engine.inner.options).expect("expected compaction task")
        };
        engine.inner.run_compaction_task_locked(&task)
    }

    #[test]
    fn partial_l0_compaction_preserves_newest_first_order_non_adjacent() -> Result<()> {
        let dir = TempDir::new("partial_l0_order");
        let opts = LsmOptions {
            memtable_size_bytes: 64 * 1024,
            l0_compaction_trigger: 5,
            max_levels: 4,
            enable_background_compaction: false,
            ..LsmOptions::default()
        };
        let engine = LsmEngine::open_with_options(dir.path(), opts)?;

        // Flush 5 single-key SSTs: F1(m=m1), F2(x=old), F3(m=m2), F4(x=new), F5(m=m3).
        let flushes = [
            (b"m".as_slice(), b"m1".as_slice()),
            (b"x".as_slice(), b"old".as_slice()),
            (b"m".as_slice(), b"m2".as_slice()),
            (b"x".as_slice(), b"new".as_slice()),
            (b"m".as_slice(), b"m3".as_slice()),
        ];
        for (k, v) in flushes {
            engine.put(k.to_vec(), v.to_vec())?;
            engine.flush()?;
        }

        // Initial L0 order is newest-first: [F5, F4, F3, F2, F1].
        let (f4_id, f2_id) = {
            let st = engine.inner.lock_state_read()?;
            assert_eq!(st.levels[0].len(), 5);
            (st.levels[0][1].meta.file_id, st.levels[0][3].meta.file_id)
        };

        // Transitive overlap from F1 pulls {F5, F3, F1}, leaving non-adjacent [F4, F2].
        run_one_picked_compaction(&engine)?;

        let l0_ids: Vec<u64> = {
            let st = engine.inner.lock_state_read()?;
            st.levels[0].iter().map(|f| f.meta.file_id).collect()
        };
        assert_eq!(l0_ids, vec![f4_id, f2_id]);
        let stats = engine.stats();
        assert_eq!(stats.level_file_counts[0], 2);
        assert_eq!(stats.level_file_counts[1], 1);
        assert_eq!(engine.get(b"x")?, Some(b"new".to_vec()));
        let all = engine.scan_all()?;
        for (k, v) in &all {
            assert_eq!(engine.get(k)?, Some(v.clone()));
        }
        engine.close()?;
        Ok(())
    }

    #[test]
    fn partial_l1_compaction_removing_index_zero_preserves_order_and_get() -> Result<()> {
        let dir = TempDir::new("partial_l1_order");
        let opts = LsmOptions {
            memtable_size_bytes: 64 * 1024,
            block_cache_bytes: 0,
            l0_compaction_trigger: 1,
            l1_max_bytes: 1,
            max_levels: 4,
            enable_background_compaction: false,
            ..LsmOptions::default()
        };
        let engine = LsmEngine::open_with_options(dir.path(), opts)?;

        // Build 3 disjoint L1 SSTs: A(a, b), B(m, n), C(z).
        engine.put(b"a".to_vec(), b"va".to_vec())?;
        engine.put(b"b".to_vec(), b"vb".to_vec())?;
        engine.flush()?;
        run_one_picked_compaction(&engine)?;

        engine.put(b"m".to_vec(), b"vm".to_vec())?;
        engine.put(b"n".to_vec(), b"vn".to_vec())?;
        engine.flush()?;
        run_one_picked_compaction(&engine)?;

        engine.put(b"z".to_vec(), b"vz".to_vec())?;
        engine.flush()?;
        run_one_picked_compaction(&engine)?;

        let (b_id, c_id) = {
            let st = engine.inner.lock_state_read()?;
            assert_eq!(st.levels[1].len(), 3);
            (st.levels[1][1].meta.file_id, st.levels[1][2].meta.file_id)
        };

        // Trivial move removes index 0 (A) from L1 -> remaining must stay [B, C].
        run_one_picked_compaction(&engine)?;

        let l1_ids: Vec<u64> = {
            let st = engine.inner.lock_state_read()?;
            st.levels[1].iter().map(|f| f.meta.file_id).collect()
        };
        assert_eq!(l1_ids, vec![b_id, c_id]);
        assert_eq!(engine.stats().level_file_counts, vec![0, 2, 1, 0]);
        for (k, v) in [
            (b"a".as_slice(), b"va".as_slice()),
            (b"b".as_slice(), b"vb".as_slice()),
            (b"m".as_slice(), b"vm".as_slice()),
            (b"n".as_slice(), b"vn".as_slice()),
            (b"z".as_slice(), b"vz".as_slice()),
        ] {
            assert_eq!(engine.get(k)?, Some(v.to_vec()));
        }
        let all = engine.scan_all()?;
        for (k, v) in &all {
            assert_eq!(engine.get(k)?, Some(v.clone()));
        }
        engine.close()?;
        Ok(())
    }

    #[test]
    fn partial_l2_compaction_prevents_permanent_zombie_key_across_reopen() -> Result<()> {
        let dir = TempDir::new("partial_l2_zombie");
        let opts = LsmOptions {
            memtable_size_bytes: 64 * 1024,
            block_cache_bytes: 0,
            l0_compaction_trigger: 1,
            l1_max_bytes: 1,
            level_size_multiplier: 2,
            max_levels: 5,
            enable_background_compaction: false,
            ..LsmOptions::default()
        };
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone())?;
        let val = vec![b'V'; 128];

        // Build 3 equal-sized L1 SSTs: A(a), B(m), C(z).
        for k in [b"a".as_slice(), b"m".as_slice(), b"z".as_slice()] {
            engine.put(k.to_vec(), val.clone())?;
            engine.flush()?;
            run_one_picked_compaction(&engine)?;
        }

        // 4 steps: L1->L2(A), L1->L2(B), L1->L2(C) (ties stay at L1), then L2->L3(A) (removes index 0).
        for _ in 0..4 {
            run_one_picked_compaction(&engine)?;
        }
        assert_eq!(engine.stats().level_file_counts, vec![0, 0, 2, 1, 0]);

        // Delete "m" and compact L0->L1; overlaps_deeper_level MUST find B(m) in L2.
        engine.delete(b"m")?;
        engine.flush()?;
        run_one_picked_compaction(&engine)?;

        assert_eq!(engine.get(b"m")?, None);
        assert!(!engine.scan_all()?.iter().any(|(k, _)| k == b"m"));
        engine.close()?;

        let reopened = LsmEngine::open_with_options(dir.path(), opts)?;
        assert_eq!(reopened.get(b"m")?, None);
        assert_eq!(reopened.get(b"a")?, Some(val.clone()));
        assert_eq!(reopened.get(b"z")?, Some(val));
        reopened.compact()?;
        assert_eq!(reopened.get(b"m")?, None);
        reopened.close()?;
        Ok(())
    }

    #[test]
    fn flush_post_commit_sync_dir_failure_preserves_sst_wal_manifest_and_latches() -> Result<()> {
        use crate::manifest::manifest_file_name;

        let dir = TempDir::new("flush_post_sync");
        let opts = LsmOptions {
            memtable_size_bytes: 64 * 1024,
            enable_background_compaction: false,
            ..LsmOptions::default()
        };
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone())?;
        engine.put(b"k".to_vec(), b"v".to_vec())?;

        let (prev_manifest_id, old_wal_id) = {
            let st = engine.inner.lock_state_read()?;
            (st.manifest_id, st.active_memtable.min_wal_id)
        };
        {
            let mut ws = engine.inner.lock_write()?;
            engine.inner.rotate_wal_and_freeze_locked(&mut ws)?;
        }

        let flush_res = {
            let _guard = engine.inner.lock_compaction()?;
            engine.inner.flush_immutables_locked_with(&|_| {
                Err(StrataError::Io("injected post-commit sync_dir".to_string()))
            })
        };
        assert!(matches!(flush_res, Err(StrataError::Io(_))));

        let new_sst_id = {
            let st = engine.inner.lock_state_read()?;
            assert_eq!(st.levels[0].len(), 1);
            st.levels[0][0].meta.file_id
        };
        assert!(dir.path().join(sst_file_name(new_sst_id)).exists());
        assert!(dir.path().join(wal_file_name(old_wal_id)).exists());
        assert!(dir
            .path()
            .join(manifest_file_name(prev_manifest_id))
            .exists());
        assert_eq!(engine.get(b"k")?, Some(b"v".to_vec()));
        assert!(engine.put(b"k2".to_vec(), b"v2".to_vec()).is_err());
        assert!(engine.flush().is_err());
        assert!(engine.compact().is_err());
        assert!(engine.close().is_err());

        let reopened = LsmEngine::open_with_options(dir.path(), opts)?;
        assert_eq!(reopened.get(b"k")?, Some(b"v".to_vec()));
        assert_eq!(reopened.get(b"k2")?, None);
        reopened.close()?;
        Ok(())
    }

    #[test]
    fn compaction_post_commit_sync_dir_failure_preserves_new_and_retired_ssts_and_latches(
    ) -> Result<()> {
        use crate::manifest::manifest_file_name;

        let dir = TempDir::new("compact_post_sync");
        let opts = LsmOptions {
            memtable_size_bytes: 64 * 1024,
            l0_compaction_trigger: 2,
            max_levels: 4,
            enable_background_compaction: false,
            ..LsmOptions::default()
        };
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone())?;
        engine.put(b"k1".to_vec(), b"v1".to_vec())?;
        engine.put(b"k2".to_vec(), b"v2".to_vec())?;
        engine.flush()?;
        engine.put(b"k1".to_vec(), b"v1-new".to_vec())?;
        engine.put(b"k3".to_vec(), b"v3".to_vec())?;
        engine.flush()?;

        let (prev_manifest_id, retired_ids, task) = {
            let st = engine.inner.lock_state_read()?;
            let retired: Vec<u64> = st.levels[0].iter().map(|f| f.meta.file_id).collect();
            let vs = st.to_version_state(engine.inner.options.max_levels)?;
            let task = pick_compaction(&vs, &engine.inner.options).expect("L0 task");
            (st.manifest_id, retired, task)
        };
        assert_eq!(retired_ids.len(), 2);

        let compact_res = {
            let _guard = engine.inner.lock_compaction()?;
            engine.inner.run_compaction_task_locked_with(&task, &|_| {
                Err(StrataError::Io("injected post-commit sync_dir".to_string()))
            })
        };
        assert!(matches!(compact_res, Err(StrataError::Io(_))));

        let new_l1_ids: Vec<u64> = {
            let st = engine.inner.lock_state_read()?;
            assert!(st.levels[0].is_empty());
            assert!(!st.levels[1].is_empty());
            st.levels[1].iter().map(|f| f.meta.file_id).collect()
        };
        for id in new_l1_ids {
            assert!(
                dir.path().join(sst_file_name(id)).exists(),
                "new SST {id} must be preserved"
            );
        }
        for id in retired_ids {
            assert!(
                dir.path().join(sst_file_name(id)).exists(),
                "retired SST {id} must be preserved"
            );
        }
        assert!(dir
            .path()
            .join(manifest_file_name(prev_manifest_id))
            .exists());
        assert_eq!(engine.get(b"k1")?, Some(b"v1-new".to_vec()));
        assert_eq!(engine.get(b"k2")?, Some(b"v2".to_vec()));
        assert_eq!(engine.get(b"k3")?, Some(b"v3".to_vec()));
        assert!(engine.put(b"k4".to_vec(), b"v4".to_vec()).is_err());
        assert!(engine.flush().is_err());
        assert!(engine.compact().is_err());
        assert!(engine.close().is_err());

        let reopened = LsmEngine::open_with_options(dir.path(), opts)?;
        assert_eq!(reopened.get(b"k1")?, Some(b"v1-new".to_vec()));
        assert_eq!(reopened.get(b"k2")?, Some(b"v2".to_vec()));
        assert_eq!(reopened.get(b"k3")?, Some(b"v3".to_vec()));
        assert_eq!(reopened.get(b"k4")?, None);
        reopened.close()?;
        Ok(())
    }

    #[test]
    fn bg_loop_aborts_immediately_when_bg_failed_latched_while_waiting_on_compaction_lock(
    ) -> Result<()> {
        use std::time::{Duration, Instant};

        let dir = TempDir::new("m3_2_bg_abort");
        let opts = LsmOptions {
            memtable_size_bytes: 64 * 1024,
            max_immutable_memtables: 4,
            l0_compaction_trigger: 1,
            max_levels: 4,
            enable_background_compaction: true,
            ..LsmOptions::default()
        };
        let engine = LsmEngine::open_with_options(dir.path(), opts)?;

        // Hold compaction_lock so bg_loop wakes, consumes pending_flush, and blocks on it.
        let compact_guard = engine.inner.lock_compaction()?;
        engine.put(b"k1".to_vec(), b"v1".to_vec())?;
        {
            let mut ws = engine.inner.lock_write()?;
            engine.inner.rotate_wal_and_freeze_locked(&mut ws)?;
        }

        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let consumed = {
                let bg = engine.inner.lock_bg()?;
                !bg.pending_flush
            };
            if consumed {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "bg_loop never consumed pending_flush"
            );
            thread::yield_now();
        }

        // Foreground flush hits PostCommitSync while bg_loop waits on compaction_lock.
        let flush_res = engine.inner.flush_immutables_locked_with(&|_| {
            Err(StrataError::Io("injected post-commit".to_string()))
        });
        assert!(matches!(flush_res, Err(StrataError::Io(_))));
        assert!(engine.inner.bg_failed.load(Ordering::Acquire));

        // Queue a second immutable so bg_loop would flush/compact if it ignored bg_failed.
        {
            let mut ws = engine.inner.lock_write()?;
            let mem = Arc::clone(&engine.inner.lock_state_read()?.active_memtable.mem);
            mem.put(b"k2".to_vec(), b"v2".to_vec(), 1);
            engine.inner.lock_state_write()?.next_seq = 2;
            engine.inner.rotate_wal_and_freeze_locked(&mut ws)?;
        }

        let (manifest_before, flushes_before, compactions_before, l0_before) = {
            let st = engine.inner.lock_state_read()?;
            (
                st.manifest_id,
                st.flushes_completed,
                st.compactions_completed,
                st.levels[0].len(),
            )
        };

        drop(compact_guard);

        // Join bg thread cleanly without calling shutdown()'s closed=true first,
        // proving it exited strictly because bg_failed was latched.
        let handle = engine
            .bg_handle
            .lock()
            .expect("bg_handle")
            .take()
            .expect("bg thread present");
        handle.join().expect("bg thread panicked");

        let (manifest_after, flushes_after, compactions_after, l0_after) = {
            let st = engine.inner.lock_state_read()?;
            (
                st.manifest_id,
                st.flushes_completed,
                st.compactions_completed,
                st.levels[0].len(),
            )
        };
        assert_eq!(manifest_after, manifest_before);
        assert_eq!(flushes_after, flushes_before);
        assert_eq!(compactions_after, compactions_before);
        assert_eq!(l0_after, l0_before);
        assert!(engine.close().is_err());
        Ok(())
    }

    #[test]
    fn flush_post_commit_sync_latches_bg_failed_before_waking_stalled_writers() -> Result<()> {
        use std::sync::Barrier;

        for iter in 0..20 {
            let dir = TempDir::new(&format!("m3_3_stall_{iter}"));
            let opts = LsmOptions {
                memtable_size_bytes: 64 * 1024,
                max_immutable_memtables: 1,
                enable_background_compaction: true,
                ..LsmOptions::default()
            };
            let engine = LsmEngine::open_with_options(dir.path(), opts.clone())?;
            let compact_guard = engine.inner.lock_compaction()?;

            engine.put(b"k1".to_vec(), b"v1".to_vec())?;
            {
                let mut ws = engine.inner.lock_write()?;
                engine.inner.rotate_wal_and_freeze_locked(&mut ws)?;
            }

            let inner_obs = Arc::clone(&engine.inner);
            let obs_ready = Arc::new(Barrier::new(2));
            let obs_ready_c = Arc::clone(&obs_ready);
            let observer = thread::spawn(move || {
                let mut bg = inner_obs.lock_bg().expect("bg lock");
                obs_ready_c.wait();
                while !bg.stop && bg.immutable_count >= 1 {
                    bg = inner_obs.stall_cond.wait(bg).expect("stall_cond wait");
                    // The instant stall_cond wakes after PostCommitSync, bg_failed & bg_error
                    // MUST already be visible.
                    if bg.stop {
                        assert!(
                            inner_obs.bg_failed.load(Ordering::Acquire),
                            "observer saw bg.stop=true while bg_failed=false"
                        );
                        assert!(
                            inner_obs.bg_error.lock().expect("bg_error").is_some(),
                            "observer saw bg.stop=true with empty bg_error"
                        );
                    }
                }
            });
            obs_ready.wait();

            let inner_writer = Arc::clone(&engine.inner);
            let writer = thread::spawn(move || {
                inner_writer.write_mutation(KeyKind::Put, b"late".to_vec(), b"v".to_vec())
            });

            // Wait briefly until both observer and writer are parked on stall_cond.
            thread::sleep(std::time::Duration::from_millis(10));

            let flush_res = engine.inner.flush_immutables_locked_with(&|_| {
                Err(StrataError::Io("injected post-commit".to_string()))
            });
            assert!(matches!(flush_res, Err(StrataError::Io(_))));
            drop(compact_guard);

            observer.join().expect("observer panicked");
            let writer_res = writer.join().expect("writer panicked");
            assert!(
                matches!(writer_res, Err(StrataError::Io(_))),
                "woken writer must fail on PostCommitSync, got {writer_res:?}"
            );
            assert_eq!(engine.get(b"late")?, None);
            assert!(matches!(engine.close(), Err(StrataError::Io(_))));

            let reopened = LsmEngine::open_with_options(dir.path(), opts)?;
            assert_eq!(reopened.get(b"k1")?, Some(b"v1".to_vec()));
            assert_eq!(reopened.get(b"late")?, None);
            reopened.close()?;
        }
        Ok(())
    }

    #[test]
    fn sequence_number_near_u64_max_boundary() -> Result<()> {
        let dir = TempDir::new("seq_u64_max");
        let opts = LsmOptions {
            memtable_size_bytes: 64 * 1024,
            enable_background_compaction: false,
            ..LsmOptions::default()
        };

        // Seed Manifest with next_seq = u64::MAX - 2.
        let mut initial = VersionState::new(opts.max_levels)?;
        initial.next_file_id = 1;
        initial.next_seq = u64::MAX - 2;
        initial.min_wal_id = 0;
        Manifest::commit_snapshot(dir.path(), &mut initial, None)
            .map_err(ManifestCommitError::into_error)?;

        let engine = LsmEngine::open_with_options(dir.path(), opts.clone())?;
        assert_eq!(engine.stats().next_seq, u64::MAX - 2);

        engine.put(b"a".to_vec(), b"1".to_vec())?;
        assert_eq!(engine.stats().next_seq, u64::MAX - 1);
        engine.put(b"b".to_vec(), b"2".to_vec())?;
        assert_eq!(engine.stats().next_seq, u64::MAX);

        let err = engine
            .put(b"c".to_vec(), b"3".to_vec())
            .expect_err("3rd write must overflow seq");
        assert!(
            matches!(err, StrataError::Internal(ref msg) if msg.contains("sequence number overflow")),
            "unexpected overflow error: {err:?}"
        );
        assert_eq!(engine.stats().next_seq, u64::MAX);
        assert_eq!(engine.get(b"a")?, Some(b"1".to_vec()));
        assert_eq!(engine.get(b"b")?, Some(b"2".to_vec()));
        assert_eq!(engine.get(b"c")?, None);
        engine.close()?;

        let reopened = LsmEngine::open_with_options(dir.path(), opts)?;
        assert_eq!(reopened.stats().next_seq, u64::MAX);
        assert_eq!(reopened.get(b"a")?, Some(b"1".to_vec()));
        assert_eq!(reopened.get(b"b")?, Some(b"2".to_vec()));
        assert_eq!(reopened.get(b"c")?, None);
        assert!(matches!(
            reopened.put(b"c".to_vec(), b"3".to_vec()),
            Err(StrataError::Internal(ref msg)) if msg.contains("sequence number overflow")
        ));
        reopened.close()?;
        Ok(())
    }
}
