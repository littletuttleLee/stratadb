use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use strata_common::{Result, StrataError};

use crate::key::KeyKind;
use crate::manifest::{VersionEdit, VersionState};
use crate::merge_iter::{from_sst, MergeSource, MergingIterator};
use crate::options::LsmOptions;
use crate::sstable::{sst_file_name, SstBuilder, SstMeta, SstReader};
use crate::wal::sync_dir;

/// Closed-interval overlap check: `[a_min, a_max] ∩ [b_min, b_max] != ∅`.
#[inline]
pub fn key_ranges_overlap(a_min: &[u8], a_max: &[u8], b_min: &[u8], b_max: &[u8]) -> bool {
    a_min <= b_max && b_min <= a_max
}

/// Target byte budget for `level`.
///
/// L0 has no byte target (triggered by file count). For `level >= 1`, returns
/// `l1_max_bytes * level_size_multiplier^(level - 1)` using saturating arithmetic.
pub fn level_target_bytes(options: &LsmOptions, level: usize) -> u64 {
    if level == 0 {
        return 0;
    }
    let mut target = options.l1_max_bytes;
    for _ in 1..level {
        target = target.saturating_mul(options.level_size_multiplier);
    }
    target
}

/// A single planned leveled compaction unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionTask {
    pub input_level: usize,
    pub output_level: usize,
    pub input_files: Vec<SstMeta>,
    pub output_files: Vec<SstMeta>,
    pub target_file_size: u64,
    pub is_trivial_move: bool,
}

/// Result produced by executing a [`CompactionTask`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionOutput {
    pub input_level: usize,
    pub output_level: usize,
    pub removed_input_files: Vec<u64>,
    pub removed_output_files: Vec<u64>,
    pub new_ssts: Vec<SstMeta>,
    pub is_trivial_move: bool,
    pub dropped_versions: u64,
    pub dropped_tombstones: u64,
}

impl CompactionOutput {
    /// Converts this compaction outcome into [`VersionEdit`]s.
    ///
    /// Emits all `RemoveFile` edits strictly before any `AddFile` edits so
    /// trivial moves (preserving `file_id`) and overlapping L1+ replacements
    /// apply cleanly to [`VersionState`].
    pub fn into_version_edits(&self) -> Result<Vec<VersionEdit>> {
        let in_lvl = u32::try_from(self.input_level)
            .map_err(|_| StrataError::Internal("input_level exceeds u32::MAX".to_string()))?;
        let out_lvl = u32::try_from(self.output_level)
            .map_err(|_| StrataError::Internal("output_level exceeds u32::MAX".to_string()))?;
        let mut edits = Vec::with_capacity(
            self.removed_input_files.len() + self.removed_output_files.len() + self.new_ssts.len(),
        );
        for &file_id in &self.removed_input_files {
            edits.push(VersionEdit::RemoveFile {
                level: in_lvl,
                file_id,
            });
        }
        for &file_id in &self.removed_output_files {
            edits.push(VersionEdit::RemoveFile {
                level: out_lvl,
                file_id,
            });
        }
        for meta in &self.new_ssts {
            edits.push(VersionEdit::AddFile {
                level: out_lvl,
                meta: meta.clone(),
            });
        }
        Ok(edits)
    }
}

/// Picks the next automatic leveled compaction task, if any level exceeds its trigger.
pub fn pick_compaction(state: &VersionState, options: &LsmOptions) -> Option<CompactionTask> {
    let max_levels = state.levels.len();
    if max_levels < 2 {
        return None;
    }
    let target_file_size = options.memtable_size_bytes as u64;

    // 1. L0 -> L1 trigger (file count).
    let l0 = &state.levels[0];
    if l0.len() >= options.l0_compaction_trigger {
        let oldest = l0.iter().min_by_key(|m| m.file_id)?;
        let input_files = expand_l0_overlapping(l0, oldest);
        let output_files = collect_overlapping(&state.levels[1], &input_files);
        return Some(CompactionTask {
            input_level: 0,
            output_level: 1,
            input_files,
            output_files,
            target_file_size,
            is_trivial_move: false,
        });
    }

    // 2. Li -> Li+1 trigger (highest overflow ratio bytes / target).
    let bottom = max_levels - 1;
    let mut best: Option<(usize, u64, u64)> = None; // (level, bytes, target)
    for level in 1..bottom {
        let bytes = state.level_bytes(level);
        let target = level_target_bytes(options, level);
        if bytes <= target || state.levels[level].is_empty() {
            continue;
        }
        let is_better = match best {
            None => true,
            Some((_, best_bytes, best_target)) => {
                // Compare bytes/target > best_bytes/best_target without float rounding or overflow.
                (bytes as u128) * (best_target as u128) > (best_bytes as u128) * (target as u128)
            }
        };
        if is_better {
            best = Some((level, bytes, target));
        }
    }

    let (input_level, _, _) = best?;
    let output_level = input_level + 1;
    let picked = state.levels[input_level].iter().min_by_key(|m| m.file_id)?;
    let input_files = vec![picked.clone()];
    let output_files = collect_overlapping(&state.levels[output_level], &input_files);
    let is_trivial_move = output_files.is_empty() && output_level < bottom;

    Some(CompactionTask {
        input_level,
        output_level,
        input_files,
        output_files,
        target_file_size,
        is_trivial_move,
    })
}

/// Plans one step of manual full compaction by draining the shallowest non-empty
/// level above the bottommost level into the level below it.
pub fn pick_full_compaction_step(
    state: &VersionState,
    options: &LsmOptions,
) -> Option<CompactionTask> {
    let max_levels = state.levels.len();
    if max_levels < 2 {
        return None;
    }
    let bottom = max_levels - 1;
    let target_file_size = options.memtable_size_bytes as u64;

    for level in 0..bottom {
        if state.levels[level].is_empty() {
            continue;
        }
        let mut input_files = state.levels[level].clone();
        if level == 0 {
            // Newest-first ordering for L0 tie-breaking.
            input_files.sort_by(|a, b| {
                b.max_seq
                    .cmp(&a.max_seq)
                    .then_with(|| b.file_id.cmp(&a.file_id))
            });
        } else {
            input_files.sort_by(|a, b| {
                a.min_user_key
                    .cmp(&b.min_user_key)
                    .then_with(|| a.file_id.cmp(&b.file_id))
            });
        }
        let output_files = collect_overlapping(&state.levels[level + 1], &input_files);
        return Some(CompactionTask {
            input_level: level,
            output_level: level + 1,
            input_files,
            output_files,
            target_file_size,
            is_trivial_move: false,
        });
    }
    None
}

/// Plans a bottommost self-compaction pass so every remaining tombstone in the
/// bottommost level can be garbage-collected (since no deeper levels exist).
pub fn plan_full_compaction_bottom_pass(
    state: &VersionState,
    options: &LsmOptions,
) -> Option<CompactionTask> {
    let max_levels = state.levels.len();
    if max_levels < 2 {
        return None;
    }
    let bottom = max_levels - 1;
    if state.levels[bottom].is_empty() {
        return None;
    }
    let mut input_files = state.levels[bottom].clone();
    input_files.sort_by(|a, b| {
        a.min_user_key
            .cmp(&b.min_user_key)
            .then_with(|| a.file_id.cmp(&b.file_id))
    });
    Some(CompactionTask {
        input_level: bottom,
        output_level: bottom,
        input_files,
        output_files: Vec::new(),
        target_file_size: options.memtable_size_bytes as u64,
        is_trivial_move: false,
    })
}

/// Computes the transitive overlap closure across all L0 files seeded by `seed`,
/// returned newest-first (`max_seq DESC, file_id DESC`).
fn expand_l0_overlapping(l0: &[SstMeta], seed: &SstMeta) -> Vec<SstMeta> {
    let mut selected = vec![false; l0.len()];
    let mut range_min = seed.min_user_key.as_slice();
    let mut range_max = seed.max_user_key.as_slice();

    for (idx, meta) in l0.iter().enumerate() {
        if meta.file_id == seed.file_id {
            selected[idx] = true;
            break;
        }
    }

    loop {
        let mut expanded = false;
        for (idx, meta) in l0.iter().enumerate() {
            if selected[idx] {
                continue;
            }
            if key_ranges_overlap(range_min, range_max, &meta.min_user_key, &meta.max_user_key) {
                selected[idx] = true;
                if meta.min_user_key.as_slice() < range_min {
                    range_min = meta.min_user_key.as_slice();
                }
                if meta.max_user_key.as_slice() > range_max {
                    range_max = meta.max_user_key.as_slice();
                }
                expanded = true;
            }
        }
        if !expanded {
            break;
        }
    }

    let mut result: Vec<SstMeta> = l0
        .iter()
        .enumerate()
        .filter(|&(idx, _)| selected[idx])
        .map(|(_, m)| m.clone())
        .collect();
    result.sort_by(|a, b| {
        b.max_seq
            .cmp(&a.max_seq)
            .then_with(|| b.file_id.cmp(&a.file_id))
    });
    result
}

/// Collects all files in `level` (non-overlapping L1+) overlapping the union span
/// of `inputs`, sorted by `(min_user_key ASC, file_id ASC)`.
fn collect_overlapping(level: &[SstMeta], inputs: &[SstMeta]) -> Vec<SstMeta> {
    let Some((first, rest)) = inputs.split_first() else {
        return Vec::new();
    };
    let mut min_k = first.min_user_key.as_slice();
    let mut max_k = first.max_user_key.as_slice();
    for meta in rest {
        if meta.min_user_key.as_slice() < min_k {
            min_k = meta.min_user_key.as_slice();
        }
        if meta.max_user_key.as_slice() > max_k {
            max_k = meta.max_user_key.as_slice();
        }
    }
    let mut out: Vec<SstMeta> = level
        .iter()
        .filter(|m| key_ranges_overlap(min_k, max_k, &m.min_user_key, &m.max_user_key))
        .cloned()
        .collect();
    out.sort_by(|a, b| {
        a.min_user_key
            .cmp(&b.min_user_key)
            .then_with(|| a.file_id.cmp(&b.file_id))
    });
    out
}

/// Returns `true` if ANY SSTable in ANY strictly deeper level (`output_level + 1 .. max_levels`,
/// even across empty intermediate levels) contains `user_key` within its closed key range.
fn overlaps_deeper_level(user_key: &[u8], deeper_levels: &[Vec<SstMeta>]) -> bool {
    for level_files in deeper_levels {
        // L1+ files are non-overlapping and sorted by min_user_key ASC,
        // which implies max_user_key is also strictly ascending.
        let idx = level_files.partition_point(|m| m.max_user_key.as_slice() < user_key);
        if let Some(meta) = level_files.get(idx) {
            if meta.min_user_key.as_slice() <= user_key {
                return true;
            }
        }
    }
    false
}

/// Executes a [`CompactionTask`] into new SSTable files (or zero-I/O trivial move).
///
/// - Collapses older duplicate versions of every `user_key`.
/// - Drops `KeyKind::Delete` tombstones **if and only if** no SSTable in any strictly
///   deeper level (`deeper_levels`) overlaps `user_key`.
/// - Always preserves empty-value `KeyKind::Put(k, b"")`.
/// - Never creates empty 0-entry SSTables.
/// - On any error, unlinks every newly created `.sst` file best-effort.
pub fn execute_compaction<F>(
    dir: &Path,
    task: &CompactionTask,
    input_readers: Vec<Arc<SstReader>>,
    output_readers: Vec<Arc<SstReader>>,
    deeper_levels: &[Vec<SstMeta>],
    options: &LsmOptions,
    mut next_file_id: F,
) -> Result<CompactionOutput>
where
    F: FnMut() -> Result<u64>,
{
    if task.input_level > task.output_level
        || task.output_level >= options.max_levels
        || u32::try_from(task.input_level).is_err()
        || u32::try_from(task.output_level).is_err()
    {
        return Err(StrataError::Internal(format!(
            "invalid compaction level transition: {} -> {} (max_levels = {})",
            task.input_level, task.output_level, options.max_levels
        )));
    }
    let removed_input_files: Vec<u64> = task.input_files.iter().map(|m| m.file_id).collect();
    let removed_output_files: Vec<u64> = task.output_files.iter().map(|m| m.file_id).collect();

    // Fast path: trivial move (zero disk I/O; does not require opened readers).
    if task.is_trivial_move {
        if task.input_level == 0
            || task.output_level <= task.input_level
            || task.input_files.len() != 1
            || !task.output_files.is_empty()
        {
            return Err(StrataError::Internal(
                "invalid trivial move compaction task".to_string(),
            ));
        }
        return Ok(CompactionOutput {
            input_level: task.input_level,
            output_level: task.output_level,
            removed_input_files,
            removed_output_files,
            new_ssts: vec![task.input_files[0].clone()],
            is_trivial_move: true,
            dropped_versions: 0,
            dropped_tombstones: 0,
        });
    }

    if task.input_level == task.output_level && !task.output_files.is_empty() {
        return Err(StrataError::Internal(
            "same-level compaction must have empty output_files".to_string(),
        ));
    }
    if task.input_files.len() != input_readers.len() {
        return Err(StrataError::Internal(
            "compaction input_readers length mismatch".to_string(),
        ));
    }
    if task.output_files.len() != output_readers.len() {
        return Err(StrataError::Internal(
            "compaction output_readers length mismatch".to_string(),
        ));
    }
    for level_files in deeper_levels {
        debug_assert!(
            level_files.iter().all(|m| m.min_user_key <= m.max_user_key)
                && level_files
                    .windows(2)
                    .all(|w| w[0].max_user_key < w[1].min_user_key),
            "deeper_levels slice must be strictly ascending and non-overlapping"
        );
    }

    // Order sources: input_readers first (newest-first for L0), then output_readers.
    let mut sources: Vec<MergeSource> =
        Vec::with_capacity(input_readers.len() + output_readers.len());
    for reader in input_readers {
        sources.push(from_sst(reader));
    }
    for reader in output_readers {
        sources.push(from_sst(reader));
    }

    let mut created_paths: Vec<PathBuf> = Vec::new();
    let mut current_builder: Option<SstBuilder> = None;
    let mut current_estimated_bytes: u64 = 0;
    let mut new_ssts: Vec<SstMeta> = Vec::new();
    let mut dropped_versions: u64 = 0;
    let mut dropped_tombstones: u64 = 0;

    let run: Result<()> = (|| {
        let merger = MergingIterator::from_sources(sources);
        let mut last_user_key: Option<Vec<u8>> = None;

        for item in merger {
            let (key, value) = item?;

            // Deduplicate: MergingIterator yields (user_key ASC, seq DESC, kind DESC),
            // so the first entry seen for each user_key is strictly the newest version.
            if last_user_key.as_deref() == Some(key.user_key.as_slice()) {
                dropped_versions += 1;
                continue;
            }
            last_user_key = Some(key.user_key.clone());

            // Bottommost-safe tombstone GC across ALL strictly deeper levels.
            if key.kind == KeyKind::Delete && !overlaps_deeper_level(&key.user_key, deeper_levels) {
                dropped_tombstones += 1;
                continue;
            }

            let entry_bytes = (key.encoded_len() as u64)
                .saturating_add(4)
                .saturating_add(value.len() as u64);

            // Split at target_file_size on clean user_key boundaries.
            if current_builder.is_some()
                && task.target_file_size > 0
                && current_estimated_bytes >= task.target_file_size
            {
                let builder = current_builder.take().expect("builder is Some");
                let meta = builder.finish()?;
                new_ssts.push(meta);
                current_estimated_bytes = 0;
            }

            // Lazy builder creation so 0 surviving entries produces 0 SSTable files.
            if current_builder.is_none() {
                let file_id = next_file_id()?;
                let builder = SstBuilder::create(
                    dir,
                    file_id,
                    options.block_size_bytes,
                    options.bloom_bits_per_key,
                )?;
                created_paths.push(dir.join(sst_file_name(file_id)));
                current_builder = Some(builder);
            }

            current_builder
                .as_mut()
                .expect("builder initialized")
                .add_owned(&key, &value)?;
            current_estimated_bytes = current_estimated_bytes.saturating_add(entry_bytes);
        }

        if let Some(builder) = current_builder.take() {
            let meta = builder.finish()?;
            new_ssts.push(meta);
        }
        Ok(())
    })();

    if let Err(err) = run {
        drop(current_builder);
        let mut removed_any = false;
        for path in &created_paths {
            if fs::remove_file(path).is_ok() {
                removed_any = true;
            }
        }
        if removed_any {
            let _ = sync_dir(dir);
        }
        return Err(err);
    }

    Ok(CompactionOutput {
        input_level: task.input_level,
        output_level: task.output_level,
        removed_input_files,
        removed_output_files,
        new_ssts,
        is_trivial_move: false,
        dropped_versions,
        dropped_tombstones,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::key::InternalKey;
    use crate::manifest::VersionEdit;

    static NEXT_TEST_DIR_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "stratadb-compaction-test-{label}-{}-{id}",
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

    fn test_opts() -> LsmOptions {
        LsmOptions {
            memtable_size_bytes: 256,
            block_size_bytes: 64,
            bloom_bits_per_key: 10,
            l0_compaction_trigger: 3,
            max_levels: 4,
            l1_max_bytes: 1000,
            level_size_multiplier: 10,
            enable_background_compaction: false,
            ..LsmOptions::default()
        }
    }

    fn build_sst(
        dir: &Path,
        file_id: u64,
        level: u32,
        entries: &[(InternalKey, Vec<u8>)],
        opts: &LsmOptions,
    ) -> Result<(SstMeta, Arc<SstReader>)> {
        let mut builder =
            SstBuilder::create(dir, file_id, opts.block_size_bytes, opts.bloom_bits_per_key)?;
        for (k, v) in entries {
            builder.add_owned(k, v)?;
        }
        let meta = builder.finish()?;
        let reader = Arc::new(SstReader::open(
            dir.join(sst_file_name(file_id)),
            file_id,
            level,
            None,
        )?);
        Ok((meta, reader))
    }

    fn meta(
        file_id: u64,
        size: u64,
        min_k: &[u8],
        max_k: &[u8],
        min_s: u64,
        max_s: u64,
    ) -> SstMeta {
        SstMeta {
            file_id,
            file_size: size,
            min_user_key: min_k.to_vec(),
            max_user_key: max_k.to_vec(),
            min_seq: min_s,
            max_seq: max_s,
            entry_count: 1,
        }
    }

    #[test]
    fn level_target_bytes_saturates_without_overflow() {
        let mut opts = test_opts();
        opts.l1_max_bytes = u64::MAX / 2;
        opts.level_size_multiplier = 10;
        assert_eq!(level_target_bytes(&opts, 0), 0);
        assert_eq!(level_target_bytes(&opts, 1), u64::MAX / 2);
        assert_eq!(level_target_bytes(&opts, 2), u64::MAX);
        assert_eq!(level_target_bytes(&opts, 10), u64::MAX);
    }

    #[test]
    fn l0_transitive_overlap_closure_and_no_trivial_move() -> Result<()> {
        let opts = test_opts();
        let mut state = VersionState::new(4)?;
        // Chain: file 1 [a, c] overlaps file 3 [c, f] overlaps file 2 [f, k].
        // Disjoint file 4 [x, z] must NOT be pulled in.
        state.apply_edit(VersionEdit::AddFile {
            level: 0,
            meta: meta(1, 100, b"a", b"c", 1, 10),
        })?;
        state.apply_edit(VersionEdit::AddFile {
            level: 0,
            meta: meta(2, 100, b"f", b"k", 11, 20),
        })?;
        state.apply_edit(VersionEdit::AddFile {
            level: 0,
            meta: meta(3, 100, b"c", b"f", 21, 30),
        })?;
        state.apply_edit(VersionEdit::AddFile {
            level: 0,
            meta: meta(4, 100, b"x", b"z", 31, 40),
        })?;

        let task = pick_compaction(&state, &opts).expect("L0 task");
        assert_eq!(task.input_level, 0);
        assert_eq!(task.output_level, 1);
        assert!(!task.is_trivial_move);
        assert!(task.output_files.is_empty());
        // Sorted newest-first: 3 (max_seq=30), 2 (20), 1 (10).
        assert_eq!(
            task.input_files
                .iter()
                .map(|m| m.file_id)
                .collect::<Vec<_>>(),
            vec![3, 2, 1]
        );
        Ok(())
    }

    #[test]
    fn li_ratio_picker_and_trivial_move_rules() -> Result<()> {
        let opts = test_opts();
        let mut state = VersionState::new(4)?;
        // L1 target = 1000, bytes = 1500 (ratio 1.5).
        state.apply_edit(VersionEdit::AddFile {
            level: 1,
            meta: meta(10, 1500, b"a", b"b", 1, 2),
        })?;
        // L2 target = 10000, bytes = 25000 (ratio 2.5) -> wins over L1.
        state.apply_edit(VersionEdit::AddFile {
            level: 2,
            meta: meta(20, 25000, b"a", b"b", 1, 2),
        })?;

        let task = pick_compaction(&state, &opts).expect("L2 task");
        assert_eq!(task.input_level, 2);
        assert_eq!(task.output_level, 3);
        // Bottommost output_level (3 == max_levels - 1) forbids trivial move so tombstones can GC!
        assert!(!task.is_trivial_move);

        // Shrink L2 below target -> L1->L2 with empty L2 overlap allows trivial move.
        state.apply_edit(VersionEdit::RemoveFile {
            level: 2,
            file_id: 20,
        })?;
        state.apply_edit(VersionEdit::AddFile {
            level: 2,
            meta: meta(21, 100, b"x", b"z", 1, 2),
        })?;
        let task2 = pick_compaction(&state, &opts).expect("L1 task");
        assert_eq!(task2.input_level, 1);
        assert_eq!(task2.output_level, 2);
        assert!(task2.is_trivial_move);

        let dir = TempDir::new("trivial");
        let output = execute_compaction(
            dir.path(),
            &task2,
            vec![],
            vec![],
            &state.levels[3..],
            &opts,
            || panic!("trivial move must not allocate file IDs"),
        )?;
        assert!(output.is_trivial_move);
        assert_eq!(output.new_ssts, vec![task2.input_files[0].clone()]);

        // Edits apply cleanly (RemoveFile before AddFile preserves file_id).
        for edit in output.into_version_edits()? {
            state.apply_edit(edit)?;
        }
        assert!(state.levels[1].is_empty());
        assert_eq!(state.levels[2].len(), 2);
        Ok(())
    }

    #[test]
    fn tombstone_not_dropped_when_deeper_level_skips_empty_intermediate_level() -> Result<()> {
        let dir = TempDir::new("tombstone_gc");
        let opts = test_opts();

        // L0 has Delete("k", seq=10), Put("empty_v", b"", seq=11), Delete("only_here", seq=12).
        let (l0_meta, l0_reader) = build_sst(
            dir.path(),
            1,
            0,
            &[
                (InternalKey::put(b"empty_v".to_vec(), 11), Vec::new()),
                (InternalKey::delete(b"k".to_vec(), 10), Vec::new()),
                (InternalKey::delete(b"only_here".to_vec(), 12), Vec::new()),
            ],
            &opts,
        )?;
        // L1 and L2 are EMPTY; L3 contains Put("k", "alive", seq=1).
        let (l3_meta, _) = build_sst(
            dir.path(),
            2,
            3,
            &[(InternalKey::put(b"k".to_vec(), 1), b"alive".to_vec())],
            &opts,
        )?;

        let task = CompactionTask {
            input_level: 0,
            output_level: 1,
            input_files: vec![l0_meta],
            output_files: vec![],
            target_file_size: 4096,
            is_trivial_move: false,
        };
        let deeper_levels = vec![Vec::new(), vec![l3_meta]]; // L2 empty, L3 has "k"

        let mut next_id = 10u64;
        let output = execute_compaction(
            dir.path(),
            &task,
            vec![l0_reader],
            vec![],
            &deeper_levels,
            &opts,
            || {
                let id = next_id;
                next_id += 1;
                Ok(id)
            },
        )?;

        // "only_here" tombstone MUST be dropped; "k" tombstone MUST survive; "empty_v" Put MUST survive.
        assert_eq!(output.dropped_tombstones, 1);
        assert_eq!(output.dropped_versions, 0);
        assert_eq!(output.new_ssts.len(), 1);

        let out_reader = Arc::new(SstReader::open(
            dir.path().join(sst_file_name(output.new_ssts[0].file_id)),
            output.new_ssts[0].file_id,
            1,
            None,
        )?);
        let items: Vec<_> = out_reader.iter().collect::<Result<_>>()?;
        assert_eq!(
            items,
            vec![
                (InternalKey::put(b"empty_v".to_vec(), 11), Vec::new()),
                (InternalKey::delete(b"k".to_vec(), 10), Vec::new()),
            ]
        );
        Ok(())
    }

    #[test]
    fn empty_output_creates_zero_ssts_and_splits_on_target_size() -> Result<()> {
        let dir = TempDir::new("split_empty");
        let opts = test_opts();

        // Case 1: Only tombstones at bottommost level -> 0 SSTs created.
        let (t_meta, t_reader) = build_sst(
            dir.path(),
            1,
            3,
            &[
                (InternalKey::delete(b"a".to_vec(), 5), Vec::new()),
                (InternalKey::delete(b"a".to_vec(), 4), Vec::new()),
                (InternalKey::delete(b"b".to_vec(), 6), Vec::new()),
            ],
            &opts,
        )?;
        let empty_task = CompactionTask {
            input_level: 3,
            output_level: 3,
            input_files: vec![t_meta],
            output_files: vec![],
            target_file_size: 128,
            is_trivial_move: false,
        };
        let empty_out = execute_compaction(
            dir.path(),
            &empty_task,
            vec![t_reader],
            vec![],
            &[],
            &opts,
            || panic!("must not allocate SST when all entries are dropped"),
        )?;
        assert!(empty_out.new_ssts.is_empty());
        assert_eq!(empty_out.dropped_versions, 1);
        assert_eq!(empty_out.dropped_tombstones, 2);

        // Case 2: Large values force splitting across multiple SSTs.
        let mut entries = Vec::new();
        for i in 0..8u8 {
            entries.push((
                InternalKey::put(format!("k{i:02}").into_bytes(), 10),
                vec![b'V'; 100],
            ));
        }
        let (big_meta, big_reader) = build_sst(dir.path(), 2, 0, &entries, &opts)?;
        let split_task = CompactionTask {
            input_level: 0,
            output_level: 1,
            input_files: vec![big_meta],
            output_files: vec![],
            target_file_size: 200,
            is_trivial_move: false,
        };
        let mut next_id = 100u64;
        let split_out = execute_compaction(
            dir.path(),
            &split_task,
            vec![big_reader],
            vec![],
            &[],
            &opts,
            || {
                let id = next_id;
                next_id += 1;
                Ok(id)
            },
        )?;
        assert!(split_out.new_ssts.len() >= 4);
        // Verify non-overlapping sorted ranges.
        for pair in split_out.new_ssts.windows(2) {
            assert!(pair[0].max_user_key < pair[1].min_user_key);
        }
        Ok(())
    }

    #[test]
    fn full_compaction_planners_and_rollback_on_error() -> Result<()> {
        let dir = TempDir::new("rollback");
        let opts = test_opts();

        let (m1, r1) = build_sst(
            dir.path(),
            1,
            0,
            &[(InternalKey::put(b"a".to_vec(), 1), b"val".to_vec())],
            &opts,
        )?;
        let (m2, r2) = build_sst(
            dir.path(),
            2,
            0,
            &[(InternalKey::put(b"b".to_vec(), 2), b"val".to_vec())],
            &opts,
        )?;

        let mut state = VersionState::new(4)?;
        state.apply_edit(VersionEdit::AddFile {
            level: 0,
            meta: m1.clone(),
        })?;
        state.apply_edit(VersionEdit::AddFile {
            level: 0,
            meta: m2.clone(),
        })?;

        let step = pick_full_compaction_step(&state, &opts).expect("full step");
        assert_eq!(step.input_level, 0);
        assert_eq!(step.output_level, 1);
        assert!(!step.is_trivial_move);
        assert_eq!(step.input_files.len(), 2);
        assert!(plan_full_compaction_bottom_pass(&state, &opts).is_none());

        // Trigger error on second SST allocation -> first created SST (file_id 50) must be rolled back.
        let split_task = CompactionTask {
            input_level: 0,
            output_level: 1,
            input_files: vec![m1, m2],
            output_files: vec![],
            target_file_size: 1,
            is_trivial_move: false,
        };
        let mut calls = 0u64;
        let err = execute_compaction(
            dir.path(),
            &split_task,
            vec![r2, r1],
            vec![],
            &[],
            &opts,
            || {
                calls += 1;
                if calls == 1 {
                    Ok(50)
                } else {
                    Err(StrataError::Internal("injected alloc error".to_string()))
                }
            },
        );
        assert!(err.is_err());
        assert!(!dir.path().join(sst_file_name(50)).exists());
        Ok(())
    }

    #[test]
    fn execute_compaction_rejects_invalid_level_transitions_and_shapes() -> Result<()> {
        let dir = TempDir::new("invalid_tasks");
        let opts = test_opts(); // max_levels = 4
        let sample = meta(1, 100, b"a", b"b", 1, 2);
        let sample_out = meta(2, 100, b"c", b"d", 1, 2);

        let invalid_tasks = [
            // input_level > output_level (upward compaction).
            CompactionTask {
                input_level: 2,
                output_level: 1,
                input_files: vec![sample.clone()],
                output_files: vec![],
                target_file_size: 1024,
                is_trivial_move: false,
            },
            // output_level >= max_levels.
            CompactionTask {
                input_level: 3,
                output_level: 4,
                input_files: vec![sample.clone()],
                output_files: vec![],
                target_file_size: 1024,
                is_trivial_move: false,
            },
            // is_trivial_move with output_level <= input_level.
            CompactionTask {
                input_level: 1,
                output_level: 1,
                input_files: vec![sample.clone()],
                output_files: vec![],
                target_file_size: 1024,
                is_trivial_move: true,
            },
            // input_level == output_level with non-empty output_files.
            CompactionTask {
                input_level: 3,
                output_level: 3,
                input_files: vec![sample],
                output_files: vec![sample_out],
                target_file_size: 1024,
                is_trivial_move: false,
            },
        ];

        for (idx, task) in invalid_tasks.iter().enumerate() {
            let res = execute_compaction(dir.path(), task, vec![], vec![], &[], &opts, || {
                panic!("invalid task {idx} must not allocate file IDs")
            });
            assert!(
                matches!(res, Err(StrataError::Internal(_))),
                "invalid task {idx} should return StrataError::Internal, got {res:?}"
            );
        }

        #[cfg(target_pointer_width = "64")]
        {
            let overflow_out = CompactionOutput {
                input_level: (u32::MAX as usize) + 1,
                output_level: (u32::MAX as usize) + 1,
                removed_input_files: vec![],
                removed_output_files: vec![],
                new_ssts: vec![],
                is_trivial_move: false,
                dropped_versions: 0,
                dropped_tombstones: 0,
            };
            assert!(matches!(
                overflow_out.into_version_edits(),
                Err(StrataError::Internal(_))
            ));
        }
        Ok(())
    }
}
