#![forbid(unsafe_code)]

//! Opaque-box E2E stress, resource hygiene, FD-leak, and differential
//! model-checking tests for `strata-storage`.
//!
//! Covers all 20 specs assigned to `e2e_storage_stress.rs` in `TEST_INFRA.md`:
//! - Tier 1 (8): `T1-F12-01..05`, `T1-F13-01..03`
//! - Tier 2 (8): `T2-F12-01..05`, `T2-F13-01..03`
//! - Tier 4 (4): `T4-01`, `T4-02`, `T4-04` (CI + Valgrind + `#[ignore]` soak),
//!   `T4-06` (CI + `#[ignore]` soak)
//!
//! Uses only public `strata_common` / `strata_storage` APIs and pure-`std`
//! helpers in `common/mod.rs`. Zero internal modules imported.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::ops::Bound;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use strata_common::{ManualClock, StorageEngine};
use strata_storage::{LsmEngine, LsmOptions};

use common::{
    assert_engine_matches_map, fast_opts, find_files_with_ext, oracle_scan_bounds, payload,
    total_dir_bytes, total_ext_bytes, SplitMix64, TempDir,
};
#[cfg(target_os = "linux")]
use common::{count_open_fds, count_open_fds_under, global_fd_check_enabled};

// ---------------------------------------------------------------------------
// Shared Helpers for Stress & Model-Checking Tests
// ---------------------------------------------------------------------------

fn make_opts(
    clock: Arc<ManualClock>,
    seed: u64,
    memtable_size_bytes: usize,
    block_size_bytes: usize,
    block_cache_bytes: usize,
    sync_on_write: bool,
    enable_background_compaction: bool,
) -> LsmOptions {
    let mut opts = fast_opts(clock, seed);
    opts.memtable_size_bytes = memtable_size_bytes;
    opts.block_size_bytes = block_size_bytes;
    opts.block_cache_bytes = block_cache_bytes;
    opts.sync_on_write = sync_on_write;
    opts.enable_background_compaction = enable_background_compaction;
    opts
}

fn format_key(idx: usize) -> Vec<u8> {
    format!("k{idx:05}").into_bytes()
}

fn random_bound(rng: &mut SplitMix64, keys: &[Vec<u8>], allow_unbounded: bool) -> Bound<Vec<u8>> {
    let choice = if allow_unbounded {
        rng.gen_range_usize(3)
    } else {
        rng.gen_range_usize(2)
    };
    let key = keys[rng.gen_range_usize(keys.len())].clone();
    match choice {
        0 => Bound::Included(key),
        1 => Bound::Excluded(key),
        _ => Bound::Unbounded,
    }
}

fn check_scan_bounds_against_oracle(
    engine: &LsmEngine,
    map: &BTreeMap<Vec<u8>, Vec<u8>>,
    start: &Bound<Vec<u8>>,
    end: &Bound<Vec<u8>>,
    context: &str,
) {
    let s_ref = start.as_ref().map(|v| v.as_slice());
    let e_ref = end.as_ref().map(|v| v.as_slice());
    let expected = oracle_scan_bounds(map, s_ref, e_ref);
    let actual = engine
        .scan_bounds(s_ref, e_ref)
        .unwrap_or_else(|e| panic!("{context}: scan_bounds({start:?}, {end:?}) failed: {e}"));
    assert_eq!(
        actual, expected,
        "{context}: scan_bounds({start:?}, {end:?}) mismatch vs BTreeMap oracle"
    );
}

fn verify_all_nine_bound_combos(
    engine: &LsmEngine,
    map: &BTreeMap<Vec<u8>, Vec<u8>>,
    probe_a: &[u8],
    probe_b: &[u8],
    context: &str,
) {
    let starts = [
        Bound::Included(probe_a.to_vec()),
        Bound::Excluded(probe_a.to_vec()),
        Bound::Unbounded,
    ];
    let ends = [
        Bound::Included(probe_b.to_vec()),
        Bound::Excluded(probe_b.to_vec()),
        Bound::Unbounded,
    ];
    for s in &starts {
        for e in &ends {
            check_scan_bounds_against_oracle(engine, map, s, e, context);
        }
    }
}

#[derive(Clone)]
struct ModelCheckConfig {
    seed: u64,
    num_ops: usize,
    keyspace: Vec<Vec<u8>>,
    min_val_len: usize,
    max_val_len: usize,
    memtable_size_bytes: usize,
    block_size_bytes: usize,
    block_cache_bytes: usize,
    sync_on_write: bool,
    put_weight: usize,
    overwrite_weight: usize,
    delete_weight: usize,
    get_weight: usize,
    scan_weight: usize,
    flush_weight: usize,
    compact_weight: usize,
    reopen_weight: usize,
    edge_key_bias: bool,
    verify_all_combos_on_scan: bool,
    periodic_full_check_every: usize,
}

impl ModelCheckConfig {
    fn total_weight(&self) -> usize {
        self.put_weight
            + self.overwrite_weight
            + self.delete_weight
            + self.get_weight
            + self.scan_weight
            + self.flush_weight
            + self.compact_weight
            + self.reopen_weight
    }

    fn build_options(&self, clock: Arc<ManualClock>) -> LsmOptions {
        let mut opts = make_opts(
            clock,
            self.seed,
            self.memtable_size_bytes,
            self.block_size_bytes,
            self.block_cache_bytes,
            self.sync_on_write,
            false,
        );
        opts.l1_max_bytes = 32 * 1024;
        opts.level_size_multiplier = 4;
        opts.max_levels = 5;
        opts
    }
}

fn pick_model_key(rng: &mut SplitMix64, cfg: &ModelCheckConfig) -> Vec<u8> {
    if cfg.edge_key_bias && rng.gen_bool(1, 4) {
        match rng.gen_range_usize(5) {
            0 => Vec::new(),
            1 => vec![0x00],
            2 => vec![0xFF],
            3 => vec![0xFF; 8],
            _ => vec![0xFF; 32],
        }
    } else {
        cfg.keyspace[rng.gen_range_usize(cfg.keyspace.len())].clone()
    }
}

fn pick_model_value(rng: &mut SplitMix64, cfg: &ModelCheckConfig, op_index: usize) -> Vec<u8> {
    if cfg.edge_key_bias && rng.gen_bool(1, 4) {
        return Vec::new();
    }
    let len = if cfg.min_val_len == cfg.max_val_len {
        cfg.min_val_len
    } else {
        cfg.min_val_len + rng.gen_range_usize(cfg.max_val_len - cfg.min_val_len + 1)
    };
    payload(cfg.seed ^ (op_index as u64).wrapping_mul(0x9E37), len)
}

fn run_model_check(tag: &str, cfg: &ModelCheckConfig) {
    let dir = TempDir::new(tag);
    let clock = Arc::new(ManualClock::new(1_000));
    let opts = cfg.build_options(Arc::clone(&clock));
    let mut engine = LsmEngine::open_with_options(dir.path(), opts.clone())
        .unwrap_or_else(|e| panic!("seed={} open failed: {e}", cfg.seed));

    let mut oracle: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut rng = SplitMix64::new(cfg.seed);
    let mut prev_seq = engine.stats().next_seq;
    let total_w = cfg.total_weight();
    assert!(total_w > 0);

    // Extra bound probes covering empty, NUL, middle, high-byte, and out-of-range keys.
    let mut bound_keys = cfg.keyspace.clone();
    bound_keys.push(Vec::new());
    bound_keys.push(vec![0x00]);
    bound_keys.push(vec![0xFF, 0xFF]);

    let mut next_combo_idx = 0usize;

    for op_index in 0..cfg.num_ops {
        // Keep clock well below u64::MAX (ManualClock::advance uses unchecked addition).
        if op_index % 16 == 0 {
            clock.advance(7);
        }

        let r = rng.gen_range_usize(total_w);
        let mut acc = 0usize;
        let op_desc: String;

        let is_put = {
            acc += cfg.put_weight;
            r < acc
        };
        let is_overwrite = !is_put && {
            acc += cfg.overwrite_weight;
            r < acc
        };
        let is_delete = !is_put && !is_overwrite && {
            acc += cfg.delete_weight;
            r < acc
        };
        let is_get = !is_put && !is_overwrite && !is_delete && {
            acc += cfg.get_weight;
            r < acc
        };
        let is_scan = !is_put && !is_overwrite && !is_delete && !is_get && {
            acc += cfg.scan_weight;
            r < acc
        };
        let is_flush = !is_put && !is_overwrite && !is_delete && !is_get && !is_scan && {
            acc += cfg.flush_weight;
            r < acc
        };
        let is_compact =
            !is_put && !is_overwrite && !is_delete && !is_get && !is_scan && !is_flush && {
                acc += cfg.compact_weight;
                r < acc
            };

        if is_put {
            let key = pick_model_key(&mut rng, cfg);
            let val = pick_model_value(&mut rng, cfg, op_index);
            op_desc = format!("put(key_len={}, val_len={})", key.len(), val.len());
            engine.put(key.clone(), val.clone()).unwrap_or_else(|e| {
                panic!(
                    "seed={} op_index={op_index} op={op_desc} opts={opts:?} failed: {e}",
                    cfg.seed
                )
            });
            oracle.insert(key, val);
            let cur_seq = engine.stats().next_seq;
            assert!(
                cur_seq > prev_seq,
                "seed={} op_index={op_index} op={op_desc} opts={opts:?}: next_seq did not strictly increase ({prev_seq} -> {cur_seq})",
                cfg.seed
            );
            prev_seq = cur_seq;
        } else if is_overwrite {
            let key = if oracle.is_empty() {
                pick_model_key(&mut rng, cfg)
            } else {
                let target = rng.gen_range_usize(oracle.len());
                oracle.keys().nth(target).unwrap().clone()
            };
            let val = pick_model_value(&mut rng, cfg, op_index);
            op_desc = format!("overwrite(key_len={}, val_len={})", key.len(), val.len());
            engine.put(key.clone(), val.clone()).unwrap_or_else(|e| {
                panic!(
                    "seed={} op_index={op_index} op={op_desc} opts={opts:?} failed: {e}",
                    cfg.seed
                )
            });
            oracle.insert(key, val);
            let cur_seq = engine.stats().next_seq;
            assert!(
                cur_seq > prev_seq,
                "seed={} op_index={op_index} op={op_desc} opts={opts:?}: next_seq did not strictly increase ({prev_seq} -> {cur_seq})",
                cfg.seed
            );
            prev_seq = cur_seq;
        } else if is_delete {
            let key = if !oracle.is_empty() && rng.gen_bool(3, 4) {
                let target = rng.gen_range_usize(oracle.len());
                oracle.keys().nth(target).unwrap().clone()
            } else {
                pick_model_key(&mut rng, cfg)
            };
            op_desc = format!("delete(key_len={})", key.len());
            engine.delete(&key).unwrap_or_else(|e| {
                panic!(
                    "seed={} op_index={op_index} op={op_desc} opts={opts:?} failed: {e}",
                    cfg.seed
                )
            });
            oracle.remove(&key);
            let cur_seq = engine.stats().next_seq;
            assert!(
                cur_seq > prev_seq,
                "seed={} op_index={op_index} op={op_desc} opts={opts:?}: next_seq did not strictly increase ({prev_seq} -> {cur_seq})",
                cfg.seed
            );
            prev_seq = cur_seq;
        } else if is_get {
            let key = if !oracle.is_empty() && rng.gen_bool(1, 2) {
                let target = rng.gen_range_usize(oracle.len());
                oracle.keys().nth(target).unwrap().clone()
            } else {
                pick_model_key(&mut rng, cfg)
            };
            op_desc = format!("get(key_len={})", key.len());
            let actual = engine.get(&key).unwrap_or_else(|e| {
                panic!(
                    "seed={} op_index={op_index} op={op_desc} opts={opts:?} failed: {e}",
                    cfg.seed
                )
            });
            let expected = oracle.get(&key).cloned();
            assert_eq!(
                actual, expected,
                "seed={} op_index={op_index} op={op_desc} opts={opts:?}: get mismatch",
                cfg.seed
            );
            let cur_seq = engine.stats().next_seq;
            assert_eq!(
                cur_seq, prev_seq,
                "seed={} op_index={op_index} op={op_desc} opts={opts:?}: read changed next_seq ({prev_seq} -> {cur_seq})",
                cfg.seed
            );
        } else if is_scan {
            let ctx = format!("seed={} op_index={op_index} opts={opts:?}", cfg.seed);
            if cfg.verify_all_combos_on_scan {
                let k1 = bound_keys[rng.gen_range_usize(bound_keys.len())].clone();
                let k2 = bound_keys[rng.gen_range_usize(bound_keys.len())].clone();
                // Rotate between normal, inverted, and equal bounds so all edge forms execute.
                let (pa, pb) = match next_combo_idx % 3 {
                    0 => {
                        if k1 <= k2 {
                            (k1, k2)
                        } else {
                            (k2, k1)
                        }
                    }
                    1 => {
                        if k1 >= k2 {
                            (k1, k2)
                        } else {
                            (k2, k1)
                        }
                    }
                    _ => (k1.clone(), k1),
                };
                next_combo_idx += 1;
                op_desc = format!("scan_bounds_all9(a_len={}, b_len={})", pa.len(), pb.len());
                verify_all_nine_bound_combos(&engine, &oracle, &pa, &pb, &ctx);
            } else {
                let s = random_bound(&mut rng, &bound_keys, true);
                let e = random_bound(&mut rng, &bound_keys, true);
                op_desc = format!("scan_bounds({s:?}, {e:?})");
                check_scan_bounds_against_oracle(&engine, &oracle, &s, &e, &ctx);
            }
            // Also exercise half-open `StorageEngine::scan` periodically.
            if rng.gen_bool(1, 2) {
                let a = bound_keys[rng.gen_range_usize(bound_keys.len())].clone();
                let b = bound_keys[rng.gen_range_usize(bound_keys.len())].clone();
                let actual = engine.scan(&a, &b).unwrap_or_else(|e| {
                    panic!(
                        "seed={} op_index={op_index} op=scan opts={opts:?} failed: {e}",
                        cfg.seed
                    )
                });
                let expected = oracle_scan_bounds(
                    &oracle,
                    Bound::Included(a.as_slice()),
                    Bound::Excluded(b.as_slice()),
                );
                assert_eq!(
                    actual, expected,
                    "seed={} op_index={op_index} op=scan opts={opts:?}: scan mismatch",
                    cfg.seed
                );
            }
        } else if is_flush {
            op_desc = "flush".to_string();
            engine.flush().unwrap_or_else(|e| {
                panic!(
                    "seed={} op_index={op_index} op={op_desc} opts={opts:?} failed: {e}",
                    cfg.seed
                )
            });
            assert_engine_matches_map(&engine, &oracle);
        } else if is_compact {
            op_desc = "compact".to_string();
            engine.compact().unwrap_or_else(|e| {
                panic!(
                    "seed={} op_index={op_index} op={op_desc} opts={opts:?} failed: {e}",
                    cfg.seed
                )
            });
            assert_engine_matches_map(&engine, &oracle);
        } else {
            // Implicit Drop without explicit flush() — simulates in-process drop/reopen.
            op_desc = "drop_reopen".to_string();
            drop(engine);
            engine = LsmEngine::open_with_options(dir.path(), opts.clone()).unwrap_or_else(|e| {
                panic!(
                    "seed={} op_index={op_index} op={op_desc} opts={opts:?} reopen failed: {e}",
                    cfg.seed
                )
            });
            let cur_seq = engine.stats().next_seq;
            assert!(
                cur_seq >= prev_seq,
                "seed={} op_index={op_index} op={op_desc} opts={opts:?}: next_seq regressed across reopen ({prev_seq} -> {cur_seq})",
                cfg.seed
            );
            prev_seq = cur_seq;
            assert_engine_matches_map(&engine, &oracle);
        }

        let st = engine.stats();
        assert!(
            st.cache_bytes_used <= cfg.block_cache_bytes,
            "seed={} op_index={op_index} op={op_desc} opts={opts:?}: cache_bytes_used {} > budget {}",
            cfg.seed,
            st.cache_bytes_used,
            cfg.block_cache_bytes
        );
        assert!(
            st.next_seq >= prev_seq,
            "seed={} op_index={op_index} op={op_desc} opts={opts:?}: next_seq regressed ({prev_seq} -> {})",
            cfg.seed,
            st.next_seq
        );
        prev_seq = st.next_seq;

        if cfg.periodic_full_check_every > 0 && (op_index + 1) % cfg.periodic_full_check_every == 0
        {
            assert_engine_matches_map(&engine, &oracle);
        }
    }

    assert_engine_matches_map(&engine, &oracle);
    engine.close().expect("final close failed");
}

// ---------------------------------------------------------------------------
// Tier 1: F12 Resource Hygiene & Zero Memory/FD Leaks
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn run_fd_leak_lifecycle(tag: &str, cycles: usize, keys_per_cycle: usize) {
    let dir = TempDir::new(tag);
    let clock = Arc::new(ManualClock::new(0));
    let opts = make_opts(
        Arc::clone(&clock),
        0xF120_0001,
        16 * 1024,
        1024,
        32 * 1024,
        false,
        false,
    );

    // Warm up 1 full cycle to initialize lazy runtime/stdio FDs before baseline.
    {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).unwrap();
        for i in 0..keys_per_cycle {
            let k = format!("warmup_{i:04}");
            let v = payload(i as u64, 64);
            engine.put(k.into_bytes(), v).unwrap();
        }
        engine.flush().unwrap();
        engine.compact().unwrap();
        engine.close().unwrap();
    }
    assert_eq!(
        count_open_fds_under(dir.path()),
        0,
        "{tag}: leaked FD under DB dir after warm-up"
    );

    let baseline = count_open_fds();

    for c in 0..cycles {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone())
            .unwrap_or_else(|e| panic!("{tag}: cycle {c} open failed: {e}"));
        for i in 0..keys_per_cycle {
            let k = format!("c{c:04}_k{i:04}");
            let v = payload((c as u64) * 1000 + i as u64, 64);
            engine.put(k.into_bytes(), v).unwrap();
        }
        if c % 2 == 0 {
            for i in 0..(keys_per_cycle / 4) {
                let k = format!("c{c:04}_k{i:04}");
                engine.delete(k.as_bytes()).unwrap();
            }
        }
        engine.flush().unwrap();
        engine.compact().unwrap();
        engine.close().unwrap();

        assert_eq!(
            count_open_fds_under(dir.path()),
            0,
            "{tag}: leaked FD under DB dir after cycle {c}"
        );
    }

    if global_fd_check_enabled() {
        let after = count_open_fds();
        assert_eq!(
            after, baseline,
            "{tag}: global FD count changed across {cycles} cycles (baseline={baseline}, after={after})"
        );
    }
}

/// T1-F12-01: 30 open -> put(100) -> flush -> compact -> close cycles leak 0 FDs.
#[test]
#[cfg(target_os = "linux")]
fn t1_f12_01_fd_leak_lifecycle() {
    run_fd_leak_lifecycle("t1-f12-01", 30, 100);
}

/// T1-F12-02: `block_cache_bytes: 8192` strictly bounds `cache_bytes_used`.
#[test]
fn t1_f12_02_block_cache_byte_bound() {
    let dir = TempDir::new("t1-f12-02");
    let opts = make_opts(
        Arc::new(ManualClock::new(1)),
        0xF120_0002,
        16 * 1024,
        512,
        8192,
        false,
        false,
    );
    let engine = LsmEngine::open_with_options(dir.path(), opts).unwrap();

    for i in 0..500usize {
        let k = format_key(i);
        let v = payload(i as u64, 256);
        engine.put(k, v).unwrap();
    }
    engine.flush().unwrap();
    assert!(engine.stats().cache_bytes_used <= 8192);

    // Repeated full passes across cold/warm cache.
    for round in 0..3 {
        for i in 0..500usize {
            let k = format_key(i);
            let got = engine.get(&k).unwrap();
            assert_eq!(got, Some(payload(i as u64, 256)));
            if i % 25 == 0 {
                let used = engine.stats().cache_bytes_used;
                assert!(
                    used <= 8192,
                    "round {round} key {i}: cache_bytes_used {used} exceeded 8192"
                );
            }
        }
    }
    assert!(engine.stats().cache_bytes_used <= 8192);
    engine.close().unwrap();
}

/// T1-F12-03: Obsolete SST files are unlinked after compaction and match stats.
#[test]
fn t1_f12_03_obsolete_sst_reclaimed_after_compact() {
    let dir = TempDir::new("t1-f12-03");
    let opts = make_opts(
        Arc::new(ManualClock::new(1)),
        0xF120_0003,
        16 * 1024,
        1024,
        64 * 1024,
        false,
        false,
    );
    let engine = LsmEngine::open_with_options(dir.path(), opts).unwrap();

    let mut oracle = BTreeMap::new();
    for batch in 0..8usize {
        for i in 0..20usize {
            // Overlapping keys across batches so compaction merges them cleanly.
            let key = format_key(i);
            let val = payload((batch * 100 + i) as u64, 128);
            engine.put(key.clone(), val.clone()).unwrap();
            oracle.insert(key, val);
        }
        engine.flush().unwrap();
    }

    let before_sst_count = find_files_with_ext(dir.path(), "sst").len();
    assert_eq!(
        before_sst_count, 8,
        "expected 8 L0 SST files before compaction"
    );

    engine.compact().unwrap();

    let after_sst_files = find_files_with_ext(dir.path(), "sst");
    let stats_total: usize = engine.stats().level_file_counts.iter().sum();
    assert_eq!(
        after_sst_files.len(),
        stats_total,
        "on-disk .sst count must match stats().level_file_counts sum"
    );
    assert!(
        after_sst_files.len() < before_sst_count,
        "expected .sst count to decrease after compaction ({before_sst_count} -> {})",
        after_sst_files.len()
    );
    assert_engine_matches_map(&engine, &oracle);
    engine.close().unwrap();
}

/// T1-F12-04: `immutable_memtables == 0` after `flush()` with background compaction enabled.
#[test]
fn t1_f12_04_immutable_memtables_drained_on_flush() {
    let dir = TempDir::new("t1-f12-04");
    let opts = make_opts(
        Arc::new(ManualClock::new(1)),
        0xF120_0004,
        8192,
        1024,
        64 * 1024,
        false,
        true,
    );
    let engine = LsmEngine::open_with_options(dir.path(), opts).unwrap();

    let mut oracle = BTreeMap::new();
    // Write > 100 KiB to force multiple memtable freezes.
    for i in 0..128usize {
        let key = format_key(i);
        let val = payload(i as u64, 1024);
        engine.put(key.clone(), val.clone()).unwrap();
        oracle.insert(key, val);
    }

    engine.flush().unwrap();
    assert_eq!(
        engine.stats().immutable_memtables,
        0,
        "immutable_memtables must be 0 after flush()"
    );
    engine.close().unwrap();

    let reopened = LsmEngine::open(dir.path()).unwrap();
    assert_engine_matches_map(&reopened, &oracle);
    reopened.close().unwrap();
}

/// T1-F12-05: Obsolete rotated WAL files are reclaimed (`*.wal` count <= 2).
#[test]
fn t1_f12_05_obsolete_wal_files_reclaimed() {
    let dir = TempDir::new("t1-f12-05");
    let opts = make_opts(
        Arc::new(ManualClock::new(1)),
        0xF120_0005,
        4096,
        1024,
        64 * 1024,
        false,
        false,
    );
    let engine = LsmEngine::open_with_options(dir.path(), opts).unwrap();

    let mut oracle = BTreeMap::new();
    for cycle in 0..15usize {
        for i in 0..30usize {
            let key = format_key((cycle * 7 + i) % 80);
            let val = payload((cycle * 100 + i) as u64, 192);
            engine.put(key.clone(), val.clone()).unwrap();
            oracle.insert(key, val);
        }
        engine.flush().unwrap();
        engine.compact().unwrap();
    }
    engine.close().unwrap();

    let wal_files = find_files_with_ext(dir.path(), "wal");
    assert!(
        wal_files.len() <= 2,
        "expected <= 2 .wal files after reclamation, found {}: {wal_files:?}",
        wal_files.len()
    );

    let reopened = LsmEngine::open(dir.path()).unwrap();
    assert_engine_matches_map(&reopened, &oracle);
    reopened.close().unwrap();
}

// ---------------------------------------------------------------------------
// Tier 1: F13 Randomized Differential Model-Checking vs BTreeMap
// ---------------------------------------------------------------------------

/// T1-F13-01: Seed 0x1001, 32 keys, 500 random put/delete/get/scan ops.
#[test]
fn t1_f13_01_model_check_small_keyspace() {
    let cfg = ModelCheckConfig {
        seed: 0x1001,
        num_ops: 500,
        keyspace: (0..32).map(format_key).collect(),
        min_val_len: 1,
        max_val_len: 256,
        memtable_size_bytes: 16 * 1024,
        block_size_bytes: 1024,
        block_cache_bytes: 64 * 1024,
        sync_on_write: false,
        put_weight: 35,
        overwrite_weight: 15,
        delete_weight: 20,
        get_weight: 15,
        scan_weight: 15,
        flush_weight: 0,
        compact_weight: 0,
        reopen_weight: 0,
        edge_key_bias: false,
        verify_all_combos_on_scan: false,
        periodic_full_check_every: 100,
    };
    run_model_check("t1-f13-01", &cfg);
}

/// T1-F13-02: Seed 0x2002, 128 keys, 1,000 random ops with periodic flush & compact.
#[test]
fn t1_f13_02_model_check_with_flush_and_compact() {
    let cfg = ModelCheckConfig {
        seed: 0x2002,
        num_ops: 1_000,
        keyspace: (0..128).map(format_key).collect(),
        min_val_len: 0,
        max_val_len: 384,
        memtable_size_bytes: 8 * 1024,
        block_size_bytes: 1024,
        block_cache_bytes: 32 * 1024,
        sync_on_write: false,
        put_weight: 34,
        overwrite_weight: 14,
        delete_weight: 16,
        get_weight: 16,
        scan_weight: 12,
        flush_weight: 5,
        compact_weight: 3,
        reopen_weight: 0,
        edge_key_bias: false,
        verify_all_combos_on_scan: false,
        periodic_full_check_every: 200,
    };
    run_model_check("t1-f13-02", &cfg);
}

/// T1-F13-03: Seed 0x3003, 800 ops with >= 5 implicit drop(engine) without flush + reopen.
#[test]
fn t1_f13_03_model_check_implicit_drop_reopen() {
    let dir = TempDir::new("t1-f13-03");
    let clock = Arc::new(ManualClock::new(100));
    let opts = make_opts(
        Arc::clone(&clock),
        0x3003,
        12 * 1024,
        1024,
        32 * 1024,
        false,
        false,
    );
    let mut engine = LsmEngine::open_with_options(dir.path(), opts.clone()).unwrap();
    let mut oracle = BTreeMap::new();
    let mut rng = SplitMix64::new(0x3003);
    let keys: Vec<Vec<u8>> = (0..64).map(format_key).collect();

    // Deterministic 5 reopen checkpoints across 800 ops (without explicit flush).
    let reopen_at = [120usize, 260, 410, 560, 710];
    let mut reopens_done = 0usize;

    for op_index in 0..800usize {
        if reopen_at.contains(&op_index) {
            drop(engine);
            engine = LsmEngine::open_with_options(dir.path(), opts.clone()).unwrap();
            assert_engine_matches_map(&engine, &oracle);
            reopens_done += 1;
        }

        let key = keys[rng.gen_range_usize(keys.len())].clone();
        match rng.gen_range_usize(10) {
            0..=4 => {
                let val = payload(0x3003 ^ (op_index as u64), rng.gen_range_usize(256));
                engine.put(key.clone(), val.clone()).unwrap();
                oracle.insert(key, val);
            }
            5..=6 => {
                engine.delete(&key).unwrap();
                oracle.remove(&key);
            }
            7..=8 => {
                assert_eq!(engine.get(&key).unwrap(), oracle.get(&key).cloned());
            }
            _ => {
                let k2 = keys[rng.gen_range_usize(keys.len())].clone();
                let actual = engine.scan(&key, &k2).unwrap();
                let expected = oracle_scan_bounds(
                    &oracle,
                    Bound::Included(key.as_slice()),
                    Bound::Excluded(k2.as_slice()),
                );
                assert_eq!(actual, expected);
            }
        }
    }

    assert_eq!(reopens_done, 5);
    assert_engine_matches_map(&engine, &oracle);
    engine.close().unwrap();
}

// ---------------------------------------------------------------------------
// Tier 2: F12 Resource Hygiene & Leak Boundaries
// ---------------------------------------------------------------------------

/// T2-F12-01: 20 failed `open()` calls on a corrupted DB dir leak 0 FDs.
#[test]
#[cfg(target_os = "linux")]
fn t2_f12_01_fd_leak_failed_open() {
    let dir = TempDir::new("t2-f12-01");
    let clock = Arc::new(ManualClock::new(1));
    let opts = make_opts(
        Arc::clone(&clock),
        0xF120_1001,
        16 * 1024,
        1024,
        16 * 1024,
        false,
        false,
    );

    // Create a valid DB, then corrupt CURRENT so every open fails.
    {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).unwrap();
        engine.put(b"seed".to_vec(), b"value".to_vec()).unwrap();
        engine.flush().unwrap();
        engine.close().unwrap();
    }
    fs::write(dir.path().join("CURRENT"), b"NOT_A_VALID_MANIFEST\n").unwrap();

    // Warm-up failed open before capturing global baseline.
    assert!(LsmEngine::open_with_options(dir.path(), opts.clone()).is_err());
    assert_eq!(count_open_fds_under(dir.path()), 0);
    let baseline = count_open_fds();

    for i in 0..20 {
        let res = LsmEngine::open_with_options(dir.path(), opts.clone());
        assert!(
            res.is_err(),
            "failed-open iteration {i} unexpectedly succeeded"
        );
        assert_eq!(
            count_open_fds_under(dir.path()),
            0,
            "leaked FD under DB dir after failed open {i}"
        );
    }

    if global_fd_check_enabled() {
        let after = count_open_fds();
        assert_eq!(
            after, baseline,
            "global FD count changed across 20 failed opens (baseline={baseline}, after={after})"
        );
    }
}

/// T2-F12-02: Peak in-session FDs during 10 cycles of compacting 10+ SSTables stay
/// well below `ulimit -Sn = 1024` and drop to 0 after close.
#[test]
#[cfg(target_os = "linux")]
fn t2_f12_02_fd_leak_compaction_peak() {
    let root = TempDir::new("t2-f12-02");
    let clock = Arc::new(ManualClock::new(1));
    let opts = make_opts(
        Arc::clone(&clock),
        0xF120_1002,
        16 * 1024,
        1024,
        32 * 1024,
        false,
        false,
    );

    // Warm-up cycle on a separate subdir to stabilize global FD baseline.
    {
        let warm_dir = root.path().join("warmup");
        let engine = LsmEngine::open_with_options(&warm_dir, opts.clone()).unwrap();
        engine.put(b"w".to_vec(), b"v".to_vec()).unwrap();
        engine.flush().unwrap();
        engine.compact().unwrap();
        engine.close().unwrap();
        assert_eq!(count_open_fds_under(&warm_dir), 0);
    }
    let baseline = count_open_fds();
    let mut max_in_session_fds = 0usize;

    for cycle in 0..10usize {
        let cycle_dir = root.path().join(format!("cycle-{cycle:02}"));
        let mut oracle = BTreeMap::new();

        // Populate 12 distinct L0 SSTables.
        {
            let engine = LsmEngine::open_with_options(&cycle_dir, opts.clone()).unwrap();
            for sst_idx in 0..12usize {
                for j in 0..10usize {
                    let k = format_key((sst_idx * 5 + j) % 40);
                    let v = payload((cycle * 1000 + sst_idx * 10 + j) as u64, 160);
                    engine.put(k.clone(), v.clone()).unwrap();
                    oracle.insert(k, v);
                }
                engine.flush().unwrap();
            }
            assert!(
                find_files_with_ext(&cycle_dir, "sst").len() >= 10,
                "cycle {cycle}: expected >= 10 SSTables before reopen"
            );
            let in_session = count_open_fds_under(&cycle_dir);
            max_in_session_fds = max_in_session_fds.max(in_session);
            assert!(
                in_session < 64,
                "cycle {cycle}: in-session FD count {in_session} too high while creating 12 SSTables"
            );
            if cycle.is_multiple_of(2) {
                engine.close().unwrap();
            } else {
                drop(engine);
            }
        }
        assert_eq!(count_open_fds_under(&cycle_dir), 0);

        // Reopen with 12 SSTables, sample FDs before/after compact, and close/drop.
        {
            let engine = LsmEngine::open_with_options(&cycle_dir, opts.clone()).unwrap();
            let before_compact_fds = count_open_fds_under(&cycle_dir);
            max_in_session_fds = max_in_session_fds.max(before_compact_fds);
            assert!(
                before_compact_fds < 64,
                "cycle {cycle}: in-session FD count {before_compact_fds} too high before compact"
            );

            engine.compact().unwrap();

            let after_compact_fds = count_open_fds_under(&cycle_dir);
            max_in_session_fds = max_in_session_fds.max(after_compact_fds);
            assert!(
                after_compact_fds <= before_compact_fds,
                "cycle {cycle}: post-compact FD count {after_compact_fds} exceeded pre-compact {before_compact_fds}"
            );
            assert!(
                after_compact_fds < 64,
                "cycle {cycle}: in-session FD count {after_compact_fds} too high after compact"
            );
            assert_engine_matches_map(&engine, &oracle);
            if cycle.is_multiple_of(2) {
                engine.close().unwrap();
            } else {
                drop(engine);
            }
        }
        assert_eq!(
            count_open_fds_under(&cycle_dir),
            0,
            "cycle {cycle}: leaked FD under {} after close/drop",
            cycle_dir.display()
        );
    }

    assert!(max_in_session_fds < 64);
    assert_eq!(count_open_fds_under(root.path()), 0);

    if global_fd_check_enabled() {
        let after = count_open_fds();
        assert_eq!(
            after, baseline,
            "global FD count changed across 10 compaction cycles (baseline={baseline}, after={after}, peak_in_session={max_in_session_fds})"
        );
    }
}

/// T2-F12-03: `block_cache_bytes: 1` strictly keeps `cache_bytes_used <= 1`.
#[test]
fn t2_f12_03_tiny_block_cache_one_byte() {
    let dir = TempDir::new("t2-f12-03");
    let opts = make_opts(
        Arc::new(ManualClock::new(1)),
        0xF120_1003,
        8 * 1024,
        512,
        1,
        false,
        false,
    );
    let engine = LsmEngine::open_with_options(dir.path(), opts).unwrap();

    let mut oracle = BTreeMap::new();
    for i in 0..80usize {
        let k = format_key(i);
        let v = payload(i as u64, 128);
        engine.put(k.clone(), v.clone()).unwrap();
        oracle.insert(k, v);
    }
    engine.flush().unwrap();

    assert_engine_matches_map(&engine, &oracle);
    let st = engine.stats();
    assert!(
        st.cache_bytes_used <= 1,
        "cache_bytes_used {} exceeded 1-byte budget",
        st.cache_bytes_used
    );
    engine.close().unwrap();
}

/// T2-F12-04: Repeated overwrite/delete across 20 rounds keeps disk usage bounded.
#[test]
fn t2_f12_04_disk_space_bounded_across_overwrites() {
    let dir = TempDir::new("t2-f12-04");
    let opts = make_opts(
        Arc::new(ManualClock::new(1)),
        0xF120_1004,
        4096,
        1024,
        32 * 1024,
        false,
        false,
    );
    let engine = LsmEngine::open_with_options(dir.path(), opts).unwrap();
    let mut oracle = BTreeMap::new();
    let mut baseline_bytes = 0u64;

    for round in 0..20usize {
        for i in 0..100usize {
            let k = format_key(i);
            if i < 20 && round % 2 == 1 {
                engine.delete(&k).unwrap();
                oracle.remove(&k);
            } else {
                let v = payload((round * 1000 + i) as u64, 256);
                engine.put(k.clone(), v.clone()).unwrap();
                oracle.insert(k, v);
            }
        }
        engine.flush().unwrap();
        engine.compact().unwrap();

        if round == 1 {
            baseline_bytes = total_dir_bytes(dir.path());
            assert!(baseline_bytes > 0);
        }
    }

    let final_bytes = total_dir_bytes(dir.path());
    assert!(
        final_bytes <= baseline_bytes.saturating_mul(4),
        "disk usage grew excessively: baseline_after_2_rounds={baseline_bytes}, final_after_20_rounds={final_bytes}"
    );
    assert_engine_matches_map(&engine, &oracle);
    engine.close().unwrap();
}

/// T2-F12-05: 25 `open -> put -> drop` cycles (no flush/compact) leak 0 FDs.
#[test]
#[cfg(target_os = "linux")]
fn t2_f12_05_fd_leak_drop_without_flush() {
    let dir = TempDir::new("t2-f12-05");
    let clock = Arc::new(ManualClock::new(1));
    let opts = make_opts(
        Arc::clone(&clock),
        0xF120_1005,
        16 * 1024,
        1024,
        16 * 1024,
        false,
        true,
    );

    // Warm-up cycle.
    {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).unwrap();
        engine.put(b"warmup".to_vec(), b"value".to_vec()).unwrap();
        drop(engine);
    }
    assert_eq!(count_open_fds_under(dir.path()), 0);
    let baseline = count_open_fds();

    for i in 0..25usize {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).unwrap();
        let k = format_key(i);
        let v = payload(i as u64, 96);
        engine.put(k, v).unwrap();
        drop(engine);

        assert_eq!(
            count_open_fds_under(dir.path()),
            0,
            "leaked FD under DB dir after drop cycle {i}"
        );
    }

    if global_fd_check_enabled() {
        let after = count_open_fds();
        assert_eq!(
            after, baseline,
            "global FD count changed across 25 drop cycles (baseline={baseline}, after={after})"
        );
    }
}

// ---------------------------------------------------------------------------
// Tier 2: F13 Differential Stress Boundaries
// ---------------------------------------------------------------------------

/// T2-F13-01: Model-check heavily weighted with empty key, empty value, and 0xFF keys.
#[test]
fn t2_f13_01_model_check_edge_keys_and_empty_values() {
    let mut keyspace: Vec<Vec<u8>> = (0..32).map(format_key).collect();
    keyspace.push(Vec::new());
    keyspace.push(vec![0x00]);
    keyspace.push(vec![0x00, 0x00]);
    keyspace.push(vec![0xFF]);
    keyspace.push(vec![0xFF; 4]);
    keyspace.push(vec![0xFF; 16]);

    let cfg = ModelCheckConfig {
        seed: 0x1301_BEEF,
        num_ops: 800,
        keyspace,
        min_val_len: 0,
        max_val_len: 128,
        memtable_size_bytes: 8 * 1024,
        block_size_bytes: 512,
        block_cache_bytes: 16 * 1024,
        sync_on_write: false,
        put_weight: 30,
        overwrite_weight: 15,
        delete_weight: 20,
        get_weight: 15,
        scan_weight: 10,
        flush_weight: 4,
        compact_weight: 3,
        reopen_weight: 3,
        edge_key_bias: true,
        verify_all_combos_on_scan: true,
        periodic_full_check_every: 200,
    };
    run_model_check("t2-f13-01", &cfg);
}

/// T2-F13-02: Model-check with 52% deletes (heavy multi-level tombstone pressure while keeping live keys).
#[test]
fn t2_f13_02_model_check_heavy_tombstones() {
    let cfg = ModelCheckConfig {
        seed: 0x1302_DEAD,
        num_ops: 900,
        keyspace: (0..48).map(format_key).collect(),
        min_val_len: 32,
        max_val_len: 256,
        memtable_size_bytes: 4 * 1024,
        block_size_bytes: 512,
        block_cache_bytes: 16 * 1024,
        sync_on_write: false,
        put_weight: 28,
        overwrite_weight: 8,
        delete_weight: 52,
        get_weight: 4,
        scan_weight: 3,
        flush_weight: 2,
        compact_weight: 2,
        reopen_weight: 1,
        edge_key_bias: false,
        verify_all_combos_on_scan: false,
        periodic_full_check_every: 150,
    };
    run_model_check("t2-f13-02", &cfg);
}

/// T2-F13-03: Model-check with tiny `block_size_bytes: 256` and 0..=16 KiB values.
#[test]
fn t2_f13_03_model_check_tiny_blocks_and_mixed_values() {
    let cfg = ModelCheckConfig {
        seed: 0x1303_CAFE,
        num_ops: 500,
        keyspace: (0..40).map(format_key).collect(),
        min_val_len: 0,
        max_val_len: 16 * 1024,
        memtable_size_bytes: 16 * 1024,
        block_size_bytes: 256,
        block_cache_bytes: 8 * 1024,
        sync_on_write: false,
        put_weight: 35,
        overwrite_weight: 15,
        delete_weight: 15,
        get_weight: 15,
        scan_weight: 10,
        flush_weight: 4,
        compact_weight: 3,
        reopen_weight: 3,
        edge_key_bias: false,
        verify_all_combos_on_scan: false,
        periodic_full_check_every: 125,
    };
    run_model_check("t2-f13-03", &cfg);
}

// ---------------------------------------------------------------------------
// Tier 4: Real-World Application Scenarios
// ---------------------------------------------------------------------------

/// T4-01: Write-Heavy Session Store (200 keys, 10 epochs, overwrites, ~40% churn deletes).
#[test]
fn t4_01_write_heavy_session_store() {
    let dir = TempDir::new("t4-01");
    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let opts = make_opts(
        Arc::clone(&clock),
        0x4001_5E55,
        16 * 1024,
        1024,
        64 * 1024,
        false,
        false,
    );
    let mut engine = LsmEngine::open_with_options(dir.path(), opts.clone()).unwrap();
    let mut oracle = BTreeMap::new();
    let mut rng = SplitMix64::new(0x4001_5E55);

    let sessions: Vec<Vec<u8>> = (0..200)
        .map(|i| format!("sess:{i:04}").into_bytes())
        .collect();
    let mut baseline_sst_bytes = 0u64;
    let mut max_post_compact_sst_bytes = 0u64;

    for epoch in 0..10usize {
        clock.advance(60);

        // Create / refresh sessions with 256 B..=2 KiB payloads.
        for (idx, key) in sessions.iter().enumerate() {
            if epoch == 0 || rng.gen_bool(3, 5) {
                let val_len = 256 + rng.gen_range_usize(1793);
                let val = payload((epoch as u64) * 10_000 + idx as u64, val_len);
                engine.put(key.clone(), val.clone()).unwrap();
                oracle.insert(key.clone(), val);
            }
        }

        // Expire ~40% of sessions.
        for key in &sessions {
            if rng.gen_bool(2, 5) {
                engine.delete(key).unwrap();
                oracle.remove(key);
            }
        }

        engine.flush().unwrap();
        if epoch % 2 == 1 {
            engine.compact().unwrap();
            let sst_bytes = total_ext_bytes(dir.path(), "sst");
            if epoch == 1 {
                baseline_sst_bytes = sst_bytes.max(1);
            }
            max_post_compact_sst_bytes = max_post_compact_sst_bytes.max(sst_bytes);
            assert_engine_matches_map(&engine, &oracle);
        }

        if epoch == 4 || epoch == 8 {
            engine.close().unwrap();
            engine = LsmEngine::open_with_options(dir.path(), opts.clone()).unwrap();
            assert_engine_matches_map(&engine, &oracle);
        }
    }

    engine.compact().unwrap();
    let final_sst_bytes = total_ext_bytes(dir.path(), "sst");
    // Bound post-compaction SST bytes relative to live session payload size + baseline.
    let live_bytes: u64 = oracle.iter().map(|(k, v)| (k.len() + v.len()) as u64).sum();
    let allowed = (live_bytes * 3).max(baseline_sst_bytes * 4).max(64 * 1024);
    assert!(
        final_sst_bytes <= allowed,
        "session store SST bloat: final={final_sst_bytes}, live={live_bytes}, baseline={baseline_sst_bytes}, max_post_compact={max_post_compact_sst_bytes}, allowed={allowed}"
    );
    engine.close().unwrap();

    // Final reopen check confirming zero zombie expired sessions.
    let reopened = LsmEngine::open_with_options(dir.path(), opts).unwrap();
    assert_engine_matches_map(&reopened, &oracle);
    reopened.close().unwrap();
}

/// T4-02: Time-Series Append & Range Scan (5 devices x 300 ticks, interleaved).
#[test]
fn t4_02_timeseries_append_and_range_scan() {
    let dir = TempDir::new("t4-02");
    let mut opts = make_opts(
        Arc::new(ManualClock::new(100)),
        0x4002_71DE,
        8 * 1024,
        1024,
        32 * 1024,
        false,
        false,
    );
    opts.l1_max_bytes = 32 * 1024;
    opts.level_size_multiplier = 4;
    opts.max_levels = 5;

    let mut engine = LsmEngine::open_with_options(dir.path(), opts.clone()).unwrap();
    let mut oracle = BTreeMap::new();

    for tick in 0..300usize {
        for dev in 0..5usize {
            let key = format!("ts:{dev:02}:{tick:08}").into_bytes();
            let val = payload((dev as u64) * 100_000 + tick as u64, 96);
            engine.put(key.clone(), val.clone()).unwrap();
            oracle.insert(key, val);
        }

        if tick == 99 || tick == 199 {
            engine.flush().unwrap();
            engine.close().unwrap();
            engine = LsmEngine::open_with_options(dir.path(), opts.clone()).unwrap();

            // Verify half-open window queries per device.
            for dev in 0..5usize {
                let start = format!("ts:{dev:02}:{:08}", 25).into_bytes();
                let end = format!("ts:{dev:02}:{:08}", tick).into_bytes();
                let actual = engine.scan(&start, &end).unwrap();
                let expected = oracle_scan_bounds(
                    &oracle,
                    Bound::Included(start.as_slice()),
                    Bound::Excluded(end.as_slice()),
                );
                assert_eq!(actual, expected, "window mismatch dev={dev} tick={tick}");
            }
        }
    }

    engine.flush().unwrap();
    assert!(
        find_files_with_ext(dir.path(), "sst").len() >= 3,
        "expected multiple SSTables for time-series dataset"
    );

    let check_all_windows = |eng: &LsmEngine, map: &BTreeMap<Vec<u8>, Vec<u8>>| {
        let windows = [(0usize, 50usize), (49, 151), (150, 300), (299, 300)];
        for dev in 0..5usize {
            for &(w_start, w_end) in &windows {
                let start = format!("ts:{dev:02}:{w_start:08}").into_bytes();
                let end = format!("ts:{dev:02}:{w_end:08}").into_bytes();
                let actual = eng.scan(&start, &end).unwrap();
                let expected = oracle_scan_bounds(
                    map,
                    Bound::Included(start.as_slice()),
                    Bound::Excluded(end.as_slice()),
                );
                assert_eq!(
                    actual, expected,
                    "timeseries window [{w_start}, {w_end}) mismatch for dev {dev}"
                );
            }
        }
        assert_engine_matches_map(eng, map);
    };

    // Before compaction.
    check_all_windows(&engine, &oracle);

    // Compact, verify bottommost level layout, reopen, and rescan.
    engine.compact().unwrap();
    let st = engine.stats();
    assert_eq!(st.level_file_counts.len(), 5);
    assert_eq!(
        &st.level_file_counts[..4],
        &[0usize, 0, 0, 0][..],
        "expected full compaction to drain upper levels 0..4: {st:?}"
    );
    assert!(
        st.level_file_counts[4] >= 1,
        "expected full compaction to place time-series SSTables in bottommost level 4: {st:?}"
    );
    check_all_windows(&engine, &oracle);
    engine.close().unwrap();

    let reopened = LsmEngine::open_with_options(dir.path(), opts).unwrap();
    check_all_windows(&reopened, &oracle);
    reopened.close().unwrap();
}

/// T4-04 Part A + Part B (CI): 30 FD-leak cycles + 4-thread concurrent stress w/ 16 KiB cache.
#[test]
#[cfg(target_os = "linux")]
fn t4_04_fd_leak_and_cache_hygiene_ci() {
    // Part A: 30 open/put/overwrite/delete/flush/compact/close cycles.
    run_fd_leak_lifecycle("t4-04-part-a", 30, 80);

    // Part B: 4 concurrent threads running R/W/scan/flush/compact with 16 KiB cache.
    let dir_b = TempDir::new("t4-04-part-b");
    let opts = make_opts(
        Arc::new(ManualClock::new(1)),
        0x4004_C0DE,
        8 * 1024,
        512,
        16 * 1024,
        false,
        true,
    );
    let engine = Arc::new(LsmEngine::open_with_options(dir_b.path(), opts).unwrap());
    let stop = Arc::new(AtomicBool::new(false));

    let mut handles = Vec::new();
    // 2 writer threads on disjoint key prefixes.
    for tid in 0..2usize {
        let eng = Arc::clone(&engine);
        handles.push(thread::spawn(move || {
            let mut local = BTreeMap::new();
            for i in 0..200usize {
                let k = format!("t{tid}_k{i:04}").into_bytes();
                let v = payload((tid * 10_000 + i) as u64, 192);
                eng.put(k.clone(), v.clone()).unwrap();
                local.insert(k, v);
                if i % 50 == 49 {
                    let del_k = format!("t{tid}_k{:04}", i - 49).into_bytes();
                    eng.delete(&del_k).unwrap();
                    local.remove(&del_k);
                }
            }
            local
        }));
    }

    // 1 reader/scanner thread asserting ascending unique keys and cache bound.
    let reader_handle = {
        let eng = Arc::clone(&engine);
        let stop_flag = Arc::clone(&stop);
        thread::spawn(move || {
            let mut iters = 0usize;
            while !stop_flag.load(Ordering::Relaxed) || iters < 10 {
                let rows = eng.scan_all().unwrap();
                for pair in rows.windows(2) {
                    assert!(
                        pair[0].0 < pair[1].0,
                        "concurrent scan not strictly ascending"
                    );
                }
                let used = eng.stats().cache_bytes_used;
                assert!(used <= 16 * 1024, "cache_bytes_used {used} > 16384");
                iters += 1;
            }
        })
    };

    // 1 flush/compact maintenance thread.
    let maint_handle = {
        let eng = Arc::clone(&engine);
        let stop_flag = Arc::clone(&stop);
        thread::spawn(move || {
            let mut cycles = 0usize;
            while !stop_flag.load(Ordering::Relaxed) && cycles < 4 {
                eng.flush().unwrap();
                if cycles % 2 == 1 {
                    eng.compact().unwrap();
                }
                let used = eng.stats().cache_bytes_used;
                assert!(used <= 16 * 1024, "cache_bytes_used {used} > 16384");
                cycles += 1;
            }
        })
    };

    let mut expected = BTreeMap::new();
    for h in handles {
        let local = h.join().expect("writer thread panicked");
        expected.extend(local);
    }
    stop.store(true, Ordering::Relaxed);
    reader_handle.join().expect("reader thread panicked");
    maint_handle.join().expect("maintenance thread panicked");

    assert!(engine.stats().cache_bytes_used <= 16 * 1024);
    assert_engine_matches_map(&engine, &expected);

    let engine = Arc::try_unwrap(engine)
        .unwrap_or_else(|_| panic!("all worker Arc clones should be dropped"));
    engine.close().unwrap();

    assert_eq!(
        count_open_fds_under(dir_b.path()),
        0,
        "t4-04 Part B leaked FD under DB dir"
    );

    let reopened = LsmEngine::open(dir_b.path()).unwrap();
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
    assert_eq!(count_open_fds_under(dir_b.path()), 0);
}

/// T4-04 Part C: Lightweight single-threaded 3-cycle deterministic target for Valgrind.
#[test]
fn t4_04_valgrind_fd_leak_lifecycle() {
    let dir = TempDir::new("t4-04-valgrind");
    let opts = make_opts(
        Arc::new(ManualClock::new(1)),
        0x4004_7A16,
        8 * 1024,
        1024,
        16 * 1024,
        false,
        false,
    );

    #[cfg(target_os = "linux")]
    let baseline = {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).unwrap();
        engine.put(b"vg_warm".to_vec(), b"1".to_vec()).unwrap();
        engine.flush().unwrap();
        engine.compact().unwrap();
        engine.close().unwrap();
        assert_eq!(count_open_fds_under(dir.path()), 0);
        count_open_fds()
    };

    for c in 0..3usize {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).unwrap();
        for i in 0..24usize {
            let k = format!("vg_{c}_{i:03}");
            let v = payload((c * 100 + i) as u64, 64);
            engine.put(k.into_bytes(), v).unwrap();
        }
        engine.flush().unwrap();
        engine.compact().unwrap();
        engine.close().unwrap();

        #[cfg(target_os = "linux")]
        assert_eq!(count_open_fds_under(dir.path()), 0);
    }

    #[cfg(target_os = "linux")]
    if global_fd_check_enabled() {
        assert_eq!(count_open_fds(), baseline);
    }
}

/// T4-04 Extended Endurance Soak (`#[ignore]`): 200 open/work/compact/close cycles.
#[test]
#[ignore]
#[cfg(target_os = "linux")]
fn t4_04_fd_leak_endurance_soak() {
    run_fd_leak_lifecycle("t4-04-soak", 200, 100);
}

/// T4-06 (CI): 2 seeds x 1,000 ops unsynced + 1 seed x 400 ops synced model-check.
#[test]
fn t4_06_model_check_ci() {
    let keyspace: Vec<Vec<u8>> = (0..96).map(format_key).collect();

    for &seed in &[0x4006_0001_u64, 0x4006_0002_u64] {
        let cfg = ModelCheckConfig {
            seed,
            num_ops: 1_000,
            keyspace: keyspace.clone(),
            min_val_len: 0,
            max_val_len: 512,
            memtable_size_bytes: 12 * 1024,
            block_size_bytes: 1024,
            block_cache_bytes: 24 * 1024,
            sync_on_write: false,
            put_weight: 35,
            overwrite_weight: 15,
            delete_weight: 15,
            get_weight: 15,
            scan_weight: 10,
            flush_weight: 4,
            compact_weight: 2,
            reopen_weight: 4,
            edge_key_bias: true,
            verify_all_combos_on_scan: true,
            periodic_full_check_every: 0,
        };
        run_model_check("t4-06-ci-unsync", &cfg);
    }

    let sync_cfg = ModelCheckConfig {
        seed: 0x4006_590C_u64,
        num_ops: 400,
        keyspace,
        min_val_len: 0,
        max_val_len: 512,
        memtable_size_bytes: 12 * 1024,
        block_size_bytes: 1024,
        block_cache_bytes: 24 * 1024,
        sync_on_write: true,
        put_weight: 35,
        overwrite_weight: 15,
        delete_weight: 15,
        get_weight: 15,
        scan_weight: 10,
        flush_weight: 4,
        compact_weight: 2,
        reopen_weight: 4,
        edge_key_bias: true,
        verify_all_combos_on_scan: true,
        periodic_full_check_every: 0,
    };
    run_model_check("t4-06-ci-sync", &sync_cfg);
}

/// T4-06 Extended Soak (`#[ignore]`): 10 seeds x 50,000 ops differential model-check.
#[test]
#[ignore]
fn t4_06_model_check_soak() {
    let keyspace: Vec<Vec<u8>> = (0..256).map(format_key).collect();
    for i in 0..10u64 {
        let cfg = ModelCheckConfig {
            seed: 0x4006_50AC_0000_0000_u64 + i,
            num_ops: 50_000,
            keyspace: keyspace.clone(),
            min_val_len: 0,
            max_val_len: 1024,
            memtable_size_bytes: 32 * 1024,
            block_size_bytes: 1024,
            block_cache_bytes: 64 * 1024,
            sync_on_write: false,
            put_weight: 35,
            overwrite_weight: 15,
            delete_weight: 15,
            get_weight: 15,
            scan_weight: 10,
            flush_weight: 4,
            compact_weight: 2,
            reopen_weight: 4,
            edge_key_bias: true,
            verify_all_combos_on_scan: true,
            periodic_full_check_every: 5_000,
        };
        run_model_check("t4-06-soak", &cfg);
    }
}
