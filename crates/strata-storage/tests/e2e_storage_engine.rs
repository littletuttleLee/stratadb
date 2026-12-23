#![forbid(unsafe_code)]

//! Opaque-box E2E tests for StrataDB storage engine internals observable
//! through the public API (`TEST_INFRA.md` — `e2e_storage_engine.rs`):
//!
//! - Tier 1 (19 specs): `T1-F07-01..05`, `T1-F08-01..04`, `T1-F09-01..05`,
//!   `T1-F10-01..05`
//! - Tier 2 (13 specs): `T2-F07-05..06`, `T2-F08-05`, `T2-F09-01..05`,
//!   `T2-F10-01..05`
//! - Tier 3 (10 specs): `T3-02`, `T3-03`, `T3-05`, `T3-07`, `T3-10`,
//!   `T3-13`, `T3-14`, `T3-15`, `T3-17`, `T3-20`
//!
//! Zero external dependencies, zero `unsafe`, zero internal `strata_storage`
//! module imports, zero wall-clock assertions.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use common::{assert_engine_matches_map, find_files_with_ext, payload, SplitMix64, TempDir};
use strata_common::{Clock, ManualClock, StorageEngine};
use strata_storage::{LsmEngine, LsmOptions};

// ---------------------------------------------------------------------------
// Local Helpers
// ---------------------------------------------------------------------------

fn engine_opts(clock: Arc<dyn Clock>, seed: u64) -> LsmOptions {
    common::fast_opts(clock, seed)
}

fn open_engine(dir: &TempDir, opts: LsmOptions) -> LsmEngine {
    LsmEngine::open_with_options(dir.path(), opts)
        .unwrap_or_else(|e| panic!("failed to open LsmEngine at {}: {e}", dir.path().display()))
}

fn unwrap_and_close(engine: Arc<LsmEngine>) {
    match Arc::try_unwrap(engine) {
        Ok(eng) => eng.close().unwrap(),
        Err(arc) => panic!(
            "expected sole Arc owner before close, strong_count={}",
            Arc::strong_count(&arc)
        ),
    }
}

fn sst_count_on_disk(dir: &TempDir) -> usize {
    find_files_with_ext(dir.path(), "sst").len()
}

fn assert_level_counts_match_disk(dir: &TempDir, engine: &LsmEngine) {
    let stats = engine.stats();
    let reported: usize = stats.level_file_counts.iter().sum();
    let on_disk = sst_count_on_disk(dir);
    assert_eq!(
        reported, on_disk,
        "LsmStats level_file_counts sum ({reported}) != .sst files on disk ({on_disk}): {:?}",
        stats.level_file_counts
    );
}

fn assert_strictly_ascending_unique(pairs: &[(Vec<u8>, Vec<u8>)]) {
    for w in pairs.windows(2) {
        assert!(
            w[0].0 < w[1].0,
            "scan output not strictly ascending unique: {:?} >= {:?}",
            w[0].0,
            w[1].0
        );
    }
}

/// Pure-`std` deterministic 64-bit mixer for self-verifying concurrent payloads.
fn mix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Self-verifying value encoding: `(key_id: u32 LE, version: u64 LE, checksum: u64 LE, body: [u8; 44])`.
const SELF_VERIFYING_LEN: usize = 64;

fn encode_self_verifying(key_id: u32, version: u64) -> Vec<u8> {
    let mut buf = vec![0u8; SELF_VERIFYING_LEN];
    buf[0..4].copy_from_slice(&key_id.to_le_bytes());
    buf[4..12].copy_from_slice(&version.to_le_bytes());
    let mut h = mix64((key_id as u64) ^ version.rotate_left(17));
    for (i, byte) in buf[20..].iter_mut().enumerate() {
        h = mix64(h.wrapping_add(i as u64));
        *byte = (h >> ((i % 8) * 8)) as u8;
    }
    let checksum = compute_sv_checksum(key_id, version, &buf[20..]);
    buf[12..20].copy_from_slice(&checksum.to_le_bytes());
    buf
}

fn compute_sv_checksum(key_id: u32, version: u64, body: &[u8]) -> u64 {
    let mut h = mix64(0xA5A5_5A5A_1234_5678 ^ (key_id as u64));
    h = mix64(h ^ version);
    for chunk in body.chunks(8) {
        let mut word = [0u8; 8];
        word[..chunk.len()].copy_from_slice(chunk);
        h = mix64(h ^ u64::from_le_bytes(word));
    }
    h
}

fn verify_self_verifying(expected_key_id: u32, value: &[u8]) {
    assert_eq!(
        value.len(),
        SELF_VERIFYING_LEN,
        "corrupt value length for key_id={expected_key_id}: got {}",
        value.len()
    );
    let key_id = u32::from_le_bytes(value[0..4].try_into().unwrap());
    let version = u64::from_le_bytes(value[4..12].try_into().unwrap());
    let stored_checksum = u64::from_le_bytes(value[12..20].try_into().unwrap());
    assert_eq!(
        key_id, expected_key_id,
        "cross-key value swap detected: expected key_id={expected_key_id}, got {key_id}"
    );
    let expected_checksum = compute_sv_checksum(key_id, version, &value[20..]);
    assert_eq!(
        stored_checksum, expected_checksum,
        "checksum mismatch for key_id={key_id}, version={version}"
    );
}

fn sv_key(key_id: u32) -> Vec<u8> {
    format!("sv_{key_id:04}").into_bytes()
}

fn parse_sv_key(key: &[u8]) -> Option<u32> {
    let s = std::str::from_utf8(key).ok()?;
    let rest = s.strip_prefix("sv_")?;
    rest.parse::<u32>().ok()
}

fn hot_value(tid: usize, iter: usize) -> Vec<u8> {
    let header = format!("T{tid:02}:I{iter:04}:");
    let mut v = Vec::with_capacity(64);
    v.extend_from_slice(header.as_bytes());
    let crc = common::crc32c(header.as_bytes());
    v.extend_from_slice(&crc.to_le_bytes());
    let seed = ((tid as u64) << 32) | (iter as u64);
    let pad = payload(seed, 64 - v.len());
    v.extend_from_slice(&pad);
    v
}

fn verify_hot_value(val: &[u8]) {
    assert_eq!(val.len(), 64, "torn hot key value len: {}", val.len());
    let header = &val[..10]; // "T00:I0000:"
    let header_str = std::str::from_utf8(header).expect("corrupt hot value header");
    let tid: usize = header_str[1..3].parse().expect("corrupt hot value tid");
    let iter: usize = header_str[5..9].parse().expect("corrupt hot value iter");
    assert_eq!(
        val,
        hot_value(tid, iter).as_slice(),
        "torn/corrupted hot key payload for tid={tid}, iter={iter}"
    );
}

// ===========================================================================
// Tier 1 — Feature Coverage (19 specs)
// ===========================================================================

// ---------------------------------------------------------------------------
// F07: SSTable, Bloom Filter & LRU Block Cache
// ---------------------------------------------------------------------------

#[test]
fn t1_f07_01_sstable_flush_and_point_reads() {
    let dir = TempDir::new("t1_f07_01");
    let clock = Arc::new(ManualClock::new(100));
    let mut opts = engine_opts(clock, 0x0701);
    opts.block_size_bytes = 1024;
    opts.block_cache_bytes = 1 << 20;
    opts.bloom_bits_per_key = 10;
    opts.memtable_size_bytes = 1024 * 1024;
    opts.enable_background_compaction = false;

    let engine = open_engine(&dir, opts);
    let mut expected = BTreeMap::new();
    for i in 0..200u64 {
        let k = format!("k_{i:04}").into_bytes();
        let v = payload(0x0701_0000 + i, 128);
        engine.put(k.clone(), v.clone()).unwrap();
        expected.insert(k, v);
    }

    engine.flush().unwrap();
    let stats = engine.stats();
    assert!(
        stats.level_file_counts[0] >= 1,
        "expected >= 1 L0 SSTable after flush, got {:?}",
        stats.level_file_counts
    );
    assert!(
        stats.level_bytes[0] > 0,
        "expected level_bytes[0] > 0 after flush, got {:?}",
        stats.level_bytes
    );
    assert!(
        sst_count_on_disk(&dir) >= 1,
        "expected .sst file on disk after flush"
    );
    assert_engine_matches_map(&engine, &expected);
    engine.close().unwrap();
}

#[test]
fn t1_f07_02_block_cache_miss_then_hit() {
    let dir = TempDir::new("t1_f07_02");
    let clock = Arc::new(ManualClock::new(200));
    let mut opts = engine_opts(clock.clone(), 0x0702);
    opts.block_size_bytes = 1024;
    opts.block_cache_bytes = 1 << 20;
    opts.bloom_bits_per_key = 10;
    opts.enable_background_compaction = false;

    let key = b"cache_target_key".to_vec();
    let val = payload(0x0702, 256);

    {
        let engine = open_engine(&dir, opts.clone());
        for i in 0..20u64 {
            let k = format!("pad_{i:03}").into_bytes();
            engine.put(k, payload(i, 128)).unwrap();
        }
        engine.put(key.clone(), val.clone()).unwrap();
        engine.flush().unwrap();
        engine.close().unwrap();
    }

    // Reopen with cold cache.
    let engine = open_engine(&dir, opts);
    let before_first = engine.stats();
    assert_eq!(engine.get(&key).unwrap().as_deref(), Some(val.as_slice()));
    let after_first = engine.stats();
    assert!(
        after_first.cache_misses > before_first.cache_misses,
        "expected cache_misses to increase on cold read: before={}, after={}",
        before_first.cache_misses,
        after_first.cache_misses
    );

    assert_eq!(engine.get(&key).unwrap().as_deref(), Some(val.as_slice()));
    let after_second = engine.stats();
    assert!(
        after_second.cache_hits > after_first.cache_hits,
        "expected cache_hits to increase on warm repeat read: before={}, after={}",
        after_first.cache_hits,
        after_second.cache_hits
    );
    engine.close().unwrap();
}

#[test]
fn t1_f07_03_bloom_filter_short_circuits_absent_in_range_keys() {
    let clock = Arc::new(ManualClock::new(300));

    let run_probe = |tag: &str, bloom_bits: usize| -> (u64, u64) {
        let dir = TempDir::new(tag);
        let mut opts = engine_opts(clock.clone(), 0x0703);
        opts.memtable_size_bytes = 2 * 1024 * 1024;
        opts.block_size_bytes = 512;
        opts.block_cache_bytes = 1 << 20;
        opts.bloom_bits_per_key = bloom_bits;
        opts.enable_background_compaction = false;

        {
            let engine = open_engine(&dir, opts.clone());
            // 1,001 even keys: k_0000, k_0002, ..., k_2000 with 256 B values (~hundreds of Data Blocks).
            for i in (0..=2000u64).step_by(2) {
                let k = format!("k_{i:04}").into_bytes();
                let v = payload(0x0703_0000 + i, 256);
                engine.put(k, v).unwrap();
            }
            engine.flush().unwrap();
            assert_eq!(engine.stats().level_file_counts[0], 1);
            engine.close().unwrap();
        }

        // Reopen cold cache and query 1,000 odd absent keys strictly inside [min_key, max_key].
        let engine = open_engine(&dir, opts);
        let before = engine.stats();
        for i in (1..2000u64).step_by(2) {
            let k = format!("k_{i:04}").into_bytes();
            assert_eq!(
                engine.get(&k).unwrap(),
                None,
                "unexpected hit on odd key {i}"
            );
        }
        let after = engine.stats();
        engine.close().unwrap();
        (
            after.cache_misses - before.cache_misses,
            after.cache_hits - before.cache_hits,
        )
    };

    let (bloom_on_misses, bloom_on_hits) = run_probe("t1_f07_03_on", 10);
    assert!(
        bloom_on_misses < 50,
        "expected Bloom filter (10 bpk) to keep cache_misses < 50 for 1,000 absent keys, got {bloom_on_misses}"
    );

    let (bloom_off_misses, bloom_off_hits) = run_probe("t1_f07_03_off", 0);
    let bloom_on_total = bloom_on_misses + bloom_on_hits;
    let bloom_off_total = bloom_off_misses + bloom_off_hits;
    assert!(
        bloom_on_total * 5 < bloom_off_total,
        "expected Bloom ON cache lookups ({bloom_on_total}) << Bloom OFF ({bloom_off_total})"
    );
}

#[test]
fn t1_f07_04_block_cache_eviction_respects_budget() {
    let dir = TempDir::new("t1_f07_04");
    let clock = Arc::new(ManualClock::new(400));
    let mut opts = engine_opts(clock, 0x0704);
    opts.memtable_size_bytes = 1024 * 1024;
    opts.block_size_bytes = 512;
    opts.block_cache_bytes = 4096;
    opts.bloom_bits_per_key = 10;
    opts.enable_background_compaction = false;

    let mut expected = Vec::with_capacity(200);
    for i in 0..200u64 {
        expected.push((
            format!("evict_{i:04}").into_bytes(),
            payload(0x0704 + i, 200),
        ));
    }

    {
        let engine = open_engine(&dir, opts.clone());
        for (k, v) in &expected {
            engine.put(k.clone(), v.clone()).unwrap();
        }
        engine.flush().unwrap();
        engine.close().unwrap();
    }

    let engine = open_engine(&dir, opts);
    for pass in 0..2 {
        for (k, v) in &expected {
            assert_eq!(
                engine.get(k).unwrap().as_deref(),
                Some(v.as_slice()),
                "mismatch on pass {pass} for {k:?}"
            );
            let used = engine.stats().cache_bytes_used;
            assert!(
                used <= 4096,
                "cache_bytes_used ({used}) exceeded budget 4096 on pass {pass}"
            );
        }
    }
    engine.close().unwrap();
}

#[test]
fn t1_f07_05_multi_block_sstable_boundaries_and_scan() {
    let dir = TempDir::new("t1_f07_05");
    let clock = Arc::new(ManualClock::new(500));
    let mut opts = engine_opts(clock, 0x0705);
    opts.memtable_size_bytes = 2 * 1024 * 1024;
    opts.block_size_bytes = 512;
    opts.block_cache_bytes = 64 * 1024;
    opts.bloom_bits_per_key = 10;
    opts.enable_background_compaction = false;

    let mut expected = BTreeMap::new();
    for i in 0..500u64 {
        let k = format!("mb_{i:04}").into_bytes();
        let v = payload(0x0705_0000 + i, 64);
        expected.insert(k, v);
    }

    {
        let engine = open_engine(&dir, opts.clone());
        for (k, v) in &expected {
            engine.put(k.clone(), v.clone()).unwrap();
        }
        engine.flush().unwrap();
        assert_eq!(engine.stats().level_file_counts[0], 1);
        assert!(engine.stats().level_bytes[0] > 20 * 512);
        engine.close().unwrap();
    }

    let engine = open_engine(&dir, opts);
    for idx in [0u64, 249, 250, 499] {
        let k = format!("mb_{idx:04}").into_bytes();
        assert_eq!(
            engine.get(&k).unwrap().as_deref(),
            expected.get(&k).map(Vec::as_slice)
        );
    }
    assert_eq!(engine.get(b"mb_0000\x00").unwrap(), None);
    assert_eq!(engine.get(b"mb_0500").unwrap(), None);
    assert_engine_matches_map(&engine, &expected);
    engine.close().unwrap();
}

// ---------------------------------------------------------------------------
// F08: Manifest, Atomic Metadata & Leveled Compaction
// ---------------------------------------------------------------------------

#[test]
fn t1_f08_01_manifest_and_current_persist_across_reopen() {
    let dir = TempDir::new("t1_f08_01");
    let clock = Arc::new(ManualClock::new(801));
    let mut opts = engine_opts(clock, 0x0801);
    opts.enable_background_compaction = false;

    let pre_stats = {
        let engine = open_engine(&dir, opts.clone());
        for i in 0..40u64 {
            engine
                .put(format!("m_{i:03}").into_bytes(), payload(0x0801 + i, 64))
                .unwrap();
        }
        engine.flush().unwrap();
        let st = engine.stats();
        engine.close().unwrap();
        st
    };

    assert!(dir.path().join("CURRENT").is_file(), "CURRENT missing");
    let manifests = common::find_files_with_prefix(dir.path(), "MANIFEST-");
    assert!(!manifests.is_empty(), "MANIFEST-* missing");

    let engine = open_engine(&dir, opts);
    let post_stats = engine.stats();
    assert_eq!(post_stats.next_seq, pre_stats.next_seq);
    assert_eq!(post_stats.level_file_counts, pre_stats.level_file_counts);
    assert_level_counts_match_disk(&dir, &engine);
    engine.close().unwrap();
}

#[test]
fn t1_f08_02_compact_drains_overlapping_l0_ssts() {
    let dir = TempDir::new("t1_f08_02");
    let clock = Arc::new(ManualClock::new(802));
    let mut opts = engine_opts(clock, 0x0802);
    opts.l0_compaction_trigger = 2;
    opts.enable_background_compaction = false;
    opts.memtable_size_bytes = 1024 * 1024;

    let engine = open_engine(&dir, opts);
    let mut expected = BTreeMap::new();
    for round in 0..4u64 {
        for i in 0..30u64 {
            let k = format!("ov_{i:03}").into_bytes();
            let v = payload(round * 1000 + i, 128);
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        engine.flush().unwrap();
    }
    assert!(engine.stats().level_file_counts[0] >= 4);

    let before_compact = engine.stats().compactions_completed;
    engine.compact().unwrap();
    let after = engine.stats();
    assert!(
        after.compactions_completed > before_compact,
        "expected compactions_completed to increase: before={before_compact}, after={}",
        after.compactions_completed
    );
    assert_eq!(
        after.level_file_counts[0], 0,
        "expected L0 empty after compact(), got {:?}",
        after.level_file_counts
    );
    assert!(
        after.level_file_counts[1..].iter().sum::<usize>() >= 1,
        "expected live data consolidated in level >= 1, got {:?}",
        after.level_file_counts
    );
    assert_level_counts_match_disk(&dir, &engine);
    assert_engine_matches_map(&engine, &expected);
    engine.close().unwrap();
}

#[test]
fn t1_f08_03_multi_level_compaction_placement() {
    let dir = TempDir::new("t1_f08_03");
    let clock = Arc::new(ManualClock::new(803));
    let mut opts = engine_opts(clock, 0x0803);
    opts.l1_max_bytes = 16 * 1024;
    opts.level_size_multiplier = 2;
    opts.max_levels = 4;
    opts.l0_compaction_trigger = 2;
    opts.memtable_size_bytes = 1024 * 1024;
    opts.enable_background_compaction = false;

    let mut expected = BTreeMap::new();
    {
        let engine = open_engine(&dir, opts.clone());
        // Write >= 4 * l1_max_bytes (64 KiB) of distinct non-overwritten live keys (~82 KiB).
        for batch in 0..4u64 {
            for i in 0..80u64 {
                let id = batch * 80 + i;
                let k = format!("lvl_{id:04}").into_bytes();
                let v = payload(0x0803_0000 + id, 256);
                engine.put(k.clone(), v.clone()).unwrap();
                expected.insert(k, v);
            }
            engine.flush().unwrap();
        }
        engine.compact().unwrap();
        let stats = engine.stats();
        assert_eq!(stats.level_file_counts[0], 0);
        assert!(
            stats.level_file_counts[1..].iter().sum::<usize>() >= 1,
            "expected live files in levels >= 1, got {:?}",
            stats.level_file_counts
        );
        // Full compact() drains shallowest non-empty level down to bottom (max_levels - 1 == 3).
        assert!(
            stats.level_file_counts[3] >= 1,
            "expected bottom level (3) to hold consolidated files, got {:?}",
            stats.level_file_counts
        );
        assert_level_counts_match_disk(&dir, &engine);
        engine.close().unwrap();
    }

    let reopened = open_engine(&dir, opts);
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
}

#[test]
fn t1_f08_04_tombstone_gc_reclaims_bytes_on_compact() {
    let dir = TempDir::new("t1_f08_04");
    let clock = Arc::new(ManualClock::new(804));
    let mut opts = engine_opts(clock, 0x0804);
    opts.memtable_size_bytes = 1024 * 1024;
    opts.enable_background_compaction = false;

    let mut expected = BTreeMap::new();
    {
        let engine = open_engine(&dir, opts.clone());
        for i in 0..200u64 {
            let k = format!("gc_{i:04}").into_bytes();
            let v = payload(0x0804_0000 + i, 256);
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        engine.flush().unwrap();

        for i in 0..150u64 {
            let k = format!("gc_{i:04}").into_bytes();
            engine.delete(&k).unwrap();
            expected.remove(&k);
        }
        engine.flush().unwrap();

        let pre_compact_bytes: u64 = engine.stats().level_bytes.iter().sum();
        engine.compact().unwrap();
        let post_compact_bytes: u64 = engine.stats().level_bytes.iter().sum();
        assert!(
            post_compact_bytes < pre_compact_bytes,
            "expected level_bytes to strictly decrease after tombstone GC: pre={pre_compact_bytes}, post={post_compact_bytes}"
        );
        assert_engine_matches_map(&engine, &expected);
        engine.close().unwrap();
    }

    let reopened = open_engine(&dir, opts);
    assert_engine_matches_map(&reopened, &expected);
    for i in 0..150u64 {
        assert_eq!(reopened.get(format!("gc_{i:04}").as_bytes()).unwrap(), None);
    }
    reopened.close().unwrap();
}

// ---------------------------------------------------------------------------
// F09: Concurrent R/W/Scan/Flush/Compact Safety & Backpressure
// ---------------------------------------------------------------------------

#[test]
fn t1_f09_01_concurrent_disjoint_writers() {
    let dir = TempDir::new("t1_f09_01");
    let clock = Arc::new(ManualClock::new(901));
    let opts = engine_opts(clock, 0x0901);
    let engine = Arc::new(open_engine(&dir, opts));

    let mut handles = Vec::new();
    for tid in 0..4usize {
        let eng = Arc::clone(&engine);
        handles.push(thread::spawn(move || {
            for i in 0..250u64 {
                let k = format!("t{tid}_{i:03}").into_bytes();
                let v = payload((tid as u64) * 10_000 + i, 64);
                eng.put(k, v).unwrap();
            }
        }));
    }
    for h in handles {
        h.join().expect("writer thread panicked");
    }

    let mut expected = BTreeMap::new();
    for tid in 0..4usize {
        for i in 0..250u64 {
            expected.insert(
                format!("t{tid}_{i:03}").into_bytes(),
                payload((tid as u64) * 10_000 + i, 64),
            );
        }
    }
    assert_engine_matches_map(&engine, &expected);

    unwrap_and_close(engine);
}

#[test]
fn t1_f09_02_concurrent_readers_writers_self_verifying() {
    let dir = TempDir::new("t1_f09_02");
    let clock = Arc::new(ManualClock::new(902));
    let mut opts = engine_opts(clock, 0x0902);
    opts.memtable_size_bytes = 16 * 1024;
    opts.enable_background_compaction = true;

    let engine = Arc::new(open_engine(&dir, opts));
    for key_id in 0..200u32 {
        engine
            .put(sv_key(key_id), encode_self_verifying(key_id, 0))
            .unwrap();
    }

    let stop = Arc::new(AtomicBool::new(false));
    let read_ops = Arc::new(AtomicUsize::new(0));

    let mut reader_handles = Vec::new();
    for rid in 0..2usize {
        let eng = Arc::clone(&engine);
        let stop_flag = Arc::clone(&stop);
        let counter = Arc::clone(&read_ops);
        reader_handles.push(thread::spawn(move || {
            let mut rng = SplitMix64::new(0x0902_AA00 + rid as u64);
            let mut local_ops = 0usize;
            while !stop_flag.load(Ordering::Acquire) || local_ops < 50 {
                let key_id = rng.gen_range_usize(260) as u32;
                if let Some(val) = eng.get(&sv_key(key_id)).unwrap() {
                    verify_self_verifying(key_id, &val);
                }
                if local_ops.is_multiple_of(8) {
                    let start = sv_key(rng.gen_range_usize(150) as u32);
                    let end = sv_key(150 + rng.gen_range_usize(120) as u32);
                    let rows = eng.scan(&start, &end).unwrap();
                    assert_strictly_ascending_unique(&rows);
                    for (k, v) in rows {
                        let id = parse_sv_key(&k).expect("unexpected key format in scan");
                        verify_self_verifying(id, &v);
                    }
                }
                local_ops += 1;
            }
            counter.fetch_add(local_ops, Ordering::Relaxed);
        }));
    }

    let mut writer_handles = Vec::new();
    for wid in 0..2usize {
        let eng = Arc::clone(&engine);
        writer_handles.push(thread::spawn(move || {
            let mut rng = SplitMix64::new(0x0902_BB00 + wid as u64);
            for iter in 1..=300u64 {
                let key_id = rng.gen_range_usize(260) as u32;
                let version = ((wid as u64) << 32) | iter;
                eng.put(sv_key(key_id), encode_self_verifying(key_id, version))
                    .unwrap();
            }
        }));
    }

    for h in writer_handles {
        h.join().expect("writer thread panicked");
    }
    stop.store(true, Ordering::Release);
    for h in reader_handles {
        h.join().expect("reader thread panicked");
    }
    assert!(read_ops.load(Ordering::Relaxed) >= 100);

    // Final scan integrity check.
    let final_rows = engine.scan_all().unwrap();
    assert_strictly_ascending_unique(&final_rows);
    for (k, v) in final_rows {
        let id = parse_sv_key(&k).expect("unexpected key format in final scan");
        verify_self_verifying(id, &v);
    }

    unwrap_and_close(engine);
}

#[test]
fn t1_f09_03_concurrent_writers_and_flush_loop() {
    let dir = TempDir::new("t1_f09_03");
    let clock = Arc::new(ManualClock::new(903));
    let mut opts = engine_opts(clock, 0x0903);
    opts.memtable_size_bytes = 8 * 1024;
    opts.enable_background_compaction = true;

    let engine = Arc::new(open_engine(&dir, opts.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let flushes_called = Arc::new(AtomicUsize::new(0));

    let flusher = {
        let eng = Arc::clone(&engine);
        let stop_flag = Arc::clone(&stop);
        let counter = Arc::clone(&flushes_called);
        thread::spawn(move || {
            while !stop_flag.load(Ordering::Acquire) {
                eng.flush().unwrap();
                counter.fetch_add(1, Ordering::Relaxed);
                thread::yield_now();
            }
        })
    };

    let mut writers = Vec::new();
    for tid in 0..3usize {
        let eng = Arc::clone(&engine);
        writers.push(thread::spawn(move || {
            for i in 0..150u64 {
                let k = format!("wf_{tid}_{i:04}").into_bytes();
                let v = payload((tid as u64) * 5000 + i, 128);
                eng.put(k, v).unwrap();
            }
        }));
    }

    for h in writers {
        h.join().expect("writer thread panicked");
    }
    stop.store(true, Ordering::Release);
    flusher.join().expect("flusher thread panicked");
    assert!(flushes_called.load(Ordering::Relaxed) >= 1);

    unwrap_and_close(engine);

    let mut expected = BTreeMap::new();
    for tid in 0..3usize {
        for i in 0..150u64 {
            expected.insert(
                format!("wf_{tid}_{i:04}").into_bytes(),
                payload((tid as u64) * 5000 + i, 128),
            );
        }
    }
    let reopened = open_engine(&dir, opts);
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
}

#[test]
fn t1_f09_04_concurrent_compact_with_rw_workers() {
    let dir = TempDir::new("t1_f09_04");
    let clock = Arc::new(ManualClock::new(904));
    let mut opts = engine_opts(clock, 0x0904);
    opts.memtable_size_bytes = 8 * 1024;
    opts.l0_compaction_trigger = 2;
    opts.enable_background_compaction = true;

    let engine = Arc::new(open_engine(&dir, opts.clone()));
    for i in 0..120u64 {
        engine
            .put(format!("base_{i:04}").into_bytes(), payload(i, 128))
            .unwrap();
    }
    engine.flush().unwrap();
    let init_stats = engine.stats();

    let stop = Arc::new(AtomicBool::new(false));
    let mut workers = Vec::new();

    for tid in 0..2usize {
        let eng = Arc::clone(&engine);
        let stop_flag = Arc::clone(&stop);
        workers.push(thread::spawn(move || {
            let mut rng = SplitMix64::new(0x0904_0000 + tid as u64);
            let mut iters = 0usize;
            while !stop_flag.load(Ordering::Acquire) || iters < 30 {
                let idx = rng.gen_range_usize(120) as u64;
                let k = format!("base_{idx:04}").into_bytes();
                assert_eq!(
                    eng.get(&k).unwrap().as_deref(),
                    Some(payload(idx, 128).as_slice())
                );
                if iters.is_multiple_of(5) {
                    let rows = eng.scan(b"base_", b"base`").unwrap();
                    assert_strictly_ascending_unique(&rows);
                    assert_eq!(rows.len(), 120);
                }
                iters += 1;
            }
        }));
    }

    let writer = {
        let eng = Arc::clone(&engine);
        thread::spawn(move || {
            for i in 0..160u64 {
                eng.put(format!("dyn_{i:04}").into_bytes(), payload(10_000 + i, 128))
                    .unwrap();
            }
        })
    };

    for round in 0..2u64 {
        engine
            .put(
                format!("trig_{round}").into_bytes(),
                payload(99_000 + round, 256),
            )
            .unwrap();
        engine.flush().unwrap();
        engine.compact().unwrap();
    }

    writer.join().expect("writer thread panicked");
    stop.store(true, Ordering::Release);
    for h in workers {
        h.join().expect("reader thread panicked");
    }

    let after_stats = engine.stats();
    assert!(
        after_stats.compactions_completed > init_stats.compactions_completed,
        "expected compaction progress: init={init_stats:?}, after={after_stats:?}"
    );

    let mut expected = BTreeMap::new();
    for i in 0..120u64 {
        expected.insert(format!("base_{i:04}").into_bytes(), payload(i, 128));
    }
    for i in 0..160u64 {
        expected.insert(format!("dyn_{i:04}").into_bytes(), payload(10_000 + i, 128));
    }
    for round in 0..2u64 {
        expected.insert(
            format!("trig_{round}").into_bytes(),
            payload(99_000 + round, 256),
        );
    }
    assert_engine_matches_map(&engine, &expected);

    unwrap_and_close(engine);
}

#[test]
fn t1_f09_05_clean_close_joins_background_compaction() {
    let dir = TempDir::new("t1_f09_05");
    let clock = Arc::new(ManualClock::new(905));
    let mut opts = engine_opts(clock, 0x0905);
    opts.memtable_size_bytes = 4 * 1024;
    opts.l0_compaction_trigger = 2;
    opts.enable_background_compaction = true;

    let engine = Arc::new(open_engine(&dir, opts.clone()));
    let mut handles = Vec::new();
    for tid in 0..4usize {
        let eng = Arc::clone(&engine);
        handles.push(thread::spawn(move || {
            for i in 0..80u64 {
                let k = format!("bg_{tid}_{i:03}").into_bytes();
                let v = payload((tid as u64) * 1000 + i, 128);
                eng.put(k.clone(), v.clone()).unwrap();
                assert_eq!(eng.get(&k).unwrap().as_deref(), Some(v.as_slice()));
            }
        }));
    }
    for h in handles {
        h.join().expect("worker thread panicked");
    }

    unwrap_and_close(engine);

    let mut expected = BTreeMap::new();
    for tid in 0..4usize {
        for i in 0..80u64 {
            expected.insert(
                format!("bg_{tid}_{i:03}").into_bytes(),
                payload((tid as u64) * 1000 + i, 128),
            );
        }
    }
    let reopened = open_engine(&dir, opts);
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
}

// ---------------------------------------------------------------------------
// F10: DST Readiness (ManualClock, Monotonic SequenceNumber, rng_seed)
// ---------------------------------------------------------------------------

#[test]
fn t1_f10_01_manual_clock_lifecycle() {
    let dir = TempDir::new("t1_f10_01");
    let clock = Arc::new(ManualClock::new(1000));
    let opts = engine_opts(clock.clone(), 0x1001);

    let mut expected = BTreeMap::new();
    let engine = open_engine(&dir, opts.clone());
    for i in 0..25u64 {
        let k = format!("clk_{i:02}").into_bytes();
        let v = payload(i, 64);
        engine.put(k.clone(), v.clone()).unwrap();
        expected.insert(k, v);
    }
    clock.set(5000);
    assert_eq!(clock.now(), 5000);
    engine.flush().unwrap();
    engine.compact().unwrap();
    engine.close().unwrap();

    let reopened = open_engine(&dir, opts);
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
}

#[test]
fn t1_f10_02_monotonic_next_seq_on_mutations_only() {
    let dir = TempDir::new("t1_f10_02");
    let clock = Arc::new(ManualClock::new(1002));
    let mut opts = engine_opts(clock, 0x1002);
    opts.enable_background_compaction = false;

    let engine = open_engine(&dir, opts);
    let mut prev_seq = engine.stats().next_seq;

    for i in 0..20u64 {
        if i % 2 == 0 {
            engine
                .put(format!("s_{i:02}").into_bytes(), payload(i, 16))
                .unwrap();
        } else if i % 4 == 1 {
            // Delete live key from previous step.
            engine.delete(format!("s_{:02}", i - 1).as_bytes()).unwrap();
        } else {
            // Blind tombstone on absent key must still advance sequence number.
            engine.delete(format!("absent_{i:02}").as_bytes()).unwrap();
        }

        let after_mut = engine.stats().next_seq;
        assert!(
            after_mut > prev_seq,
            "step {i}: expected next_seq to strictly increase ({after_mut} <= {prev_seq})"
        );
        prev_seq = after_mut;

        // Read/scan must NOT increment next_seq.
        let _ = engine.get(format!("s_{i:02}").as_bytes()).unwrap();
        let _ = engine.scan(b"s_", b"s`").unwrap();
        assert_eq!(
            engine.stats().next_seq,
            prev_seq,
            "step {i}: read/scan mutated next_seq"
        );
    }
    engine.close().unwrap();
}

#[test]
fn t1_f10_03_identical_seed_and_clock_yields_identical_state() {
    let run = |tag: &str| {
        let dir = TempDir::new(tag);
        let clock = Arc::new(ManualClock::new(0));
        let mut opts = engine_opts(clock.clone(), 42);
        opts.enable_background_compaction = false;

        let engine = open_engine(&dir, opts);
        let mut rng = SplitMix64::new(0x1003);
        for i in 0..80u64 {
            clock.advance(10);
            let k = format!("det_{:02}", rng.gen_range_usize(25)).into_bytes();
            if rng.gen_bool(1, 4) {
                engine.delete(&k).unwrap();
            } else {
                engine.put(k, payload(i, 64)).unwrap();
            }
            if i == 25 || i == 55 {
                engine.flush().unwrap();
            }
            if i == 70 {
                engine.compact().unwrap();
            }
        }
        let rows = engine.scan_all().unwrap();
        let stats = engine.stats();
        engine.close().unwrap();
        (rows, stats)
    };

    let (rows_a, stats_a) = run("t1_f10_03_a");
    let (rows_b, stats_b) = run("t1_f10_03_b");
    assert_eq!(rows_a, rows_b);
    assert_eq!(stats_a.next_seq, stats_b.next_seq);
    assert_eq!(stats_a.level_file_counts, stats_b.level_file_counts);
    assert_eq!(stats_a.flushes_completed, stats_b.flushes_completed);
}

#[test]
fn t1_f10_04_next_seq_persists_monotonically_across_reopen() {
    let dir = TempDir::new("t1_f10_04");
    let clock = Arc::new(ManualClock::new(1004));
    let mut opts = engine_opts(clock, 0xDEAD_BEEF_CAFE_BABE);
    opts.enable_background_compaction = false;

    let pre_seq = {
        let engine = open_engine(&dir, opts.clone());
        for i in 0..500u64 {
            engine
                .put(format!("seq_{i:04}").into_bytes(), payload(i, 32))
                .unwrap();
        }
        engine.flush().unwrap();
        let s = engine.stats().next_seq;
        engine.close().unwrap();
        s
    };

    let reopened = open_engine(&dir, opts);
    let post_seq = reopened.stats().next_seq;
    assert!(
        post_seq >= pre_seq,
        "next_seq regressed across reopen: pre={pre_seq}, post={post_seq}"
    );
    reopened
        .put(b"after_reopen".to_vec(), b"ok".to_vec())
        .unwrap();
    assert!(reopened.stats().next_seq > post_seq);
    reopened.close().unwrap();
}

#[test]
fn t1_f10_05_distinct_rng_seeds_identical_kv_semantics() {
    let run = |tag: &str, seed: u64| {
        let dir = TempDir::new(tag);
        let clock = Arc::new(ManualClock::new(0));
        let mut opts = engine_opts(clock, seed);
        opts.enable_background_compaction = false;

        let engine = open_engine(&dir, opts);
        let mut rng = SplitMix64::new(0x1005);
        for i in 0..120u64 {
            let k = format!("sd_{:02}", rng.gen_range_usize(40)).into_bytes();
            if rng.gen_bool(1, 3) {
                engine.delete(&k).unwrap();
            } else {
                engine.put(k, payload(0x1005 + i, 48)).unwrap();
            }
            if i == 50 {
                engine.flush().unwrap();
            }
        }
        let rows = engine.scan_all().unwrap();
        let next_seq = engine.stats().next_seq;
        let sample = engine.get(b"sd_05").unwrap();
        engine.close().unwrap();
        (rows, next_seq, sample)
    };

    let (rows_1, seq_1, sample_1) = run("t1_f10_05_s1", 1);
    let (rows_2, seq_2, sample_2) = run("t1_f10_05_s2", 999_999);
    assert_eq!(rows_1, rows_2);
    assert_eq!(seq_1, seq_2);
    assert_eq!(sample_1, sample_2);
}

// ===========================================================================
// Tier 2 — Boundary & Corner Cases (13 specs)
// ===========================================================================

#[test]
fn t2_f07_05_cache_and_bloom_disabled_then_reopen_with_bloom() {
    let dir = TempDir::new("t2_f07_05");
    let clock = Arc::new(ManualClock::new(2075));
    let mut opts = engine_opts(clock.clone(), 0x2075);
    opts.block_cache_bytes = 0;
    opts.bloom_bits_per_key = 0;
    opts.enable_background_compaction = false;

    let mut expected = BTreeMap::new();
    for i in 0..60u64 {
        expected.insert(format!("nb_{i:03}").into_bytes(), payload(0x2075 + i, 128));
    }

    {
        let engine = open_engine(&dir, opts.clone());
        for (k, v) in &expected {
            engine.put(k.clone(), v.clone()).unwrap();
        }
        engine.flush().unwrap();
        assert_engine_matches_map(&engine, &expected);
        let st = engine.stats();
        assert_eq!(st.cache_bytes_used, 0);
        assert_eq!(st.cache_hits, 0);
        // Per BlockCache contract: get() with capacity 0 still increments cache_misses.
        assert!(st.cache_misses > 0);
        engine.close().unwrap();
    }

    // Reopen same bloom-less SSTables with bloom_bits_per_key: 10 (cache still 0).
    opts.bloom_bits_per_key = 10;
    let engine = open_engine(&dir, opts.clone());
    assert_engine_matches_map(&engine, &expected);
    let st = engine.stats();
    assert_eq!(st.cache_bytes_used, 0);
    assert_eq!(st.cache_hits, 0);
    engine.close().unwrap();

    // Reopen with cache enabled too.
    opts.block_cache_bytes = 1 << 20;
    let engine = open_engine(&dir, opts);
    assert_engine_matches_map(&engine, &expected);
    engine.close().unwrap();
}

#[test]
fn t2_f07_06_oversized_value_exceeding_block_and_cache_budget() {
    let dir = TempDir::new("t2_f07_06");
    let clock = Arc::new(ManualClock::new(2076));
    let mut opts = engine_opts(clock, 0x2076);
    opts.block_size_bytes = 4 * 1024;
    opts.block_cache_bytes = 8 * 1024;
    opts.memtable_size_bytes = 256 * 1024;
    opts.enable_background_compaction = false;

    let key = b"huge_val".to_vec();
    let val = payload(0x2076, 64 * 1024);

    {
        let engine = open_engine(&dir, opts.clone());
        engine.put(key.clone(), val.clone()).unwrap();
        engine.flush().unwrap();
        engine.close().unwrap();
    }

    let engine = open_engine(&dir, opts);
    assert_eq!(engine.get(&key).unwrap().as_deref(), Some(val.as_slice()));
    assert_eq!(engine.get(&key).unwrap().as_deref(), Some(val.as_slice()));
    let st = engine.stats();
    assert!(
        st.cache_bytes_used <= 8 * 1024,
        "oversized block exceeded cache budget: {} > 8192",
        st.cache_bytes_used
    );
    assert_eq!(
        st.cache_hits, 0,
        "oversized block (> capacity_bytes) must not be cached"
    );
    assert!(
        st.cache_misses >= 2,
        "expected both reads to miss BlockCache: {st:?}"
    );
    engine.close().unwrap();
}

#[test]
fn t2_f08_05_compact_empty_memtable_only_and_repeated() {
    let dir = TempDir::new("t2_f08_05");
    let clock = Arc::new(ManualClock::new(2085));
    let mut opts = engine_opts(clock, 0x2085);
    opts.enable_background_compaction = false;

    let engine = open_engine(&dir, opts);
    // (a) Empty DB.
    engine.compact().unwrap();
    assert_eq!(engine.scan_all().unwrap(), vec![]);
    assert_eq!(sst_count_on_disk(&dir), 0);

    // (b) MemTable-only data (no SSTs before compact()).
    let mut expected = BTreeMap::new();
    for i in 0..15u64 {
        let k = format!("mem_{i:02}").into_bytes();
        let v = payload(0x2085 + i, 48);
        engine.put(k.clone(), v.clone()).unwrap();
        expected.insert(k, v);
    }
    assert_eq!(sst_count_on_disk(&dir), 0);
    engine.compact().unwrap();
    assert_engine_matches_map(&engine, &expected);

    // (c) Already-compacted DB compacted 3 times consecutively.
    for _ in 0..3 {
        engine.compact().unwrap();
        assert_engine_matches_map(&engine, &expected);
    }
    engine.close().unwrap();
}

#[test]
fn t2_f09_01_tiny_memtable_backpressure_and_sync_fallback() {
    for (tag, bg_enabled) in [("t2_f09_01_bg_on", true), ("t2_f09_01_bg_off", false)] {
        let dir = TempDir::new(tag);
        let clock = Arc::new(ManualClock::new(2091));
        let mut opts = engine_opts(clock, 0x2091);
        opts.memtable_size_bytes = 512;
        opts.max_immutable_memtables = 1;
        opts.l0_compaction_trigger = 2;
        opts.enable_background_compaction = bg_enabled;

        let engine = Arc::new(open_engine(&dir, opts.clone()));
        let mut handles = Vec::new();
        for tid in 0..4usize {
            let eng = Arc::clone(&engine);
            handles.push(thread::spawn(move || {
                for i in 0..60u64 {
                    let k = format!("bp_{tid}_{i:03}").into_bytes();
                    let v = payload((tid as u64) * 1000 + i, 256);
                    eng.put(k, v).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().expect("backpressure writer thread panicked");
        }

        unwrap_and_close(engine);

        let mut expected = BTreeMap::new();
        for tid in 0..4usize {
            for i in 0..60u64 {
                expected.insert(
                    format!("bp_{tid}_{i:03}").into_bytes(),
                    payload((tid as u64) * 1000 + i, 256),
                );
            }
        }
        let reopened = open_engine(&dir, opts);
        assert_engine_matches_map(&reopened, &expected);
        reopened.close().unwrap();
    }
}

#[test]
fn t2_f09_02_hot_key_contention_eight_threads() {
    let dir = TempDir::new("t2_f09_02");
    let clock = Arc::new(ManualClock::new(2092));
    let mut opts = engine_opts(clock, 0x2092);
    opts.memtable_size_bytes = 8 * 1024;
    opts.enable_background_compaction = true;

    let engine = Arc::new(open_engine(&dir, opts));
    let mut handles = Vec::new();
    for tid in 0..8usize {
        let eng = Arc::clone(&engine);
        handles.push(thread::spawn(move || {
            for i in 0..200usize {
                if (i + tid) % 3 == 0 {
                    eng.delete(b"hot").unwrap();
                } else {
                    eng.put(b"hot".to_vec(), hot_value(tid, i)).unwrap();
                }
                if i % 5 == 0 {
                    if let Some(val) = eng.get(b"hot").unwrap() {
                        verify_hot_value(&val);
                    }
                }
            }
        }));
    }
    for h in handles {
        h.join().expect("hot-key worker panicked");
    }

    if let Some(val) = engine.get(b"hot").unwrap() {
        verify_hot_value(&val);
    }

    unwrap_and_close(engine);
}

#[test]
fn t2_f09_03_concurrent_flush_and_compact_storm() {
    let dir = TempDir::new("t2_f09_03");
    let clock = Arc::new(ManualClock::new(2093));
    let mut opts = engine_opts(clock, 0x2093);
    opts.memtable_size_bytes = 4 * 1024;
    opts.l0_compaction_trigger = 2;
    opts.enable_background_compaction = true;

    let engine = Arc::new(open_engine(&dir, opts.clone()));
    let stop = Arc::new(AtomicBool::new(false));

    let mut storm_handles = Vec::new();
    for _ in 0..4usize {
        let eng = Arc::clone(&engine);
        let stop_flag = Arc::clone(&stop);
        storm_handles.push(thread::spawn(move || {
            let mut count = 0usize;
            while !stop_flag.load(Ordering::Acquire) || count < 2 {
                eng.flush().unwrap();
                count += 1;
                thread::yield_now();
            }
        }));
    }
    for _ in 0..2usize {
        let eng = Arc::clone(&engine);
        let stop_flag = Arc::clone(&stop);
        storm_handles.push(thread::spawn(move || {
            let mut count = 0usize;
            while !stop_flag.load(Ordering::Acquire) || count < 2 {
                eng.compact().unwrap();
                count += 1;
                thread::yield_now();
            }
        }));
    }

    let mut writers = Vec::new();
    for tid in 0..2usize {
        let eng = Arc::clone(&engine);
        writers.push(thread::spawn(move || {
            for i in 0..100u64 {
                let k = format!("st_{tid}_{i:03}").into_bytes();
                let v = payload((tid as u64) * 5000 + i, 128);
                eng.put(k, v).unwrap();
            }
        }));
    }

    for h in writers {
        h.join().expect("writer thread panicked");
    }
    stop.store(true, Ordering::Release);
    for h in storm_handles {
        h.join().expect("flush/compact storm thread panicked");
    }

    let mut expected = BTreeMap::new();
    for tid in 0..2usize {
        for i in 0..100u64 {
            expected.insert(
                format!("st_{tid}_{i:03}").into_bytes(),
                payload((tid as u64) * 5000 + i, 128),
            );
        }
    }
    assert_engine_matches_map(&engine, &expected);

    unwrap_and_close(engine);
}

#[test]
fn t2_f09_04_drop_without_close_recovers_synced_concurrent_writes() {
    let dir = TempDir::new("t2_f09_04");
    let clock = Arc::new(ManualClock::new(2094));
    let mut opts = engine_opts(clock, 0x2094);
    opts.memtable_size_bytes = 4 * 1024;
    opts.sync_on_write = true;
    opts.enable_background_compaction = true;

    {
        let engine = Arc::new(open_engine(&dir, opts.clone()));
        let mut handles = Vec::new();
        for tid in 0..4usize {
            let eng = Arc::clone(&engine);
            handles.push(thread::spawn(move || {
                for i in 0..30u64 {
                    let k = format!("dr_{tid}_{i:03}").into_bytes();
                    let v = payload((tid as u64) * 1000 + i, 128);
                    eng.put(k, v).unwrap();
                }
            }));
        }
        // Join ALL workers and drop worker Arc clones BEFORE dropping the final Arc (no dual-open).
        for h in handles {
            h.join().expect("writer thread panicked");
        }
        assert_eq!(Arc::strong_count(&engine), 1);
        drop(engine);
    }

    let mut expected = BTreeMap::new();
    for tid in 0..4usize {
        for i in 0..30u64 {
            expected.insert(
                format!("dr_{tid}_{i:03}").into_bytes(),
                payload((tid as u64) * 1000 + i, 128),
            );
        }
    }
    let reopened = open_engine(&dir, opts);
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
}

#[test]
fn t2_f09_05_rapid_open_put_drop_with_background_compaction() {
    let dir = TempDir::new("t2_f09_05");
    let clock = Arc::new(ManualClock::new(2095));
    let mut opts = engine_opts(clock, 0x2095);
    opts.enable_background_compaction = true;

    let mut expected = BTreeMap::new();
    for iter in 0..20u64 {
        let engine = open_engine(&dir, opts.clone());
        let k = format!("rap_{iter:02}").into_bytes();
        let v = payload(0x2095 + iter, 64);
        engine.put(k.clone(), v.clone()).unwrap();
        expected.insert(k, v);
        drop(engine);
    }

    let reopened = open_engine(&dir, opts);
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
}

#[test]
fn t2_f10_01_manual_clock_u64_max_no_overflow() {
    let dir = TempDir::new("t2_f10_01");
    // Never call ManualClock::advance() on u64::MAX (unchecked addition panics in debug).
    let clock = Arc::new(ManualClock::new(u64::MAX));
    let opts = engine_opts(clock, 0x2101);

    let mut expected = BTreeMap::new();
    {
        let engine = open_engine(&dir, opts.clone());
        for i in 0..20u64 {
            let k = format!("max_{i:02}").into_bytes();
            let v = payload(i, 64);
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        engine.flush().unwrap();
        engine.compact().unwrap();
        engine.close().unwrap();
    }

    let reopened = open_engine(&dir, opts);
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
}

#[test]
fn t2_f10_02_manual_clock_epoch_zero() {
    let dir = TempDir::new("t2_f10_02");
    let clock = Arc::new(ManualClock::new(0));
    let opts = engine_opts(clock, 0x2102);

    let mut expected = BTreeMap::new();
    {
        let engine = open_engine(&dir, opts.clone());
        for i in 0..20u64 {
            let k = format!("zero_{i:02}").into_bytes();
            let v = payload(0x2102 + i, 64);
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        engine.flush().unwrap();
        engine.compact().unwrap();
        engine.close().unwrap();
    }

    let reopened = open_engine(&dir, opts);
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
}

#[test]
fn t2_f10_03_backward_clock_jump_respects_sequence_order() {
    let dir = TempDir::new("t2_f10_03");
    let clock = Arc::new(ManualClock::new(10_000));
    let mut opts = engine_opts(clock.clone(), 0x2103);
    opts.enable_background_compaction = false;

    {
        let engine = open_engine(&dir, opts.clone());
        engine.put(b"k".to_vec(), b"v1".to_vec()).unwrap();
        engine.put(b"k2".to_vec(), b"alive".to_vec()).unwrap();

        clock.set(5);
        engine.put(b"k".to_vec(), b"v2".to_vec()).unwrap();

        clock.set(0);
        engine.delete(b"k2").unwrap();
        engine.flush().unwrap();
        engine.close().unwrap();
    }

    let reopened = open_engine(&dir, opts);
    assert_eq!(
        reopened.get(b"k").unwrap().as_deref(),
        Some(b"v2".as_slice())
    );
    assert_eq!(reopened.get(b"k2").unwrap(), None);
    reopened.close().unwrap();
}

#[test]
fn t2_f10_04_degenerate_zero_rng_seed() {
    let dir = TempDir::new("t2_f10_04");
    let clock = Arc::new(ManualClock::new(2104));
    let mut opts = engine_opts(clock, 0);
    opts.enable_background_compaction = false;

    let engine = open_engine(&dir, opts);
    let mut expected = BTreeMap::new();
    // Insert 1,000 keys in reverse order.
    for i in (0..1000u64).rev() {
        let k = format!("z_{i:04}").into_bytes();
        let v = payload(0x2104 + i, 32);
        engine.put(k.clone(), v.clone()).unwrap();
        expected.insert(k, v);
    }
    engine.flush().unwrap();
    assert_engine_matches_map(&engine, &expected);
    engine.close().unwrap();
}

#[test]
fn t2_f10_05_max_rng_seed() {
    let dir = TempDir::new("t2_f10_05");
    let clock = Arc::new(ManualClock::new(2105));
    let opts = engine_opts(clock, u64::MAX);

    let mut expected = BTreeMap::new();
    {
        let engine = open_engine(&dir, opts.clone());
        for i in 0..80u64 {
            let k = format!("um_{i:03}").into_bytes();
            let v = payload(0x2105 + i, 64);
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        engine.flush().unwrap();
        engine.compact().unwrap();
        engine.close().unwrap();
    }

    let reopened = open_engine(&dir, opts);
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
}

// ===========================================================================
// Tier 3 — Cross-Feature Combinations (10 specs)
// ===========================================================================

#[test]
fn t3_02_concurrent_writes_freeze_scan_and_implicit_drop_reopen() {
    let dir = TempDir::new("t3_02");
    let clock = Arc::new(ManualClock::new(3002));
    let mut opts = engine_opts(clock, 0x3002);
    opts.memtable_size_bytes = 4 * 1024;
    opts.sync_on_write = true;
    opts.enable_background_compaction = true;

    let stop = Arc::new(AtomicBool::new(false));
    {
        let engine = Arc::new(open_engine(&dir, opts.clone()));

        let mut scanners = Vec::new();
        for _ in 0..2usize {
            let eng = Arc::clone(&engine);
            let stop_flag = Arc::clone(&stop);
            scanners.push(thread::spawn(move || {
                while !stop_flag.load(Ordering::Acquire) {
                    let rows = eng.scan_all().unwrap();
                    assert_strictly_ascending_unique(&rows);
                    for (k, v) in rows {
                        let id = parse_sv_key(&k).expect("unexpected key format during t3_02");
                        verify_self_verifying(id, &v);
                    }
                    thread::yield_now();
                }
            }));
        }

        let mut writers = Vec::new();
        for tid in 0..2usize {
            let eng = Arc::clone(&engine);
            writers.push(thread::spawn(move || {
                for i in 0..100u32 {
                    let id = (tid as u32) * 100 + i;
                    eng.put(sv_key(id), encode_self_verifying(id, i as u64 + 1))
                        .unwrap();
                }
            }));
        }

        for h in writers {
            h.join().expect("writer thread panicked");
        }
        stop.store(true, Ordering::Release);
        for h in scanners {
            h.join().expect("scanner thread panicked");
        }
        // Implicit drop without flush() or close(); zero dual-open.
        assert_eq!(Arc::strong_count(&engine), 1);
        drop(engine);
    }

    let reopened = open_engine(&dir, opts);
    let rows = reopened.scan_all().unwrap();
    assert_eq!(rows.len(), 200);
    assert_strictly_ascending_unique(&rows);
    for (k, v) in rows {
        let id = parse_sv_key(&k).expect("unexpected key after reopen");
        verify_self_verifying(id, &v);
    }
    reopened.close().unwrap();
}

#[test]
fn t3_03_bloom_cache_and_compaction_invalidation() {
    let dir = TempDir::new("t3_03");
    let clock = Arc::new(ManualClock::new(3003));
    let mut opts = engine_opts(clock, 0x3003);
    opts.block_size_bytes = 512;
    opts.block_cache_bytes = 8 * 1024;
    opts.bloom_bits_per_key = 10;
    opts.enable_background_compaction = false;

    let engine = open_engine(&dir, opts);
    let mut expected = BTreeMap::new();
    for batch in 0..4u64 {
        for i in 0..50u64 {
            let id = batch * 50 + i;
            let k = format!("ci_{id:04}").into_bytes();
            let v = payload(0x3003_0000 + id, 256);
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        engine.flush().unwrap();
    }

    // Warm cache on live keys and exercise Bloom misses on absent keys.
    for i in (0..200u64).step_by(2) {
        let k = format!("ci_{i:04}").into_bytes();
        assert_eq!(
            engine.get(&k).unwrap().as_deref(),
            expected.get(&k).map(Vec::as_slice)
        );
        let absent = format!("ci_{i:04}_nope").into_bytes();
        assert_eq!(engine.get(&absent).unwrap(), None);
    }

    // Delete half, flush, capture old SST paths, then compact.
    for i in 0..100u64 {
        let k = format!("ci_{i:04}").into_bytes();
        engine.delete(&k).unwrap();
        expected.remove(&k);
    }
    engine.flush().unwrap();
    let old_ssts: BTreeSet<_> = find_files_with_ext(dir.path(), "sst").into_iter().collect();
    assert!(old_ssts.len() >= 5);

    engine.compact().unwrap();
    let new_ssts: BTreeSet<_> = find_files_with_ext(dir.path(), "sst").into_iter().collect();
    for old in &old_ssts {
        assert!(
            !new_ssts.contains(old) && !old.exists(),
            "obsolete SSTable not removed after compaction: {}",
            old.display()
        );
    }

    // Query deleted and live keys after compaction.
    for i in 0..100u64 {
        assert_eq!(engine.get(format!("ci_{i:04}").as_bytes()).unwrap(), None);
    }
    assert_engine_matches_map(&engine, &expected);
    assert!(engine.stats().cache_bytes_used <= 8 * 1024);
    engine.close().unwrap();
}

#[test]
fn t3_05_manual_clock_multiple_backward_jumps() {
    let dir = TempDir::new("t3_05");
    let clock = Arc::new(ManualClock::new(1000));
    let mut opts = engine_opts(clock.clone(), 0x3005);
    opts.enable_background_compaction = false;

    let timestamps = [1000u64, 50, 0, 9999, 1];
    let mut expected = BTreeMap::new();
    {
        let engine = open_engine(&dir, opts.clone());
        for (phase, &ts) in timestamps.iter().enumerate() {
            clock.set(ts);
            let v = format!("phase_{phase}_ts_{ts}").into_bytes();
            engine.put(b"shared".to_vec(), v.clone()).unwrap();
            expected.insert(b"shared".to_vec(), v);

            let del_key = format!("del_at_{phase}").into_bytes();
            if phase == 0 {
                engine.put(del_key.clone(), b"born".to_vec()).unwrap();
                expected.insert(del_key, b"born".to_vec());
            } else if phase == 2 {
                engine.delete(b"del_at_0").unwrap();
                expected.remove(b"del_at_0".as_slice());
            } else if phase == 4 {
                engine
                    .put(b"del_at_0".to_vec(), b"reborn".to_vec())
                    .unwrap();
                expected.insert(b"del_at_0".to_vec(), b"reborn".to_vec());
            }
            engine.flush().unwrap();
        }
        engine.compact().unwrap();
        engine.close().unwrap();
    }

    let reopened = open_engine(&dir, opts);
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
}

#[test]
fn t3_07_multilevel_churn_bottommost_gc_and_reinsert() {
    let dir = TempDir::new("t3_07");
    let clock = Arc::new(ManualClock::new(3007));
    let mut opts = engine_opts(clock, 0x3007);
    opts.l0_compaction_trigger = 2;
    opts.l1_max_bytes = 16 * 1024;
    opts.max_levels = 4;
    opts.memtable_size_bytes = 16 * 1024;
    opts.enable_background_compaction = true;

    let mut expected = BTreeMap::new();
    {
        let engine = open_engine(&dir, opts.clone());
        for i in 0..240u64 {
            let k = format!("ch_{i:04}").into_bytes();
            let v = payload(0x3007_0000 + i, 256);
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
            if i % 60 == 59 {
                engine.flush().unwrap();
            }
        }
        for i in (0..180u64).step_by(2) {
            let k = format!("ch_{i:04}").into_bytes();
            engine.delete(&k).unwrap();
            expected.remove(&k);
        }
        engine.flush().unwrap();
        engine.close().unwrap();
    }

    {
        let engine = open_engine(&dir, opts.clone());
        assert_engine_matches_map(&engine, &expected);
        engine.compact().unwrap();
        assert_engine_matches_map(&engine, &expected);

        // Re-insert subset of deleted keys with new values.
        for i in (0..60u64).step_by(2) {
            let k = format!("ch_{i:04}").into_bytes();
            let v = payload(0x3007_FFFF + i, 256);
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        engine.flush().unwrap();
        engine.close().unwrap();
    }

    let reopened = open_engine(&dir, opts);
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
}

#[test]
fn t3_10_large_multiblock_values_overwritten_deleted_reclaimed() {
    let dir = TempDir::new("t3_10");
    let clock = Arc::new(ManualClock::new(3010));
    let mut opts = engine_opts(clock, 0x3010);
    opts.block_size_bytes = 4 * 1024;
    opts.memtable_size_bytes = 2 * 1024 * 1024;
    opts.enable_background_compaction = false;

    let peak_sst_bytes = {
        let engine = open_engine(&dir, opts.clone());
        // 16 keys × 64 KiB = 1 MiB per version, overwritten 3× across separate flushes.
        for ver in 0..3u64 {
            for i in 0..16u64 {
                let k = format!("lg_{i:02}").into_bytes();
                let v = payload(ver * 1000 + i, 64 * 1024);
                engine.put(k, v).unwrap();
            }
            engine.flush().unwrap();
        }
        for i in 0..16u64 {
            let k = format!("lg_{i:02}").into_bytes();
            assert_eq!(
                engine.get(&k).unwrap().as_deref(),
                Some(payload(2000 + i, 64 * 1024).as_slice())
            );
        }
        let peak = common::total_ext_bytes(dir.path(), "sst");
        assert!(
            peak >= 3 * 1024 * 1024,
            "unexpected small peak SST bytes: {peak}"
        );

        for i in 0..16u64 {
            engine.delete(format!("lg_{i:02}").as_bytes()).unwrap();
        }
        engine.flush().unwrap();
        engine.compact().unwrap();
        engine.close().unwrap();
        peak
    };

    let post_dir_bytes = common::total_dir_bytes(dir.path());
    assert!(
        post_dir_bytes < peak_sst_bytes / 10,
        "expected post-compaction disk bytes ({post_dir_bytes}) < 10% of peak SST ({peak_sst_bytes})"
    );

    let reopened = open_engine(&dir, opts);
    assert_eq!(reopened.scan_all().unwrap(), vec![]);
    reopened.close().unwrap();
}

#[test]
fn t3_13_close_vs_drop_alternating_with_bg_compaction() {
    let dir = TempDir::new("t3_13");
    let clock = Arc::new(ManualClock::new(3013));
    let mut opts = engine_opts(clock, 0x3013);
    opts.memtable_size_bytes = 4 * 1024;
    opts.l0_compaction_trigger = 2;
    opts.sync_on_write = true;
    opts.enable_background_compaction = true;

    let mut expected = BTreeMap::new();
    for cycle in 0..5u64 {
        let engine = open_engine(&dir, opts.clone());
        assert_engine_matches_map(&engine, &expected);
        for i in 0..25u64 {
            let k = format!("cd_{cycle}_{i:02}").into_bytes();
            let v = payload(cycle * 100 + i, 128);
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        if cycle % 2 == 0 {
            engine.close().unwrap();
        } else {
            drop(engine);
        }
    }

    let reopened = open_engine(&dir, opts);
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
}

#[test]
fn t3_14_lsm_stats_accounting_consistency() {
    let dir = TempDir::new("t3_14");
    let clock = Arc::new(ManualClock::new(3014));
    let mut opts = engine_opts(clock, 0x3014);
    opts.block_size_bytes = 512;
    opts.block_cache_bytes = 16 * 1024;
    opts.bloom_bits_per_key = 10;
    opts.memtable_size_bytes = 64 * 1024;
    opts.enable_background_compaction = false;

    let mut expected = BTreeMap::new();
    let seq_after_flush1 = {
        let engine = open_engine(&dir, opts.clone());
        let init = engine.stats();
        assert_eq!(init.active_memtable_bytes, 0);
        assert_eq!(init.flushes_completed, 0);
        assert_eq!(init.compactions_completed, 0);
        assert!(init.cache_bytes_used <= opts.block_cache_bytes);

        for i in 0..30u64 {
            let k = format!("st_{i:03}").into_bytes();
            let v = payload(0x3014 + i, 128);
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        let after_put = engine.stats();
        assert!(after_put.active_memtable_bytes > 0);
        assert!(after_put.next_seq > init.next_seq);

        engine.flush().unwrap();
        let after_flush = engine.stats();
        assert_eq!(after_flush.active_memtable_bytes, 0);
        assert!(after_flush.flushes_completed > init.flushes_completed);
        assert_level_counts_match_disk(&dir, &engine);
        engine.close().unwrap();
        after_flush.next_seq
    };

    // Reopen cold cache: verify miss then hit, second flush, compact, and disk parity.
    let pre_reopen_seq = {
        let engine = open_engine(&dir, opts.clone());
        let s0 = engine.stats();
        assert!(s0.next_seq >= seq_after_flush1);
        assert_level_counts_match_disk(&dir, &engine);

        let probe_key = b"st_005";
        assert_eq!(
            engine.get(probe_key).unwrap().as_deref(),
            expected.get(probe_key.as_slice()).map(Vec::as_slice)
        );
        let s1 = engine.stats();
        assert!(s1.cache_misses > s0.cache_misses);
        assert!(s1.cache_bytes_used <= opts.block_cache_bytes);

        assert_eq!(
            engine.get(probe_key).unwrap().as_deref(),
            expected.get(probe_key.as_slice()).map(Vec::as_slice)
        );
        let s2 = engine.stats();
        assert!(s2.cache_hits > s1.cache_hits);
        assert!(s2.cache_bytes_used <= opts.block_cache_bytes);

        for i in 30..60u64 {
            let k = format!("st_{i:03}").into_bytes();
            let v = payload(0x3014 + i, 128);
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        engine.flush().unwrap();
        let s3 = engine.stats();
        assert_eq!(s3.active_memtable_bytes, 0);
        assert!(s3.flushes_completed > s2.flushes_completed);
        assert_level_counts_match_disk(&dir, &engine);

        engine.compact().unwrap();
        let s4 = engine.stats();
        assert!(s4.compactions_completed > s3.compactions_completed);
        assert_level_counts_match_disk(&dir, &engine);
        assert!(s4.cache_bytes_used <= opts.block_cache_bytes);
        engine.close().unwrap();
        s4.next_seq
    };

    let reopened = open_engine(&dir, opts);
    assert!(reopened.stats().next_seq >= pre_reopen_seq);
    assert_level_counts_match_disk(&dir, &reopened);
    assert!(reopened.stats().cache_bytes_used <= 16 * 1024);
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
}

#[test]
fn t3_15_repeated_reopen_with_changing_options() {
    let dir = TempDir::new("t3_15");
    let clock = Arc::new(ManualClock::new(3015));

    let mut expected = BTreeMap::new();
    for i in 0..80u64 {
        expected.insert(format!("opt_{i:03}").into_bytes(), payload(0x3015 + i, 128));
    }

    // Open 1: large cache, bloom 10, bg off.
    {
        let mut opts = engine_opts(clock.clone(), 0x3015);
        opts.block_cache_bytes = 1 << 20;
        opts.bloom_bits_per_key = 10;
        opts.enable_background_compaction = false;
        let engine = open_engine(&dir, opts);
        for (k, v) in &expected {
            engine.put(k.clone(), v.clone()).unwrap();
        }
        engine.flush().unwrap();
        assert_engine_matches_map(&engine, &expected);
        engine.close().unwrap();
    }

    // Open 2: cache 0, bloom 0, bg on.
    {
        let mut opts = engine_opts(clock.clone(), 0x3015);
        opts.block_cache_bytes = 0;
        opts.bloom_bits_per_key = 0;
        opts.enable_background_compaction = true;
        let engine = open_engine(&dir, opts);
        assert_engine_matches_map(&engine, &expected);
        assert_eq!(engine.stats().cache_bytes_used, 0);
        engine.close().unwrap();
    }

    // Open 3: cache 4096, bloom 14, bg off.
    {
        let mut opts = engine_opts(clock, 0x3015);
        opts.block_cache_bytes = 4096;
        opts.bloom_bits_per_key = 14;
        opts.enable_background_compaction = false;
        let engine = open_engine(&dir, opts);
        assert_engine_matches_map(&engine, &expected);
        assert!(engine.stats().cache_bytes_used <= 4096);
        engine.close().unwrap();
    }
}

#[test]
fn t3_17_concurrent_bloom_and_cache_reads_during_compact() {
    let dir = TempDir::new("t3_17");
    let clock = Arc::new(ManualClock::new(3017));
    let mut opts = engine_opts(clock, 0x3017);
    opts.block_size_bytes = 512;
    opts.block_cache_bytes = 64 * 1024;
    opts.bloom_bits_per_key = 10;
    opts.l0_compaction_trigger = 2;
    opts.enable_background_compaction = false;

    let engine = Arc::new(open_engine(&dir, opts));
    let mut live = Vec::with_capacity(240);
    for batch in 0..4u64 {
        for i in 0..60u64 {
            let id = batch * 60 + i;
            let k = format!("live_{id:04}").into_bytes();
            let v = payload(0x3017_0000 + id, 256);
            engine.put(k.clone(), v.clone()).unwrap();
            live.push((k, v));
        }
        engine.flush().unwrap();
    }
    let live = Arc::new(live);

    let stop = Arc::new(AtomicBool::new(false));
    let mut readers = Vec::new();
    for rid in 0..4usize {
        let eng = Arc::clone(&engine);
        let live_ref = Arc::clone(&live);
        let stop_flag = Arc::clone(&stop);
        readers.push(thread::spawn(move || {
            let mut rng = SplitMix64::new(0x3017_AA00 + rid as u64);
            let mut ops = 0usize;
            while !stop_flag.load(Ordering::Acquire) || ops < 100 {
                let idx = rng.gen_range_usize(live_ref.len());
                let (ref k, ref v) = live_ref[idx];
                assert_eq!(
                    eng.get(k).unwrap().as_deref(),
                    Some(v.as_slice()),
                    "false negative or corrupt value for live key {k:?}"
                );
                let absent = format!("live_{idx:04}_absent").into_bytes();
                assert_eq!(eng.get(&absent).unwrap(), None);
                ops += 1;
            }
        }));
    }

    // Main thread triggers compaction passes while readers hammer live/absent keys.
    for round in 0..3u64 {
        engine
            .put(
                format!("zz_churn_{round}").into_bytes(),
                payload(0x3017_9000 + round, 256),
            )
            .unwrap();
        engine.flush().unwrap();
        engine.compact().unwrap();
    }

    stop.store(true, Ordering::Release);
    for h in readers {
        h.join().expect("reader thread panicked");
    }

    unwrap_and_close(engine);
}

#[test]
fn t3_20_overlapping_l0_seq_precedence_torture() {
    let dir = TempDir::new("t3_20");
    let clock = Arc::new(ManualClock::new(3020));
    let mut opts = engine_opts(clock, 0x3020);
    opts.l0_compaction_trigger = 100; // keep overlapping L0 SSTs until explicit compact()
    opts.memtable_size_bytes = 1024 * 1024;
    opts.block_size_bytes = 512;
    opts.enable_background_compaction = false;

    // Partition keys (incl. b"" and 0xFF-filled keys) into disjoint subsets terminating at each phase.
    let p1_only: Vec<Vec<u8>> = (0..10)
        .map(|i| format!("a_p1_{i:02}").into_bytes())
        .collect();
    let p2_over: Vec<Vec<u8>> = (0..10)
        .map(|i| format!("b_p2_{i:02}").into_bytes())
        .collect();
    let p3_del: Vec<Vec<u8>> = (0..10)
        .map(|i| format!("c_p3_{i:02}").into_bytes())
        .collect();
    let p4_empty: Vec<Vec<u8>> = (0..10)
        .map(|i| format!("d_p4_{i:02}").into_bytes())
        .collect();
    let p5_v3: Vec<Vec<u8>> = (0..10)
        .map(|i| format!("e_p5_{i:02}").into_bytes())
        .collect();
    let p6_reins: Vec<Vec<u8>> = (0..10)
        .map(|i| format!("f_p6_{i:02}").into_bytes())
        .collect();
    let edge_empty = b"".to_vec();
    let edge_ff8 = vec![0xFF; 8];
    let edge_ff16 = vec![0xFF; 16];

    let mut expected = BTreeMap::new();
    {
        let engine = open_engine(&dir, opts.clone());

        // Helper to apply put/delete and mirror into oracle.
        let do_put =
            |eng: &LsmEngine, map: &mut BTreeMap<Vec<u8>, Vec<u8>>, k: &[u8], v: Vec<u8>| {
                eng.put(k.to_vec(), v.clone()).unwrap();
                map.insert(k.to_vec(), v);
            };
        let do_del = |eng: &LsmEngine, map: &mut BTreeMap<Vec<u8>, Vec<u8>>, k: &[u8]| {
            eng.delete(k).unwrap();
            map.remove(k);
        };

        // Phase 1: initial put(v1) across all subsets + edge keys.
        for k in p1_only
            .iter()
            .chain(&p2_over)
            .chain(&p3_del)
            .chain(&p4_empty)
            .chain(&p5_v3)
            .chain(&p6_reins)
        {
            do_put(&engine, &mut expected, k, b"v1".to_vec());
        }
        do_put(&engine, &mut expected, &edge_empty, b"empty_v1".to_vec());
        do_put(&engine, &mut expected, &edge_ff8, b"ff8_v1".to_vec());
        do_put(&engine, &mut expected, &edge_ff16, b"ff16_v1".to_vec());
        engine.flush().unwrap();
        assert_engine_matches_map(&engine, &expected);

        // Phase 2: overwrite(v2) on p2..p5 + edge keys.
        for k in p2_over.iter().chain(&p3_del).chain(&p4_empty).chain(&p5_v3) {
            do_put(&engine, &mut expected, k, b"v2".to_vec());
        }
        do_put(&engine, &mut expected, &edge_empty, b"empty_v2".to_vec());
        do_put(&engine, &mut expected, &edge_ff8, b"".to_vec());
        engine.flush().unwrap();
        assert_engine_matches_map(&engine, &expected);

        // Phase 3: delete on p3, p4, p5, p6, edge_empty, edge_ff16.
        for k in p3_del
            .iter()
            .chain(&p4_empty)
            .chain(&p5_v3)
            .chain(&p6_reins)
        {
            do_del(&engine, &mut expected, k);
        }
        do_del(&engine, &mut expected, &edge_empty);
        do_del(&engine, &mut expected, &edge_ff16);
        engine.flush().unwrap();
        assert_engine_matches_map(&engine, &expected);

        // Phase 4: put(b"") after delete on p4, p5, edge_empty.
        for k in p4_empty.iter().chain(&p5_v3) {
            do_put(&engine, &mut expected, k, b"".to_vec());
        }
        do_put(&engine, &mut expected, &edge_empty, b"".to_vec());
        engine.flush().unwrap();
        assert_engine_matches_map(&engine, &expected);

        // Phase 5: put(v3) on p5, edge_ff16; delete edge_ff8.
        for k in &p5_v3 {
            do_put(&engine, &mut expected, k, b"v3".to_vec());
        }
        do_put(&engine, &mut expected, &edge_ff16, b"ff16_v3".to_vec());
        do_del(&engine, &mut expected, &edge_ff8);
        engine.flush().unwrap();
        assert_engine_matches_map(&engine, &expected);

        // Phase 6: put(v2)-after-delete on p6.
        for k in &p6_reins {
            do_put(&engine, &mut expected, k, b"v2_after_del".to_vec());
        }
        engine.flush().unwrap();

        // Pre-compaction verification with >= 6 overlapping L0 SSTs.
        assert!(
            engine.stats().level_file_counts[0] >= 6,
            "expected >= 6 overlapping L0 SSTs, got {:?}",
            engine.stats().level_file_counts
        );
        assert_engine_matches_map(&engine, &expected);

        // Post-compaction verification.
        engine.compact().unwrap();
        assert_eq!(engine.stats().level_file_counts[0], 0);
        assert_engine_matches_map(&engine, &expected);
        engine.close().unwrap();
    }

    // Post-reopen verification.
    let reopened = open_engine(&dir, opts);
    assert_engine_matches_map(&reopened, &expected);
    assert_eq!(reopened.get(&edge_empty).unwrap(), Some(vec![]));
    assert_eq!(reopened.get(&edge_ff8).unwrap(), None);
    assert_eq!(
        reopened.get(&edge_ff16).unwrap().as_deref(),
        Some(b"ff16_v3".as_slice())
    );
    reopened.close().unwrap();
}
