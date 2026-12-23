#![forbid(unsafe_code)]

//! Opaque-box E2E integration tests for StrataDB Phase 1 storage CRUD,
//! binary/empty keys & values, overwrite/tombstone semantics, range scans,
//! and flush/close/reopen lifecycles.
//!
//! Assigned specs (`TEST_INFRA.md`):
//! - Tier 1 (25): `T1-F01-01..05`, `T1-F02-01..05`, `T1-F03-01..05`,
//!   `T1-F04-01..05`, `T1-F05-01..05`
//! - Tier 2 (26): `T2-F01-01..05`, `T2-F02-01..05`, `T2-F03-01..06`,
//!   `T2-F04-01..05`, `T2-F05-01..05`
//! - Tier 3 (3): `T3-01`, `T3-08`, `T3-12`

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::ops::Bound;
use std::sync::Arc;

use strata_common::{ManualClock, StorageEngine, StrataError};
use strata_storage::{InMemoryEngine, LsmEngine, LsmOptions};

use common::{
    assert_engine_matches_map, fast_opts, find_files_with_ext, manual_clock_opts,
    oracle_scan_bounds, payload, SplitMix64, TempDir,
};

fn key_bytes(s: &str) -> Vec<u8> {
    s.as_bytes().to_vec()
}

fn val_bytes(s: &str) -> Vec<u8> {
    s.as_bytes().to_vec()
}

fn open_fast(dir: &std::path::Path, seed: u64) -> LsmEngine {
    LsmEngine::open_with_options(dir, manual_clock_opts(1_000, seed)).expect("open_fast failed")
}

fn expect_open_err(res: strata_common::Result<LsmEngine>, msg: &str) -> StrataError {
    match res {
        Ok(engine) => {
            let _ = engine.close();
            panic!("{msg}: expected Err, got Ok");
        }
        Err(err) => err,
    }
}

// ===========================================================================
// Tier 1 — F01: KV CRUD & StorageEngine Trait Parity
// ===========================================================================

#[test]
fn t1_f01_01_empty_db_get_and_scan() {
    let dir = TempDir::new("t1-f01-01");
    let engine = LsmEngine::open(dir.path()).expect("open empty db");
    assert_eq!(engine.get(b"missing").unwrap(), None);
    assert_eq!(engine.scan_all().unwrap(), Vec::new());
    engine.close().unwrap();
}

#[test]
fn t1_f01_02_put_and_get() {
    let dir = TempDir::new("t1-f01-02");
    let engine = open_fast(dir.path(), 0x10102);
    engine.put(key_bytes("k1"), val_bytes("v1")).unwrap();
    assert_eq!(engine.get(b"k1").unwrap(), Some(val_bytes("v1")));
    engine.close().unwrap();
}

#[test]
fn t1_f01_03_insert_50_ascii_keys_and_read_back() {
    let dir = TempDir::new("t1-f01-03");
    let engine = open_fast(dir.path(), 0x10103);
    for i in 0..50 {
        let k = format!("k{i:02}").into_bytes();
        let v = format!("val_{i:02}").into_bytes();
        engine.put(k, v).unwrap();
    }
    for i in 0..50 {
        let k = format!("k{i:02}").into_bytes();
        let v = format!("val_{i:02}").into_bytes();
        assert_eq!(engine.get(&k).unwrap(), Some(v));
    }
    assert_eq!(engine.get(b"k50").unwrap(), None);
    engine.close().unwrap();
}

#[test]
fn t1_f01_04_storage_engine_trait_parity_with_in_memory() {
    let dir = TempDir::new("t1-f01-04");
    let lsm = open_fast(dir.path(), 0x10104);
    let mem = InMemoryEngine::new();

    fn assert_send_sync<T: Send + Sync + ?Sized>(_: &T) {}
    let lsm_obj: &dyn StorageEngine = &lsm;
    let mem_obj: &dyn StorageEngine = &mem;
    assert_send_sync(lsm_obj);
    assert_send_sync(mem_obj);

    let pairs: &[(&dyn StorageEngine, &dyn StorageEngine)] = &[(lsm_obj, mem_obj)];
    for &(a, b) in pairs {
        assert_eq!(a.get(b"x").unwrap(), b.get(b"x").unwrap());
        assert_eq!(a.scan(b"a", b"z").unwrap(), b.scan(b"a", b"z").unwrap());

        a.put(key_bytes("alpha"), val_bytes("1")).unwrap();
        b.put(key_bytes("alpha"), val_bytes("1")).unwrap();
        a.put(key_bytes("beta"), val_bytes("2")).unwrap();
        b.put(key_bytes("beta"), val_bytes("2")).unwrap();
        a.put(key_bytes("gamma"), val_bytes("3")).unwrap();
        b.put(key_bytes("gamma"), val_bytes("3")).unwrap();

        assert_eq!(a.get(b"beta").unwrap(), b.get(b"beta").unwrap());
        assert_eq!(
            a.scan(b"alpha", b"gamma").unwrap(),
            b.scan(b"alpha", b"gamma").unwrap()
        );

        a.put(key_bytes("beta"), val_bytes("2_updated")).unwrap();
        b.put(key_bytes("beta"), val_bytes("2_updated")).unwrap();
        assert_eq!(a.get(b"beta").unwrap(), b.get(b"beta").unwrap());

        a.flush().unwrap();
        b.flush().unwrap();

        a.delete(b"alpha").unwrap();
        b.delete(b"alpha").unwrap();
        a.delete(b"nonexistent").unwrap();
        b.delete(b"nonexistent").unwrap();

        assert_eq!(a.get(b"alpha").unwrap(), b.get(b"alpha").unwrap());
        assert_eq!(
            a.scan(b"a", b"z\xff").unwrap(),
            b.scan(b"a", b"z\xff").unwrap()
        );

        a.flush().unwrap();
        b.flush().unwrap();
        assert_eq!(a.get(b"gamma").unwrap(), b.get(b"gamma").unwrap());
        assert_eq!(a.scan(b"", b"\xff").unwrap(), b.scan(b"", b"\xff").unwrap());
    }

    lsm.close().unwrap();
}

#[test]
fn t1_f01_05_delete_existing_and_missing_key() {
    let dir = TempDir::new("t1-f01-05");
    let engine = open_fast(dir.path(), 0x10105);
    engine.put(key_bytes("a"), val_bytes("1")).unwrap();
    assert_eq!(engine.get(b"a").unwrap(), Some(val_bytes("1")));
    engine.delete(b"a").unwrap();
    assert_eq!(engine.get(b"a").unwrap(), None);
    engine.delete(b"never_existed").unwrap();
    assert_eq!(engine.get(b"never_existed").unwrap(), None);
    engine.close().unwrap();
}

// ===========================================================================
// Tier 1 — F02: Binary & Empty Keys/Values
// ===========================================================================

#[test]
fn t1_f02_01_empty_key_round_trip() {
    let dir = TempDir::new("t1-f02-01");
    {
        let engine = open_fast(dir.path(), 0x10201);
        engine.put(Vec::new(), val_bytes("empty_key_val")).unwrap();
        assert_eq!(engine.get(b"").unwrap(), Some(val_bytes("empty_key_val")));
        engine.flush().unwrap();
        assert_eq!(engine.get(b"").unwrap(), Some(val_bytes("empty_key_val")));
        engine.close().unwrap();
    }
    let reopened = open_fast(dir.path(), 0x10201);
    assert_eq!(reopened.get(b"").unwrap(), Some(val_bytes("empty_key_val")));
    reopened.close().unwrap();
}

#[test]
fn t1_f02_02_empty_value_not_tombstone() {
    let dir = TempDir::new("t1-f02-02");
    {
        let engine = open_fast(dir.path(), 0x10202);
        engine.put(key_bytes("empty_val"), Vec::new()).unwrap();
        assert_eq!(engine.get(b"empty_val").unwrap(), Some(Vec::new()));
        engine.flush().unwrap();
        assert_eq!(engine.get(b"empty_val").unwrap(), Some(Vec::new()));
        engine.close().unwrap();
    }
    let reopened = open_fast(dir.path(), 0x10202);
    assert_eq!(reopened.get(b"empty_val").unwrap(), Some(Vec::new()));
    reopened.close().unwrap();
}

#[test]
fn t1_f02_03_empty_key_and_empty_value() {
    let dir = TempDir::new("t1-f02-03");
    {
        let engine = open_fast(dir.path(), 0x10203);
        engine.put(Vec::new(), Vec::new()).unwrap();
        engine.flush().unwrap();
        engine.compact().unwrap();
        engine.close().unwrap();
    }
    let reopened = open_fast(dir.path(), 0x10203);
    assert_eq!(reopened.get(b"").unwrap(), Some(Vec::new()));
    assert_eq!(reopened.scan_all().unwrap(), vec![(Vec::new(), Vec::new())]);
    reopened.close().unwrap();
}

#[test]
fn t1_f02_04_embedded_nul_and_control_bytes() {
    let dir = TempDir::new("t1-f02-04");
    let mut expected = BTreeMap::new();
    let entries: Vec<(&[u8], &[u8])> = vec![
        (b"\0\0\0", b"triple\0nul"),
        (b"a\0b", b"val\0with\0nul"),
        (b"a\tb", b"tab\tvalue\r\n"),
        (b"a\nb\rc", b"quote\"and'single"),
        (b"a\nb", b"newline\nkey"),
    ];
    {
        let engine = open_fast(dir.path(), 0x10204);
        for (k, v) in &entries {
            engine.put(k.to_vec(), v.to_vec()).unwrap();
            expected.insert(k.to_vec(), v.to_vec());
        }
        assert_engine_matches_map(&engine, &expected);
        engine.flush().unwrap();
        assert_engine_matches_map(&engine, &expected);
        engine.close().unwrap();
    }
    let reopened = open_fast(dir.path(), 0x10204);
    assert_engine_matches_map(&reopened, &expected);
    let keys: Vec<Vec<u8>> = reopened
        .scan_all()
        .unwrap()
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    let pos_nul = keys.iter().position(|k| k == b"a\0b").unwrap();
    let pos_nl = keys.iter().position(|k| k == b"a\nb").unwrap();
    assert!(
        pos_nul < pos_nl,
        "raw byte order requires b\"a\\0b\" < b\"a\\nb\""
    );
    reopened.close().unwrap();
}

#[test]
fn t1_f02_05_invalid_utf8_and_full_byte_spectrum() {
    let dir = TempDir::new("t1-f02-05");
    let full_bytes: Vec<u8> = (0u8..=255u8).collect();
    let invalid_utf8: Vec<u8> = vec![0x80, 0xFF, 0xFE, 0xC0, 0xAF];
    let mut expected = BTreeMap::new();
    expected.insert(invalid_utf8.clone(), full_bytes.clone());
    expected.insert(full_bytes.clone(), invalid_utf8.clone());
    expected.insert(vec![0xFF, 0x00, 0x80], payload(0x10205, 512));

    {
        let engine = open_fast(dir.path(), 0x10205);
        for (k, v) in &expected {
            engine.put(k.clone(), v.clone()).unwrap();
        }
        assert_engine_matches_map(&engine, &expected);
        engine.flush().unwrap();
        engine.compact().unwrap();
        assert_engine_matches_map(&engine, &expected);
        engine.close().unwrap();
    }
    let reopened = open_fast(dir.path(), 0x10205);
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
}

// ===========================================================================
// Tier 1 — F03: Overwrite & Tombstone Semantics
// ===========================================================================

#[test]
fn t1_f03_01_overwrite_10_times_in_memtable() {
    let dir = TempDir::new("t1-f03-01");
    let engine = open_fast(dir.path(), 0x10301);
    for i in 0..10 {
        engine
            .put(key_bytes("k"), format!("v{i}").into_bytes())
            .unwrap();
    }
    assert_eq!(engine.get(b"k").unwrap(), Some(val_bytes("v9")));
    assert_eq!(
        engine.scan_all().unwrap(),
        vec![(key_bytes("k"), val_bytes("v9"))]
    );
    engine.close().unwrap();
}

#[test]
fn t1_f03_02_overwrite_across_memtable_and_ssts() {
    let dir = TempDir::new("t1-f03-02");
    let mut opts = manual_clock_opts(0, 0x10302);
    opts.memtable_size_bytes = 2 * 1024;
    opts.enable_background_compaction = false;
    let engine = LsmEngine::open_with_options(dir.path(), opts).unwrap();

    engine.put(key_bytes("k"), val_bytes("v1")).unwrap();
    engine.flush().unwrap();
    engine.put(key_bytes("k"), val_bytes("v2")).unwrap();
    engine.flush().unwrap();
    engine.put(key_bytes("k"), val_bytes("v3")).unwrap();

    assert!(
        engine.stats().level_file_counts[0] >= 2,
        "expected >= 2 L0 SSTs, got {:?}",
        engine.stats().level_file_counts
    );
    assert_eq!(engine.get(b"k").unwrap(), Some(val_bytes("v3")));
    assert_eq!(
        engine.scan_all().unwrap(),
        vec![(key_bytes("k"), val_bytes("v3"))]
    );
    engine.close().unwrap();
}

#[test]
fn t1_f03_03_delete_shadows_flushed_sst_value() {
    let dir = TempDir::new("t1-f03-03");
    {
        let engine = open_fast(dir.path(), 0x10303);
        engine.put(key_bytes("k"), val_bytes("v1")).unwrap();
        engine.flush().unwrap();
        engine.delete(b"k").unwrap();
        assert_eq!(engine.get(b"k").unwrap(), None);
        assert_eq!(engine.scan_all().unwrap(), Vec::new());
        engine.close().unwrap();
    }
    let reopened = open_fast(dir.path(), 0x10303);
    assert_eq!(reopened.get(b"k").unwrap(), None);
    assert_eq!(reopened.scan_all().unwrap(), Vec::new());
    reopened.close().unwrap();
}

#[test]
fn t1_f03_04_reinsert_after_flushed_tombstone() {
    let dir = TempDir::new("t1-f03-04");
    {
        let engine = open_fast(dir.path(), 0x10304);
        engine.put(key_bytes("k"), val_bytes("v1")).unwrap();
        engine.flush().unwrap();
        engine.delete(b"k").unwrap();
        engine.flush().unwrap();
        engine.put(key_bytes("k"), val_bytes("v2")).unwrap();
        assert_eq!(engine.get(b"k").unwrap(), Some(val_bytes("v2")));
        engine.compact().unwrap();
        assert_eq!(engine.get(b"k").unwrap(), Some(val_bytes("v2")));
        engine.close().unwrap();
    }
    let reopened = open_fast(dir.path(), 0x10304);
    assert_eq!(reopened.get(b"k").unwrap(), Some(val_bytes("v2")));
    assert_eq!(
        reopened.scan_all().unwrap(),
        vec![(key_bytes("k"), val_bytes("v2"))]
    );
    reopened.close().unwrap();
}

#[test]
fn t1_f03_05_repeated_put_delete_empty_cycle() {
    let dir = TempDir::new("t1-f03-05");
    let engine = open_fast(dir.path(), 0x10305);

    engine.put(key_bytes("k"), val_bytes("v1")).unwrap();
    assert_eq!(engine.get(b"k").unwrap(), Some(val_bytes("v1")));

    engine.delete(b"k").unwrap();
    assert_eq!(engine.get(b"k").unwrap(), None);

    engine.put(key_bytes("k"), Vec::new()).unwrap();
    assert_eq!(engine.get(b"k").unwrap(), Some(Vec::new()));

    engine.delete(b"k").unwrap();
    assert_eq!(engine.get(b"k").unwrap(), None);

    engine.put(key_bytes("k"), val_bytes("v2")).unwrap();
    assert_eq!(engine.get(b"k").unwrap(), Some(val_bytes("v2")));
    assert_eq!(
        engine.scan_all().unwrap(),
        vec![(key_bytes("k"), val_bytes("v2"))]
    );
    engine.close().unwrap();
}

// ===========================================================================
// Tier 1 — F04: Range Scans
// ===========================================================================

#[test]
fn t1_f04_01_scan_half_open_range() {
    let dir = TempDir::new("t1-f04-01");
    let engine = open_fast(dir.path(), 0x10401);
    for k in ["a", "b", "c", "d", "e"] {
        engine
            .put(key_bytes(k), format!("v_{k}").into_bytes())
            .unwrap();
    }
    assert_eq!(
        engine.scan(b"b", b"d").unwrap(),
        vec![
            (key_bytes("b"), val_bytes("v_b")),
            (key_bytes("c"), val_bytes("v_c")),
        ]
    );
    engine.close().unwrap();
}

#[test]
fn t1_f04_02_scan_all_across_memtable_l0_and_deeper() {
    let dir = TempDir::new("t1-f04-02");
    let engine = open_fast(dir.path(), 0x10402);
    let mut expected = BTreeMap::new();

    // Deeper level SSTs.
    for i in (0..100).step_by(3) {
        let k = format!("key_{i:03}").into_bytes();
        let v = format!("deep_{i:03}").into_bytes();
        engine.put(k.clone(), v.clone()).unwrap();
        expected.insert(k, v);
    }
    engine.flush().unwrap();
    engine.compact().unwrap();

    // Flushed L0 SSTs (including overwrites and deletes).
    for i in (1..100).step_by(3) {
        let k = format!("key_{i:03}").into_bytes();
        let v = format!("l0_{i:03}").into_bytes();
        engine.put(k.clone(), v.clone()).unwrap();
        expected.insert(k, v);
    }
    engine.delete(b"key_006").unwrap();
    expected.remove(b"key_006".as_slice());
    engine.flush().unwrap();

    // Active MemTable (including overwrites and deletes).
    for i in (2..100).step_by(3) {
        let k = format!("key_{i:03}").into_bytes();
        let v = format!("mem_{i:03}").into_bytes();
        engine.put(k.clone(), v.clone()).unwrap();
        expected.insert(k, v);
    }
    engine
        .put(key_bytes("key_000"), val_bytes("mem_overwrite"))
        .unwrap();
    expected.insert(key_bytes("key_000"), val_bytes("mem_overwrite"));
    engine.delete(b"key_001").unwrap();
    expected.remove(b"key_001".as_slice());

    let stats = engine.stats();
    assert!(stats.active_memtable_bytes > 0);
    assert!(stats.level_file_counts[0] >= 1);
    assert!(stats.level_file_counts[1..].iter().sum::<usize>() >= 1);

    let scanned = engine.scan_all().unwrap();
    let expected_vec: Vec<_> = expected.into_iter().collect();
    assert_eq!(scanned, expected_vec);
    for w in scanned.windows(2) {
        assert!(w[0].0 < w[1].0, "scan_all keys must be strictly ascending");
    }
    engine.close().unwrap();
}

#[test]
fn t1_f04_03_scan_bounds_included_included() {
    let dir = TempDir::new("t1-f04-03");
    let engine = open_fast(dir.path(), 0x10403);
    for k in ["k1", "k2", "k3", "k4"] {
        engine
            .put(key_bytes(k), format!("v_{k}").into_bytes())
            .unwrap();
    }
    let res = engine
        .scan_bounds(Bound::Included(b"k2"), Bound::Included(b"k3"))
        .unwrap();
    assert_eq!(
        res,
        vec![
            (key_bytes("k2"), val_bytes("v_k2")),
            (key_bytes("k3"), val_bytes("v_k3")),
        ]
    );
    engine.close().unwrap();
}

#[test]
fn t1_f04_04_scan_bounds_excluded_and_unbounded() {
    let dir = TempDir::new("t1-f04-04");
    let engine = open_fast(dir.path(), 0x10404);
    for k in ["k1", "k2", "k3", "k4"] {
        engine
            .put(key_bytes(k), format!("v_{k}").into_bytes())
            .unwrap();
    }
    let res1 = engine
        .scan_bounds(Bound::Excluded(b"k1"), Bound::Unbounded)
        .unwrap();
    assert_eq!(
        res1,
        vec![
            (key_bytes("k2"), val_bytes("v_k2")),
            (key_bytes("k3"), val_bytes("v_k3")),
            (key_bytes("k4"), val_bytes("v_k4")),
        ]
    );
    let res2 = engine
        .scan_bounds(Bound::Unbounded, Bound::Excluded(b"k4"))
        .unwrap();
    assert_eq!(
        res2,
        vec![
            (key_bytes("k1"), val_bytes("v_k1")),
            (key_bytes("k2"), val_bytes("v_k2")),
            (key_bytes("k3"), val_bytes("v_k3")),
        ]
    );
    engine.close().unwrap();
}

#[test]
fn t1_f04_05_scan_merges_memtable_l0_and_deeper_with_tombstone() {
    let dir = TempDir::new("t1-f04-05");
    let engine = open_fast(dir.path(), 0x10405);

    for k in ["k1", "k2", "k3", "k4"] {
        engine
            .put(key_bytes(k), format!("sst_{k}").into_bytes())
            .unwrap();
    }
    engine.flush().unwrap();
    engine.compact().unwrap();

    // Tombstone in L0.
    engine.delete(b"k3").unwrap();
    engine.flush().unwrap();

    // Overwrite in active MemTable.
    engine.put(key_bytes("k2"), val_bytes("mem_k2")).unwrap();

    assert_eq!(
        engine.scan(b"k1", b"k5").unwrap(),
        vec![
            (key_bytes("k1"), val_bytes("sst_k1")),
            (key_bytes("k2"), val_bytes("mem_k2")),
            (key_bytes("k4"), val_bytes("sst_k4")),
        ]
    );
    engine.close().unwrap();
}

// ===========================================================================
// Tier 1 — F05: Flush, Durability, close()/Drop & Reopen
// ===========================================================================

#[test]
fn t1_f05_01_flush_close_reopen_creates_sst() {
    let dir = TempDir::new("t1-f05-01");
    let mut expected = BTreeMap::new();
    {
        let engine = open_fast(dir.path(), 0x10501);
        for i in 0..20 {
            let k = format!("k{i:02}").into_bytes();
            let v = format!("v{i:02}").into_bytes();
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        engine.flush().unwrap();
        assert!(engine.stats().flushes_completed >= 1);
        assert!(
            !find_files_with_ext(dir.path(), "sst").is_empty(),
            "expected .sst file after flush"
        );
        engine.close().unwrap();
    }
    let reopened = open_fast(dir.path(), 0x10501);
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
}

#[test]
fn t1_f05_02_sync_on_write_wal_recovery_without_flush() {
    let dir = TempDir::new("t1-f05-02");
    let mut opts = manual_clock_opts(0, 0x10502);
    opts.sync_on_write = true;
    opts.enable_background_compaction = false;
    let mut expected = BTreeMap::new();
    {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).unwrap();
        for i in 0..10 {
            let k = format!("sync_k{i:02}").into_bytes();
            let v = format!("sync_v{i:02}").into_bytes();
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        drop(engine);
    }
    let reopened = LsmEngine::open_with_options(dir.path(), opts).unwrap();
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
}

#[test]
fn t1_f05_03_unsynced_drop_and_reopen_preserves_wal() {
    let dir = TempDir::new("t1-f05-03");
    let mut opts = manual_clock_opts(0, 0x10503);
    opts.sync_on_write = false;
    opts.enable_background_compaction = false;
    let mut expected = BTreeMap::new();
    {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).unwrap();
        for i in 0..10 {
            let k = format!("unsync_k{i:02}").into_bytes();
            let v = format!("unsync_v{i:02}").into_bytes();
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        drop(engine);
    }
    let reopened = LsmEngine::open_with_options(dir.path(), opts).unwrap();
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
}

#[test]
fn t1_f05_04_double_reopen_preserves_data_and_next_seq() {
    let dir = TempDir::new("t1-f05-04");
    let mut expected = BTreeMap::new();
    let pre_close_next_seq = {
        let engine = open_fast(dir.path(), 0x10504);
        for i in 0..10 {
            let k = format!("flushed_{i:02}").into_bytes();
            let v = format!("fv_{i:02}").into_bytes();
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        engine.flush().unwrap();
        for i in 0..10 {
            let k = format!("wal_{i:02}").into_bytes();
            let v = format!("wv_{i:02}").into_bytes();
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        let seq = engine.stats().next_seq;
        assert!(
            seq >= 20,
            "0-based next_seq after 20 writes must be >= 20, got {seq}"
        );
        drop(engine);
        seq
    };

    let seq_after_first = {
        let r1 = open_fast(dir.path(), 0x10504);
        assert_engine_matches_map(&r1, &expected);
        let s = r1.stats().next_seq;
        assert!(
            s >= pre_close_next_seq,
            "first reopen next_seq regressed: {s} < {pre_close_next_seq}"
        );
        r1.close().unwrap();
        s
    };

    let r2 = open_fast(dir.path(), 0x10504);
    assert_engine_matches_map(&r2, &expected);
    let seq_after_second = r2.stats().next_seq;
    assert!(
        seq_after_second >= pre_close_next_seq && seq_after_second >= seq_after_first,
        "second reopen next_seq regressed: {seq_after_second} (prev {seq_after_first}, pre {pre_close_next_seq})"
    );
    r2.close().unwrap();
}

#[test]
fn t1_f05_05_close_joins_background_compaction_cleanly() {
    let dir = TempDir::new("t1-f05-05");
    let mut opts = manual_clock_opts(0, 0x10505);
    opts.memtable_size_bytes = 4 * 1024;
    opts.l0_compaction_trigger = 2;
    opts.l1_max_bytes = 16 * 1024;
    opts.enable_background_compaction = true;

    let mut expected = BTreeMap::new();
    {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).unwrap();
        for i in 0..120 {
            let k = format!("bg_{i:04}").into_bytes();
            let v = payload(i as u64, 256);
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        engine.close().unwrap();
    }
    let reopened = LsmEngine::open_with_options(dir.path(), opts).unwrap();
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
}

// ===========================================================================
// Tier 2 — F01: KV CRUD & StorageEngine Trait Boundaries
// ===========================================================================

#[test]
fn t2_f01_01_open_creates_nested_nonexistent_dirs() {
    let dir = TempDir::new("t2-f01-01");
    let nested = dir.path().join("a").join("b").join("c").join("db");
    assert!(!nested.exists());

    let engine = LsmEngine::open(&nested).expect("open should create nested dirs");
    assert!(nested.is_dir());
    engine.put(key_bytes("nested"), val_bytes("ok")).unwrap();
    assert_eq!(engine.get(b"nested").unwrap(), Some(val_bytes("ok")));
    engine.close().unwrap();
}

#[test]
fn t2_f01_02_open_regular_file_returns_io_error() {
    let dir = TempDir::new("t2-f01-02");
    let file_path = dir.path().join("not_a_dir");
    let sentinel = b"preserve-me-regular-file";
    fs::write(&file_path, sentinel).unwrap();

    let err = expect_open_err(
        LsmEngine::open(&file_path),
        "opening regular file must fail",
    );
    assert!(
        matches!(err, StrataError::Io(_)),
        "expected StrataError::Io, got {err:?}"
    );
    assert_eq!(fs::read(&file_path).unwrap(), sentinel);
}

#[test]
fn t2_f01_03_open_readonly_dirs_and_empty_path() {
    // (c) Empty path always returns StrataError::Io (even as root).
    let empty_err = expect_open_err(LsmEngine::open(""), "open(\"\") must fail");
    assert!(
        matches!(empty_err, StrataError::Io(_)),
        "expected StrataError::Io for empty path, got {empty_err:?}"
    );

    #[cfg(unix)]
    {
        #[cfg(target_os = "linux")]
        if common::is_running_as_root() {
            return;
        }
        use std::os::unix::fs::PermissionsExt;

        // (a) Read-only empty directory.
        let empty_tmp = TempDir::new("t2-f01-03-empty");
        let ro_empty = empty_tmp.path().join("ro_empty");
        fs::create_dir(&ro_empty).unwrap();
        let _guard_empty = common::RestorePermsGuard::with_default(&ro_empty);
        fs::set_permissions(&ro_empty, fs::Permissions::from_mode(0o555)).unwrap();

        let err_empty =
            expect_open_err(LsmEngine::open(&ro_empty), "read-only empty dir must fail");
        assert!(
            matches!(err_empty, StrataError::Io(_)),
            "expected StrataError::Io for read-only empty dir, got {err_empty:?}"
        );

        // (b) Read-only populated DB directory.
        let pop_tmp = TempDir::new("t2-f01-03-pop");
        let ro_pop = pop_tmp.path().join("ro_pop");
        {
            let engine = open_fast(&ro_pop, 0x20103);
            engine.put(key_bytes("k"), val_bytes("v")).unwrap();
            engine.flush().unwrap();
            engine.close().unwrap();
        }
        let _guard_pop = common::RestorePermsGuard::with_default(&ro_pop);
        fs::set_permissions(&ro_pop, fs::Permissions::from_mode(0o555)).unwrap();

        let err_pop = expect_open_err(
            LsmEngine::open(&ro_pop),
            "read-only populated dir must fail",
        );
        assert!(
            matches!(err_pop, StrataError::Io(_)),
            "expected StrataError::Io for read-only populated dir, got {err_pop:?}"
        );
    }
}

#[test]
fn t2_f01_04_large_key_16k_and_large_value_256k() {
    let dir = TempDir::new("t2-f01-04");
    let mut opts = manual_clock_opts(0, 0x20104);
    opts.block_size_bytes = 4 * 1024;
    opts.memtable_size_bytes = 16 * 1024;

    let large_key = payload(0xAAA1, 16 * 1024);
    let large_val = payload(0xBBB2, 256 * 1024);
    let mut expected = BTreeMap::new();
    expected.insert(large_key.clone(), large_val.clone());

    {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).unwrap();
        engine.put(large_key.clone(), large_val.clone()).unwrap();
        assert_eq!(
            engine.get(&large_key).unwrap().as_deref(),
            Some(large_val.as_slice())
        );
        engine.flush().unwrap();
        assert_eq!(
            engine.get(&large_key).unwrap().as_deref(),
            Some(large_val.as_slice())
        );
        engine.compact().unwrap();
        assert_engine_matches_map(&engine, &expected);
        engine.close().unwrap();
    }
    let reopened = LsmEngine::open_with_options(dir.path(), opts).unwrap();
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
}

#[test]
fn t2_f01_05_degenerate_lsm_options_validation() {
    let base = || manual_clock_opts(0, 0x20105);

    let invalid_cases: Vec<(&str, LsmOptions)> = vec![
        ("block_size_bytes=0", {
            let mut o = base();
            o.block_size_bytes = 0;
            o
        }),
        ("memtable_size_bytes=0", {
            let mut o = base();
            o.memtable_size_bytes = 0;
            o
        }),
        ("max_immutable_memtables=0", {
            let mut o = base();
            o.max_immutable_memtables = 0;
            o
        }),
        ("l0_compaction_trigger=0", {
            let mut o = base();
            o.l0_compaction_trigger = 0;
            o
        }),
        ("max_levels=0", {
            let mut o = base();
            o.max_levels = 0;
            o
        }),
        ("max_levels=1", {
            let mut o = base();
            o.max_levels = 1;
            o
        }),
        ("l1_max_bytes=0", {
            let mut o = base();
            o.l1_max_bytes = 0;
            o
        }),
        ("level_size_multiplier=0", {
            let mut o = base();
            o.level_size_multiplier = 0;
            o
        }),
        ("level_size_multiplier=1", {
            let mut o = base();
            o.level_size_multiplier = 1;
            o
        }),
    ];

    for (label, opts) in invalid_cases {
        let dir = TempDir::new("t2-f01-05-invalid");
        let err = expect_open_err(
            LsmEngine::open_with_options(dir.path(), opts),
            &format!("{label} should be rejected"),
        );
        assert!(
            matches!(err, StrataError::Internal(_)),
            "{label}: expected StrataError::Internal, got {err:?}"
        );
    }

    // bloom_bits_per_key = usize::MAX clamps to BLOOM_MAX_BYTES (64 MiB) per SSTable.
    // Flush at most 1 tiny SSTable to prove no overflow/panic/OOM.
    let dir = TempDir::new("t2-f01-05-bloom-max");
    let mut opts = base();
    opts.bloom_bits_per_key = usize::MAX;
    opts.enable_background_compaction = false;
    match LsmEngine::open_with_options(dir.path(), opts) {
        Ok(engine) => {
            engine.put(key_bytes("k"), val_bytes("v")).unwrap();
            engine.flush().unwrap();
            assert_eq!(engine.get(b"k").unwrap(), Some(val_bytes("v")));
            engine.close().unwrap();
        }
        Err(err) => {
            assert!(
                matches!(err, StrataError::Internal(_)),
                "unexpected error for bloom_bits_per_key=usize::MAX: {err:?}"
            );
        }
    }
}

// ===========================================================================
// Tier 2 — F02: Binary & Empty Keys/Values Boundaries
// ===========================================================================

#[test]
fn t2_f02_01_empty_nul_0xff_lexicographic_order() {
    let dir = TempDir::new("t2-f02-01");
    let ordered: Vec<&[u8]> = vec![b"", b"\0", b"\0\0", b"\x01", b"\xff", b"\xff\xff"];
    let mut expected = BTreeMap::new();
    for (idx, k) in ordered.iter().enumerate() {
        expected.insert(k.to_vec(), format!("v{idx}").into_bytes());
    }

    {
        let engine = open_fast(dir.path(), 0x20201);
        // Insert out of order.
        for &idx in &[5usize, 2, 0, 4, 1, 3] {
            let k = ordered[idx].to_vec();
            let v = format!("v{idx}").into_bytes();
            engine.put(k, v).unwrap();
        }
        assert_engine_matches_map(&engine, &expected);
        engine.flush().unwrap();
        assert_engine_matches_map(&engine, &expected);
        engine.compact().unwrap();
        assert_engine_matches_map(&engine, &expected);
        engine.close().unwrap();
    }
    let reopened = open_fast(dir.path(), 0x20201);
    let actual_keys: Vec<Vec<u8>> = reopened
        .scan_all()
        .unwrap()
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    let expected_keys: Vec<Vec<u8>> = ordered.iter().map(|k| k.to_vec()).collect();
    assert_eq!(actual_keys, expected_keys);
    reopened.close().unwrap();
}

#[test]
fn t2_f02_02_empty_value_then_delete_flush_reopen() {
    let dir = TempDir::new("t2-f02-02");
    {
        let engine = open_fast(dir.path(), 0x20202);
        engine.put(key_bytes("k"), Vec::new()).unwrap();
        assert_eq!(engine.get(b"k").unwrap(), Some(Vec::new()));
        engine.delete(b"k").unwrap();
        engine.flush().unwrap();
        assert_eq!(engine.get(b"k").unwrap(), None);
        engine.close().unwrap();
    }
    let reopened = open_fast(dir.path(), 0x20202);
    assert_eq!(reopened.get(b"k").unwrap(), None);
    assert_eq!(reopened.scan_all().unwrap(), Vec::new());
    reopened.close().unwrap();
}

#[test]
fn t2_f02_03_all_0xff_keys_varying_lengths() {
    let dir = TempDir::new("t2-f02-03");
    let lengths = [1usize, 4, 16, 64];
    let mut expected = BTreeMap::new();
    {
        let engine = open_fast(dir.path(), 0x20203);
        for &n in &lengths {
            let k = vec![0xFFu8; n];
            let v = format!("len_{n}").into_bytes();
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        engine.flush().unwrap();
        engine.compact().unwrap();
        assert_engine_matches_map(&engine, &expected);
        engine.close().unwrap();
    }
    let reopened = open_fast(dir.path(), 0x20203);
    assert_engine_matches_map(&reopened, &expected);
    let keys: Vec<usize> = reopened
        .scan_all()
        .unwrap()
        .into_iter()
        .map(|(k, _)| k.len())
        .collect();
    assert_eq!(keys, lengths.to_vec());
    reopened.close().unwrap();
}

#[test]
fn t2_f02_04_long_1000b_shared_prefix_keys() {
    let dir = TempDir::new("t2-f02-04");
    let prefix = vec![b'a'; 1_000];
    let suffixes = [0x00u8, 0x01u8, 0xFFu8];
    let mut expected = BTreeMap::new();
    {
        let engine = open_fast(dir.path(), 0x20204);
        for &s in &suffixes {
            let mut k = prefix.clone();
            k.push(s);
            let v = format!("suf_{s:02x}").into_bytes();
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        engine.flush().unwrap();
        engine.compact().unwrap();
        assert_engine_matches_map(&engine, &expected);
        engine.close().unwrap();
    }
    let reopened = open_fast(dir.path(), 0x20204);
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
}

#[test]
fn t2_f02_05_overwrite_empty_key_64k_to_empty_reclaims() {
    let dir = TempDir::new("t2-f02-05");
    let large = payload(0x20205, 64 * 1024);
    {
        let engine = open_fast(dir.path(), 0x20205);
        engine.put(Vec::new(), large).unwrap();
        engine.flush().unwrap();
        let peak_bytes: u64 = engine.stats().level_bytes.iter().sum();
        assert!(
            peak_bytes >= 64 * 1024,
            "expected peak >= 64 KiB, got {peak_bytes}"
        );

        engine.put(Vec::new(), Vec::new()).unwrap();
        engine.flush().unwrap();
        engine.compact().unwrap();
        let post_bytes: u64 = engine.stats().level_bytes.iter().sum();
        assert!(
            post_bytes < peak_bytes / 4,
            "expected old 64 KiB value reclaimed: post={post_bytes}, peak={peak_bytes}"
        );
        assert_eq!(engine.get(b"").unwrap(), Some(Vec::new()));
        engine.close().unwrap();
    }
    let reopened = open_fast(dir.path(), 0x20205);
    assert_eq!(reopened.get(b"").unwrap(), Some(Vec::new()));
    assert_eq!(reopened.scan_all().unwrap(), vec![(Vec::new(), Vec::new())]);
    reopened.close().unwrap();
}

// ===========================================================================
// Tier 2 — F03: Overwrite & Tombstone Boundaries
// ===========================================================================

#[test]
fn t2_f03_01_delete_absent_key_50_times() {
    let dir = TempDir::new("t2-f03-01");
    {
        let engine = open_fast(dir.path(), 0x20301);
        for _ in 0..50 {
            engine.delete(b"never_here").unwrap();
        }
        assert_eq!(engine.scan_all().unwrap(), Vec::new());
        engine.flush().unwrap();
        engine.compact().unwrap();
        assert_eq!(engine.scan_all().unwrap(), Vec::new());
        assert_eq!(engine.stats().level_file_counts.iter().sum::<usize>(), 0);
        engine.close().unwrap();
    }
    let reopened = open_fast(dir.path(), 0x20301);
    assert_eq!(reopened.scan_all().unwrap(), Vec::new());
    reopened.close().unwrap();
}

#[test]
fn t2_f03_02_multilevel_background_compaction_no_zombies() {
    let dir = TempDir::new("t2-f03-02");
    let mut opts = manual_clock_opts(0, 0x20302);
    opts.memtable_size_bytes = 4 * 1024;
    opts.l0_compaction_trigger = 2;
    opts.l1_max_bytes = 16 * 1024;
    opts.level_size_multiplier = 2;
    opts.max_levels = 4;
    opts.enable_background_compaction = true;

    let mut expected = BTreeMap::new();
    let mut rng = SplitMix64::new(0x20302);

    let mut bg_compactions = 0u64;

    // Phase 1: spill across multiple levels.
    {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).unwrap();
        for i in 0..160 {
            let k = format!("z_{i:04}").into_bytes();
            let v = payload(rng.next_u64(), 512);
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
            if i % 20 == 19 {
                engine.flush().unwrap();
            }
        }
        assert_engine_matches_map(&engine, &expected);
        bg_compactions += engine.stats().compactions_completed;
        engine.close().unwrap();
    }

    // Phase 2: overwrite & delete subsets across flushes and reopen.
    {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).unwrap();
        assert_engine_matches_map(&engine, &expected);
        for i in 0..160 {
            let k = format!("z_{i:04}").into_bytes();
            if i % 3 == 0 {
                engine.delete(&k).unwrap();
                expected.remove(&k);
            } else if i % 2 == 0 {
                let v = payload(rng.next_u64(), 384);
                engine.put(k.clone(), v.clone()).unwrap();
                expected.insert(k, v);
            }
            if i % 25 == 24 {
                engine.flush().unwrap();
            }
        }
        engine.flush().unwrap();
        assert_engine_matches_map(&engine, &expected);
        bg_compactions += engine.stats().compactions_completed;
        engine.close().unwrap();
    }

    // Phase 3: reopen, verify background compaction ran, verify no zombies, full compact, reopen again.
    {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).unwrap();
        let pre_compact_l1_plus: usize = engine.stats().level_file_counts[1..].iter().sum();
        assert!(
            bg_compactions > 0 || pre_compact_l1_plus > 0,
            "expected background compaction before manual compact (bg_compactions={bg_compactions}, pre_compact_l1_plus={pre_compact_l1_plus})"
        );
        assert_engine_matches_map(&engine, &expected);
        engine.compact().unwrap();
        assert_engine_matches_map(&engine, &expected);
        engine.close().unwrap();
    }
    let reopened = LsmEngine::open_with_options(dir.path(), opts).unwrap();
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();
}

#[test]
fn t2_f03_03_overwrite_100x_16k_compaction_reclaims_space() {
    let dir = TempDir::new("t2-f03-03");
    let mut opts = manual_clock_opts(0, 0x20303);
    opts.memtable_size_bytes = 64 * 1024;
    opts.enable_background_compaction = false;
    let engine = LsmEngine::open_with_options(dir.path(), opts).unwrap();

    let mut latest = Vec::new();
    for i in 0..100u64 {
        let v = payload(i + 1, 16 * 1024);
        latest = v.clone();
        engine.put(key_bytes("hot"), v).unwrap();
        if i % 4 == 3 {
            engine.flush().unwrap();
        }
    }
    engine.flush().unwrap();

    let peak_bytes: u64 = engine.stats().level_bytes.iter().sum();
    assert!(
        peak_bytes >= 16 * 1024 * 10,
        "expected substantial peak SST bytes, got {peak_bytes}"
    );

    engine.compact().unwrap();
    assert_eq!(
        engine.get(b"hot").unwrap().as_deref(),
        Some(latest.as_slice())
    );

    let after_bytes: u64 = engine.stats().level_bytes.iter().sum();
    assert!(
        after_bytes <= 4 * 16_384 && after_bytes < peak_bytes / 10,
        "compaction did not collapse overwritten 16 KiB versions: after={after_bytes}, peak={peak_bytes}"
    );
    engine.close().unwrap();
}

#[test]
fn t2_f03_04_wal_tombstone_shadows_flushed_and_wal_put() {
    let dir = TempDir::new("t2-f03-04");
    {
        let engine = open_fast(dir.path(), 0x20304);
        engine.put(key_bytes("k"), val_bytes("v1")).unwrap();
        engine.flush().unwrap();
        engine.put(key_bytes("k"), val_bytes("v2")).unwrap();
        engine.delete(b"k").unwrap();
        drop(engine);
    }
    let reopened = open_fast(dir.path(), 0x20304);
    assert_eq!(reopened.get(b"k").unwrap(), None);
    assert_eq!(reopened.scan_all().unwrap(), Vec::new());
    reopened.close().unwrap();
}

#[test]
fn t2_f03_05_delete_entire_l0_sst_compacts_to_zero_files() {
    let dir = TempDir::new("t2-f03-05");
    let engine = open_fast(dir.path(), 0x20305);

    for i in 0..30 {
        engine
            .put(format!("del_{i:02}").into_bytes(), payload(i as u64, 64))
            .unwrap();
    }
    engine.flush().unwrap();
    for i in 0..30 {
        engine.delete(format!("del_{i:02}").as_bytes()).unwrap();
    }
    engine.flush().unwrap();
    engine.compact().unwrap();

    assert_eq!(engine.scan_all().unwrap(), Vec::new());
    assert_eq!(engine.stats().level_file_counts.iter().sum::<usize>(), 0);
    assert!(
        find_files_with_ext(dir.path(), "sst").is_empty(),
        "expected zero .sst files after deleting all keys and compacting"
    );
    engine.close().unwrap();
}

#[test]
fn t2_f03_06_exact_boundary_overlap_and_empty_after_tombstone() {
    // Subcase A1: exact boundary overlap with delete(b"m").
    {
        let dir = TempDir::new("t2-f03-06-del");
        let engine = open_fast(dir.path(), 0x20306);
        engine.put(key_bytes("a"), val_bytes("va")).unwrap();
        engine.put(key_bytes("m"), val_bytes("v1")).unwrap();
        engine.flush().unwrap();
        engine.compact().unwrap();

        engine.delete(b"m").unwrap();
        engine.put(key_bytes("z"), val_bytes("vz")).unwrap();
        engine.flush().unwrap();
        engine.compact().unwrap();

        assert_eq!(engine.get(b"m").unwrap(), None);
        assert_eq!(
            engine.scan_all().unwrap(),
            vec![
                (key_bytes("a"), val_bytes("va")),
                (key_bytes("z"), val_bytes("vz")),
            ]
        );
        engine.close().unwrap();
    }

    // Subcase A2: exact boundary overlap with overwrite put(b"m", b"v2").
    {
        let dir = TempDir::new("t2-f03-06-put");
        let engine = open_fast(dir.path(), 0x20306);
        engine.put(key_bytes("a"), val_bytes("va")).unwrap();
        engine.put(key_bytes("m"), val_bytes("v1")).unwrap();
        engine.flush().unwrap();
        engine.compact().unwrap();

        engine.put(key_bytes("m"), val_bytes("v2")).unwrap();
        engine.put(key_bytes("z"), val_bytes("vz")).unwrap();
        engine.flush().unwrap();
        engine.compact().unwrap();

        assert_eq!(engine.get(b"m").unwrap(), Some(val_bytes("v2")));
        assert_eq!(
            engine.scan_all().unwrap(),
            vec![
                (key_bytes("a"), val_bytes("va")),
                (key_bytes("m"), val_bytes("v2")),
                (key_bytes("z"), val_bytes("vz")),
            ]
        );
        engine.close().unwrap();
    }

    // Subcase B: cross-flush put -> delete -> empty value -> compact -> reopen.
    {
        let dir = TempDir::new("t2-f03-06-empty");
        {
            let engine = open_fast(dir.path(), 0x20306);
            engine.put(key_bytes("k"), val_bytes("v1")).unwrap();
            engine.flush().unwrap();
            engine.delete(b"k").unwrap();
            engine.flush().unwrap();
            engine.put(key_bytes("k"), Vec::new()).unwrap();
            engine.flush().unwrap();
            engine.compact().unwrap();
            engine.close().unwrap();
        }
        let reopened = open_fast(dir.path(), 0x20306);
        assert_eq!(reopened.get(b"k").unwrap(), Some(Vec::new()));
        assert_eq!(
            reopened.scan_all().unwrap(),
            vec![(key_bytes("k"), Vec::new())]
        );
        reopened.close().unwrap();
    }
}

// ===========================================================================
// Tier 2 — F04: Range Scan Boundaries
// ===========================================================================

#[test]
fn t2_f04_01_scan_inverted_and_equal_bounds() {
    let dir = TempDir::new("t2-f04-01");
    let lsm = open_fast(dir.path(), 0x20401);
    let mem = InMemoryEngine::new();
    for k in ["a", "b", "c", "d"] {
        lsm.put(key_bytes(k), format!("v_{k}").into_bytes())
            .unwrap();
        mem.put(key_bytes(k), format!("v_{k}").into_bytes())
            .unwrap();
    }

    assert_eq!(lsm.scan(b"d", b"b").unwrap(), Vec::new());
    assert_eq!(lsm.scan(b"d", b"b").unwrap(), mem.scan(b"d", b"b").unwrap());
    assert_eq!(lsm.scan(b"b", b"b").unwrap(), Vec::new());
    assert_eq!(lsm.scan(b"b", b"b").unwrap(), mem.scan(b"b", b"b").unwrap());
    lsm.close().unwrap();
}

#[test]
fn t2_f04_02_scan_empty_and_nul_bounds_with_delete() {
    let dir = TempDir::new("t2-f04-02");
    let engine = open_fast(dir.path(), 0x20402);
    engine.put(Vec::new(), val_bytes("empty")).unwrap();
    engine.put(vec![0x00], val_bytes("nul")).unwrap();
    engine.put(vec![0x01], val_bytes("one")).unwrap();

    assert_eq!(engine.scan(b"", b"").unwrap(), Vec::new());
    assert_eq!(
        engine.scan(b"", b"\0").unwrap(),
        vec![(Vec::new(), val_bytes("empty"))]
    );

    engine.delete(b"").unwrap();
    assert_eq!(engine.get(b"").unwrap(), None);
    assert_eq!(engine.get(b"\0").unwrap(), Some(val_bytes("nul")));
    assert_eq!(engine.scan(b"", b"\0").unwrap(), Vec::new());
    engine.close().unwrap();
}

#[test]
fn t2_f04_03_scan_bounds_degenerate_and_inverted() {
    let dir = TempDir::new("t2-f04-03");
    let engine = open_fast(dir.path(), 0x20403);
    let mut oracle = BTreeMap::new();

    for (k, v) in [
        (b"".as_slice(), b"empty".as_slice()),
        (b"\0", b"nul"),
        (b"a", b"va"),
        (b"b", b"vb"),
        (b"c", b"vc"),
        (b"d", b"vd"),
        (b"tomb", b"gone"),
    ] {
        engine.put(k.to_vec(), v.to_vec()).unwrap();
        oracle.insert(k.to_vec(), v.to_vec());
    }
    engine.flush().unwrap();
    engine.delete(b"tomb").unwrap();
    oracle.remove(b"tomb".as_slice());

    type BoundPair<'a> = (Bound<&'a [u8]>, Bound<&'a [u8]>);
    let cases: [BoundPair<'_>; 11] = [
        (Bound::Excluded(b"b"), Bound::Included(b"b")),
        (Bound::Included(b"b"), Bound::Excluded(b"b")),
        (Bound::Excluded(b"b"), Bound::Excluded(b"b")),
        (Bound::Included(b"d"), Bound::Included(b"b")),
        (Bound::Included(b"b"), Bound::Included(b"b")),
        (Bound::Included(b"miss"), Bound::Included(b"miss")),
        (Bound::Included(b"tomb"), Bound::Included(b"tomb")),
        (Bound::Excluded(b""), Bound::Included(b"\0")),
        (Bound::Excluded(b""), Bound::Excluded(b"")),
        (Bound::Unbounded, Bound::Excluded(b"")),
        (Bound::Excluded(b""), Bound::Unbounded),
    ];

    for (start, end) in cases {
        let actual = engine.scan_bounds(start, end).unwrap();
        let expected = oracle_scan_bounds(&oracle, start, end);
        assert_eq!(actual, expected, "mismatch for bounds ({start:?}, {end:?})");
    }
    engine.close().unwrap();
}

#[test]
fn t2_f04_04_scan_bounds_0xff_edges() {
    let dir = TempDir::new("t2-f04-04");
    let engine = open_fast(dir.path(), 0x20404);
    let keys: Vec<&[u8]> = vec![b"", b"\x00", b"\xff", b"\xff\xff", b"\xff\xff\xff\xff"];
    let mut expected_all = Vec::new();
    for (i, k) in keys.iter().enumerate() {
        let v = format!("v{i}").into_bytes();
        engine.put(k.to_vec(), v.clone()).unwrap();
        expected_all.push((k.to_vec(), v));
    }

    assert_eq!(
        engine
            .scan_bounds(Bound::Included(b""), Bound::Included(b"\xff\xff\xff\xff"))
            .unwrap(),
        expected_all
    );
    assert_eq!(
        engine
            .scan_bounds(Bound::Excluded(b"\xff\xff\xff\xff"), Bound::Unbounded)
            .unwrap(),
        Vec::new()
    );
    assert_eq!(
        engine.scan(b"\xff", b"\xff\xff").unwrap(),
        vec![(b"\xff".to_vec(), val_bytes("v2"))]
    );
    engine.close().unwrap();
}

#[test]
fn t2_f04_05_scan_all_tombstones_range_preserves_neighbors() {
    let dir = TempDir::new("t2-f04-05");
    {
        let engine = open_fast(dir.path(), 0x20405);
        engine
            .put(key_bytes("a_before"), val_bytes("keep_a"))
            .unwrap();
        for i in 0..200 {
            engine
                .put(
                    format!("m_{i:03}").into_bytes(),
                    format!("drop_{i}").into_bytes(),
                )
                .unwrap();
        }
        engine
            .put(key_bytes("z_after"), val_bytes("keep_z"))
            .unwrap();
        engine.flush().unwrap();

        for i in 0..200 {
            engine.delete(format!("m_{i:03}").as_bytes()).unwrap();
        }
        engine.flush().unwrap();

        assert_eq!(engine.scan(b"m_", b"n").unwrap(), Vec::new());
        let expected = vec![
            (key_bytes("a_before"), val_bytes("keep_a")),
            (key_bytes("z_after"), val_bytes("keep_z")),
        ];
        assert_eq!(engine.scan(b"a_before", b"z_after\0").unwrap(), expected);

        engine.compact().unwrap();
        assert_eq!(engine.scan(b"m_", b"n").unwrap(), Vec::new());
        assert_eq!(engine.scan(b"a_before", b"z_after\0").unwrap(), expected);
        engine.close().unwrap();
    }
    let reopened = open_fast(dir.path(), 0x20405);
    assert_eq!(
        reopened.scan_all().unwrap(),
        vec![
            (key_bytes("a_before"), val_bytes("keep_a")),
            (key_bytes("z_after"), val_bytes("keep_z")),
        ]
    );
    reopened.close().unwrap();
}

// ===========================================================================
// Tier 2 — F05: Flush, Durability & Reopen Boundaries
// ===========================================================================

#[test]
fn t2_f05_01_flush_empty_db_5_times() {
    let dir = TempDir::new("t2-f05-01");
    let engine = open_fast(dir.path(), 0x20501);
    for _ in 0..5 {
        engine.flush().unwrap();
    }
    assert_eq!(engine.stats().flushes_completed, 0);
    assert!(
        find_files_with_ext(dir.path(), "sst").is_empty(),
        "empty flushes must not create SSTable files"
    );
    assert_eq!(engine.scan_all().unwrap(), Vec::new());
    engine.close().unwrap();
}

#[test]
fn t2_f05_02_open_empty_existing_directory() {
    let dir = TempDir::new("t2-f05-02");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    let engine = open_fast(dir.path(), 0x20502);
    assert_eq!(engine.scan_all().unwrap(), Vec::new());
    engine.close().unwrap();
}

#[test]
fn t2_f05_03_close_zero_writes_and_reopen() {
    let dir = TempDir::new("t2-f05-03");
    {
        let engine = open_fast(dir.path(), 0x20503);
        engine.close().unwrap();
    }
    let reopened = open_fast(dir.path(), 0x20503);
    assert_eq!(reopened.scan_all().unwrap(), Vec::new());
    reopened.close().unwrap();
}

#[test]
fn t2_f05_04_reopen_10_times_alternating_sync_on_write() {
    let dir = TempDir::new("t2-f05-04");
    let mut expected = BTreeMap::new();
    {
        let engine = open_fast(dir.path(), 0x20504);
        for i in 0..10 {
            let k = format!("base_{i:02}").into_bytes();
            let v = format!("bv_{i:02}").into_bytes();
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        engine.flush().unwrap();
        engine.close().unwrap();
    }

    for round in 0..10 {
        let mut opts = manual_clock_opts(round as u64, 0x20504);
        opts.sync_on_write = round % 2 == 0;
        let engine = LsmEngine::open_with_options(dir.path(), opts).unwrap();
        assert_engine_matches_map(&engine, &expected);

        let k = format!("round_{round:02}").into_bytes();
        let v = format!("rv_{round:02}").into_bytes();
        engine.put(k.clone(), v.clone()).unwrap();
        expected.insert(k, v);
        engine.close().unwrap();
    }

    let final_open = open_fast(dir.path(), 0x20504);
    assert_engine_matches_map(&final_open, &expected);
    final_open.close().unwrap();
}

#[test]
fn t2_f05_05_reopen_changing_cache_and_bloom_options() {
    let dir = TempDir::new("t2-f05-05");
    let mut expected = BTreeMap::new();

    // Open 1: cache 1 MiB, bloom 10 bpk.
    {
        let mut opts = fast_opts(Arc::new(ManualClock::new(1)), 0x20505);
        opts.block_cache_bytes = 1 << 20;
        opts.bloom_bits_per_key = 10;
        let engine = LsmEngine::open_with_options(dir.path(), opts).unwrap();
        for i in 0..40 {
            let k = format!("opt_{i:03}").into_bytes();
            let v = payload(i as u64, 128);
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        engine.flush().unwrap();
        assert_engine_matches_map(&engine, &expected);
        engine.close().unwrap();
    }

    // Open 2: cache disabled (0), bloom disabled (0).
    {
        let mut opts = fast_opts(Arc::new(ManualClock::new(2)), 0x20505);
        opts.block_cache_bytes = 0;
        opts.bloom_bits_per_key = 0;
        let engine = LsmEngine::open_with_options(dir.path(), opts).unwrap();
        assert_engine_matches_map(&engine, &expected);
        assert_eq!(engine.stats().cache_bytes_used, 0);
        engine.close().unwrap();
    }

    // Open 3: cache 4 KiB, bloom 16 bpk.
    {
        let mut opts = fast_opts(Arc::new(ManualClock::new(3)), 0x20505);
        opts.block_cache_bytes = 4096;
        opts.bloom_bits_per_key = 16;
        let engine = LsmEngine::open_with_options(dir.path(), opts).unwrap();
        assert_engine_matches_map(&engine, &expected);
        assert!(engine.stats().cache_bytes_used <= 4096);
        engine.close().unwrap();
    }
}

// ===========================================================================
// Tier 3 — Cross-Feature Combinations
// ===========================================================================

#[test]
fn t3_01_overwrite_flush_delete_compact_reopen() {
    let dir = TempDir::new("t3-01");
    let mut expected = BTreeMap::new();
    {
        let engine = open_fast(dir.path(), 0x30001);
        // Insert 50 keys and flush.
        for i in 0..50 {
            let k = format!("item_{i:02}").into_bytes();
            let v = format!("orig_{i:02}").into_bytes();
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        engine.flush().unwrap();

        // Overwrite 25 keys (0..25) and flush.
        for i in 0..25 {
            let k = format!("item_{i:02}").into_bytes();
            let v = format!("over_{i:02}").into_bytes();
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        engine.flush().unwrap();

        // Delete 20 keys: 10 overwritten (15..25) and 10 original (25..35), flush.
        for i in 15..35 {
            let k = format!("item_{i:02}").into_bytes();
            engine.delete(&k).unwrap();
            expected.remove(&k);
        }
        engine.flush().unwrap();

        engine.compact().unwrap();
        assert!(
            engine.stats().compactions_completed >= 1,
            "expected compactions_completed >= 1"
        );
        assert_engine_matches_map(&engine, &expected);
        engine.close().unwrap();
    }

    let reopened = open_fast(dir.path(), 0x30001);
    assert_eq!(expected.len(), 30);
    assert_engine_matches_map(&reopened, &expected);
    for i in 15..35 {
        let k = format!("item_{i:02}").into_bytes();
        assert_eq!(reopened.get(&k).unwrap(), None);
    }
    reopened.close().unwrap();
}

#[test]
fn t3_08_scan_bounds_all_9_combos_multilevel() {
    let dir = TempDir::new("t3-08");
    let engine = open_fast(dir.path(), 0x30008);
    let mut oracle = BTreeMap::new();

    // L1+ compacted SST layer.
    let l1_items: Vec<(&[u8], &[u8])> = vec![
        (b"", b"empty_l1"),
        (b"a", b"l1_a"),
        (b"b", b"l1_b"),
        (b"c", b"l1_c"),
        (b"d", b"l1_d"),
        (b"e", b"l1_e"),
    ];
    for (k, v) in l1_items {
        engine.put(k.to_vec(), v.to_vec()).unwrap();
        oracle.insert(k.to_vec(), v.to_vec());
    }
    engine.flush().unwrap();
    engine.compact().unwrap();

    // L0 SST layer with overwrite + tombstone + new max key.
    engine.put(key_bytes("b"), val_bytes("l0_b")).unwrap();
    oracle.insert(key_bytes("b"), val_bytes("l0_b"));
    engine.delete(b"c").unwrap();
    oracle.remove(b"c".as_slice());
    engine.put(vec![0xFF, 0xFF], val_bytes("max_l0")).unwrap();
    oracle.insert(vec![0xFF, 0xFF], val_bytes("max_l0"));
    engine.flush().unwrap();

    // Active MemTable layer with overwrite + tombstone.
    engine.put(key_bytes("d"), val_bytes("mem_d")).unwrap();
    oracle.insert(key_bytes("d"), val_bytes("mem_d"));
    engine.delete(b"e").unwrap();
    oracle.remove(b"e".as_slice());
    engine.put(key_bytes("f"), val_bytes("mem_f")).unwrap();
    oracle.insert(key_bytes("f"), val_bytes("mem_f"));

    let probes: &[&[u8]] = &[
        b"",
        b"a",
        b"c",
        b"d",
        b"e",
        b"z",
        b"\xff\xff",
        b"\xff\xff\xff",
    ];

    // Exhaustively test all 9 (Bound, Bound) combinations across all probe pairs.
    for &p1 in probes {
        let starts = [Bound::Unbounded, Bound::Included(p1), Bound::Excluded(p1)];
        for &p2 in probes {
            let ends = [Bound::Unbounded, Bound::Included(p2), Bound::Excluded(p2)];
            for &start in &starts {
                for &end in &ends {
                    let actual = engine.scan_bounds(start, end).unwrap();
                    let expected = oracle_scan_bounds(&oracle, start, end);
                    assert_eq!(
                        actual, expected,
                        "scan_bounds mismatch for ({start:?}, {end:?})"
                    );
                }
            }
        }
    }

    engine.close().unwrap();
}

#[test]
fn t3_12_in_memory_vs_lsm_parity_seeded() {
    let dir = TempDir::new("t3-12");
    let lsm = open_fast(dir.path(), 0x30012);
    let mem = InMemoryEngine::new();
    let lsm_obj: &dyn StorageEngine = &lsm;
    let mem_obj: &dyn StorageEngine = &mem;

    let key_pool: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0x00],
        vec![0x00, 0x00],
        b"a".to_vec(),
        b"a\0b".to_vec(),
        b"b".to_vec(),
        b"c".to_vec(),
        vec![0x80, 0xFF],
        vec![0xFF],
        vec![0xFF, 0xFF],
    ];

    let mut rng = SplitMix64::new(0x0003_0012_CAFE_BABE_u64);
    for op_idx in 0..500usize {
        let roll = rng.gen_range_usize(100);
        match roll {
            0..=44 => {
                // put (including empty values and binary payloads)
                let k = key_pool[rng.gen_range_usize(key_pool.len())].clone();
                let v = if rng.gen_bool(1, 5) {
                    Vec::new()
                } else {
                    rng.gen_bytes(1, 64)
                };
                lsm_obj.put(k.clone(), v.clone()).unwrap();
                mem_obj.put(k, v).unwrap();
            }
            45..=64 => {
                // delete
                let k = &key_pool[rng.gen_range_usize(key_pool.len())];
                lsm_obj.delete(k).unwrap();
                mem_obj.delete(k).unwrap();
            }
            65..=79 => {
                // get
                let k = &key_pool[rng.gen_range_usize(key_pool.len())];
                let a = lsm_obj.get(k).unwrap();
                let b = mem_obj.get(k).unwrap();
                assert_eq!(a, b, "op {op_idx}: get({k:?}) mismatch");
            }
            80..=94 => {
                // half-open scan (including equal and inverted bounds)
                let s = &key_pool[rng.gen_range_usize(key_pool.len())];
                let e = &key_pool[rng.gen_range_usize(key_pool.len())];
                let a = lsm_obj.scan(s, e).unwrap();
                let b = mem_obj.scan(s, e).unwrap();
                assert_eq!(a, b, "op {op_idx}: scan({s:?}, {e:?}) mismatch");
            }
            _ => {
                // flush
                lsm_obj.flush().unwrap();
                mem_obj.flush().unwrap();
            }
        }
    }

    assert_eq!(
        lsm_obj.scan(b"", b"\xff\xff\xff").unwrap(),
        mem_obj.scan(b"", b"\xff\xff\xff").unwrap()
    );
    lsm.close().unwrap();
}
