#![forbid(unsafe_code)]

//! Opaque-box E2E recovery, corruption, manifest, orphan cleanup, and SIGKILL
//! crash-recovery tests for `strata-storage`.
//!
//! Covers all 30 specs assigned to `e2e_storage_recovery.rs` in `TEST_INFRA.md`:
//! - Tier 1 (8): `T1-F06-01..05`, `T1-F08-05`, `T1-F13-04`, `T1-F13-05`
//! - Tier 2 (17): `T2-F06-01..06`, `T2-F07-01..04`, `T2-F08-01..04`, `T2-F08-06`,
//!   `T2-F13-04`, `T2-F13-05`
//! - Tier 3 (3): `T3-06`, `T3-09`, `T3-11`
//! - Tier 4 (2): `T4-03`, `T4-07` (+ `#[ignore]` 10-round cumulative soak)
//!
//! Zero internal `strata_storage` modules are imported.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use strata_common::{StorageEngine, StrataError};
use strata_storage::{LsmEngine, LsmOptions};

use common::{
    append_bytes, assert_engine_matches_map, copy_dir_recursive, crc32c, encode_manifest,
    encode_manifest_with_footer, encode_wal_record, encode_wal_record_raw, find_files_with_ext,
    flip_byte, parse_index_block_handles, parse_manifest, parse_wal_record_offsets, payload,
    read_current_manifest_id, read_manifest_snapshot_info, read_sst_footer,
    recompute_block_trailer_crc, recompute_sst_footer_crc, truncate_file, write_sst_footer,
    ManifestRecord, SplitMix64, TempDir, BLOOM_MAX_BYTES, KEY_KIND_DELETE, KEY_KIND_PUT,
    MANIFEST_FOOTER_MAGIC, MANIFEST_FOOTER_SIZE, MANIFEST_HEADER_SIZE, MANIFEST_MAGIC,
    MAX_USER_KEY_LEN, MAX_WAL_RECORD_SIZE, SST_BLOCK_TRAILER_SIZE, SST_FOOTER_SIZE, TAG_ADD_FILE,
    TAG_REMOVE_FILE, TAG_SET_NEXT_SEQ,
};

// ---------------------------------------------------------------------------
// Local Opaque-Box Helpers
// ---------------------------------------------------------------------------

fn recovery_opts(seed: u64, sync_on_write: bool) -> LsmOptions {
    let mut opts = common::manual_clock_opts(1_000, seed);
    opts.sync_on_write = sync_on_write;
    opts.enable_background_compaction = false;
    opts
}

fn assert_corruption<T>(res: Result<T, StrataError>, ctx: &str) {
    match res {
        Err(StrataError::Corruption(_)) => {}
        Err(other) => panic!("{ctx}: expected Err(StrataError::Corruption(_)), got Err({other:?})"),
        Ok(_) => panic!("{ctx}: expected Err(StrataError::Corruption(_)), got Ok(_)"),
    }
}

fn assert_io_or_corruption<T>(res: Result<T, StrataError>, ctx: &str) {
    match res {
        Err(StrataError::Io(_)) | Err(StrataError::Corruption(_)) => {}
        Err(other) => {
            panic!("{ctx}: expected Err(StrataError::Io(_) | StrataError::Corruption(_)), got Err({other:?})")
        }
        Ok(_) => {
            panic!(
                "{ctx}: expected Err(StrataError::Io(_) | StrataError::Corruption(_)), got Ok(_)"
            )
        }
    }
}

fn single_wal_path(dir: &Path) -> PathBuf {
    let wals = find_files_with_ext(dir, "wal");
    assert_eq!(
        wals.len(),
        1,
        "expected 1 WAL in {}, found {wals:?}",
        dir.display()
    );
    wals.into_iter().next().unwrap()
}

fn single_sst_path(dir: &Path) -> PathBuf {
    let ssts = find_files_with_ext(dir, "sst");
    assert_eq!(
        ssts.len(),
        1,
        "expected 1 SST in {}, found {ssts:?}",
        dir.display()
    );
    ssts.into_iter().next().unwrap()
}

fn wal_path_for_id(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("{id:06}.wal"))
}

fn sst_path_for_id(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("{id:06}.sst"))
}

fn manifest_path_for_id(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("MANIFEST-{id:06}"))
}

fn clone_dir(src: &Path, parent: &Path, label: &str) -> PathBuf {
    let dst = parent.join(label);
    if dst.exists() {
        let _ = fs::remove_dir_all(&dst);
    }
    copy_dir_recursive(src, &dst).expect("copy_dir_recursive failed");
    dst
}

fn create_multi_block_sst_db(
    dir: &Path,
    block_size: usize,
    bloom_bits: usize,
    count: usize,
    val_len: usize,
    seed: u64,
) -> (PathBuf, BTreeMap<Vec<u8>, Vec<u8>>) {
    let mut opts = recovery_opts(seed, false);
    opts.block_size_bytes = block_size;
    opts.bloom_bits_per_key = bloom_bits;
    opts.memtable_size_bytes = 256 * 1024;
    let engine = LsmEngine::open_with_options(dir, opts).expect("open failed");
    let mut expected = BTreeMap::new();
    for i in 0..count {
        let k = format!("key_{i:06}").into_bytes();
        let v = payload(seed.wrapping_add(i as u64), val_len);
        engine.put(k.clone(), v.clone()).expect("put failed");
        expected.insert(k, v);
    }
    engine.flush().expect("flush failed");
    engine.close().expect("close failed");
    let sst = single_sst_path(dir);
    (sst, expected)
}

/// Parses an ADR 0002 Data/Index Block (including trailing 5-byte trailer) into
/// `(offsets_start, num_entries, entry_offsets)`.
fn parse_block_layout(block_with_trailer: &[u8]) -> (usize, usize, Vec<usize>) {
    assert!(
        block_with_trailer.len() >= 9,
        "block too short: {}",
        block_with_trailer.len()
    );
    let payload_len = block_with_trailer.len() - SST_BLOCK_TRAILER_SIZE;
    let p = &block_with_trailer[..payload_len];
    let num_entries =
        u32::from_le_bytes(p[payload_len - 4..payload_len].try_into().unwrap()) as usize;
    let offsets_start = payload_len - 4 - num_entries * 4;
    let mut offsets = Vec::with_capacity(num_entries);
    for i in 0..num_entries {
        let pos = offsets_start + i * 4;
        offsets.push(u32::from_le_bytes(p[pos..pos + 4].try_into().unwrap()) as usize);
    }
    (offsets_start, num_entries, offsets)
}

fn parse_data_block_first_user_key(block_with_trailer: &[u8]) -> Vec<u8> {
    let (_, num_entries, offsets) = parse_block_layout(block_with_trailer);
    assert!(num_entries >= 1, "data block must have at least 1 entry");
    let off = offsets[0];
    let klen = u32::from_le_bytes(block_with_trailer[off..off + 4].try_into().unwrap()) as usize;
    block_with_trailer[off + 4..off + 4 + klen].to_vec()
}

struct AddFileSpec<'a> {
    level: u32,
    file_id: u64,
    file_size: u64,
    min_key: &'a [u8],
    max_key: &'a [u8],
    min_seq: u64,
    max_seq: u64,
    entry_count: u64,
}

fn encode_add_file_body(spec: AddFileSpec<'_>) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&spec.level.to_le_bytes());
    body.extend_from_slice(&spec.file_id.to_le_bytes());
    body.extend_from_slice(&spec.file_size.to_le_bytes());
    body.extend_from_slice(&(spec.min_key.len() as u32).to_le_bytes());
    body.extend_from_slice(spec.min_key);
    body.extend_from_slice(&(spec.max_key.len() as u32).to_le_bytes());
    body.extend_from_slice(spec.max_key);
    body.extend_from_slice(&spec.min_seq.to_le_bytes());
    body.extend_from_slice(&spec.max_seq.to_le_bytes());
    body.extend_from_slice(&spec.entry_count.to_le_bytes());
    body
}

fn encode_remove_file_body(level: u32, file_id: u64) -> Vec<u8> {
    let mut body = Vec::with_capacity(12);
    body.extend_from_slice(&level.to_le_bytes());
    body.extend_from_slice(&file_id.to_le_bytes());
    body
}

fn recompute_manifest_footer_crc(bytes: &mut [u8]) {
    let len = bytes.len();
    assert!(len >= MANIFEST_HEADER_SIZE + MANIFEST_FOOTER_SIZE);
    let crc = crc32c(&bytes[..len - 4]);
    bytes[len - 4..len].copy_from_slice(&crc.to_le_bytes());
}

fn expect_corruption_on_open_or_read(dir: &Path, opts: LsmOptions, resident_key: &[u8], ctx: &str) {
    match LsmEngine::open_with_options(dir, opts) {
        Err(StrataError::Corruption(_)) => {}
        Err(other) => panic!("{ctx}: expected Corruption on open, got {other:?}"),
        Ok(engine) => {
            let get_res = engine.get(resident_key);
            if matches!(get_res, Err(StrataError::Corruption(_))) {
                return;
            }
            let scan_res = engine.scan_all();
            if matches!(scan_res, Err(StrataError::Corruption(_))) {
                return;
            }
            panic!(
                "{ctx}: expected Corruption on open(), get({resident_key:?}), or scan_all(); got get={get_res:?}, scan={scan_res:?}"
            );
        }
    }
}

fn expect_corruption_on_open_or_scan(dir: &Path, opts: LsmOptions, ctx: &str) {
    match LsmEngine::open_with_options(dir, opts) {
        Err(StrataError::Corruption(_)) => {}
        Err(other) => panic!("{ctx}: expected Corruption on open, got {other:?}"),
        Ok(engine) => {
            let scan_res = engine.scan_all();
            assert_corruption(scan_res, ctx);
        }
    }
}

fn write_wal_file_with_records(dir: &Path, wal_id: u64, records: &[Vec<u8>]) -> PathBuf {
    let path = wal_path_for_id(dir, wal_id);
    let mut buf = Vec::new();
    for rec in records {
        buf.extend_from_slice(rec);
    }
    fs::write(&path, buf).expect("write wal file failed");
    path
}

// ===========================================================================
// Tier 1 — Feature Coverage (8 specs)
// ===========================================================================

#[test]
fn t1_f06_01_wal_replay_puts_and_deletes() {
    let tmp = TempDir::new("t1-f06-01");
    let mut expected = BTreeMap::new();

    {
        let engine = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x10601, true))
            .expect("open failed");
        for i in 0..50usize {
            let k = format!("k_{i:03}").into_bytes();
            let v = payload(0x1000 + i as u64, 32);
            engine.put(k.clone(), v.clone()).expect("put failed");
            expected.insert(k, v);
        }
        for i in 0..15usize {
            let k = format!("k_{:03}", i * 3).into_bytes();
            engine.delete(&k).expect("delete failed");
            expected.remove(&k);
        }
        // Drop without flush().
    }

    let wals = find_files_with_ext(tmp.path(), "wal");
    assert!(!wals.is_empty(), "expected *.wal file on disk");

    let reopened = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x10601, true))
        .expect("reopen failed");
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().expect("close failed");
}

#[test]
fn t1_f06_02_wal_and_sst_combined_recovery_and_next_seq() {
    let tmp = TempDir::new("t1-f06-02");
    let mut expected = BTreeMap::new();
    let pre_close_next_seq;

    {
        let engine = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x10602, true))
            .expect("open failed");
        for i in 0..20usize {
            let k = format!("sst_{i:03}").into_bytes();
            let v = payload(0x2000 + i as u64, 48);
            engine
                .put(k.clone(), v.clone())
                .expect("put sst key failed");
            expected.insert(k, v);
        }
        engine.flush().expect("flush failed");

        for i in 0..20usize {
            let k = format!("wal_{i:03}").into_bytes();
            let v = payload(0x3000 + i as u64, 48);
            engine
                .put(k.clone(), v.clone())
                .expect("put wal key failed");
            expected.insert(k, v);
        }
        pre_close_next_seq = engine.stats().next_seq;
        assert!(
            pre_close_next_seq >= 40,
            "expected next_seq >= 40, got {pre_close_next_seq}"
        );
    }

    let reopened = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x10602, true))
        .expect("reopen failed");
    assert_engine_matches_map(&reopened, &expected);
    let post_seq = reopened.stats().next_seq;
    assert!(
        post_seq >= pre_close_next_seq && post_seq >= 40,
        "next_seq regressed: pre={pre_close_next_seq}, post={post_seq}"
    );
    reopened.close().expect("close failed");
}

#[test]
fn t1_f06_03_wal_torn_tail_incomplete_header() {
    let tmp = TempDir::new("t1-f06-03");
    let mut expected = BTreeMap::new();

    {
        let engine = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x10603, true))
            .expect("open failed");
        for i in 0..10usize {
            let k = format!("rec_{i:02}").into_bytes();
            let v = payload(0x4000 + i as u64, 24);
            engine.put(k.clone(), v.clone()).expect("put failed");
            expected.insert(k, v);
        }
    }

    let wal = single_wal_path(tmp.path());
    let valid_len = fs::metadata(&wal).unwrap().len();
    append_bytes(&wal, &[0xDE, 0xAD, 0xBE]);
    assert_eq!(fs::metadata(&wal).unwrap().len(), valid_len + 3);

    let reopened = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x10603, true))
        .expect("reopen with 3-byte torn tail should succeed");
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().expect("close failed");

    // Verify original torn WAL was truncated back to valid_len.
    assert_eq!(
        fs::metadata(&wal).unwrap().len(),
        valid_len,
        "torn 3-byte header should be truncated on recovery"
    );
}

#[test]
fn t1_f06_04_wal_torn_tail_truncated_final_payload() {
    let tmp = TempDir::new("t1-f06-04");
    let mut expected = BTreeMap::new();

    {
        let engine = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x10604, true))
            .expect("open failed");
        for i in 0..10usize {
            let k = format!("rec_{i:02}").into_bytes();
            let v = payload(0x5000 + i as u64, 40);
            engine.put(k.clone(), v.clone()).expect("put failed");
            if i < 9 {
                expected.insert(k, v);
            }
        }
    }

    let wal = single_wal_path(tmp.path());
    let bytes = fs::read(&wal).unwrap();
    let offsets = parse_wal_record_offsets(&bytes);
    assert_eq!(offsets.len(), 10, "expected 10 WAL records");
    let (last_off, last_payload_len) = offsets[9];
    let trunc_len = (last_off + 8 + (last_payload_len as usize) / 2) as u64;
    truncate_file(&wal, trunc_len);

    let reopened = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x10604, true))
        .expect("reopen with truncated final payload should succeed");
    assert_engine_matches_map(&reopened, &expected);
    assert_eq!(reopened.get(b"rec_09").unwrap(), None);
    reopened.close().expect("close failed");
}

#[test]
fn t1_f06_05_wal_post_torn_tail_recovery_new_writes() {
    let tmp = TempDir::new("t1-f06-05");
    let mut expected = BTreeMap::new();

    {
        let engine = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x10605, true))
            .expect("open failed");
        for i in 0..10usize {
            let k = format!("k_{i:02}").into_bytes();
            let v = payload(0x6000 + i as u64, 20);
            engine.put(k.clone(), v.clone()).expect("put failed");
            expected.insert(k, v);
        }
    }

    let wal = single_wal_path(tmp.path());
    append_bytes(&wal, &[0x11, 0x22, 0x33]);

    {
        let engine = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x10605, true))
            .expect("recovery reopen failed");
        assert_engine_matches_map(&engine, &expected);

        for i in 0..2usize {
            let k = format!("k_{i:02}").into_bytes();
            let v = payload(0x6100 + i as u64, 28);
            engine.put(k.clone(), v.clone()).expect("overwrite failed");
            expected.insert(k, v);
        }
        for i in 2..4usize {
            let k = format!("k_{i:02}").into_bytes();
            engine.delete(&k).expect("delete failed");
            expected.remove(&k);
        }
        for i in 10..15usize {
            let k = format!("k_{i:02}").into_bytes();
            let v = payload(0x6200 + i as u64, 16);
            engine.put(k.clone(), v.clone()).expect("new put failed");
            expected.insert(k, v);
        }
    }

    let reopened = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x10605, true))
        .expect("second reopen failed");
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().expect("close failed");
}

#[test]
fn t1_f08_05_orphan_tmp_files_cleaned_on_open() {
    let tmp = TempDir::new("t1-f08-05");
    let mut expected = BTreeMap::new();

    {
        let engine = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x10805, false))
            .expect("open failed");
        for i in 0..10usize {
            let k = format!("stable_{i:02}").into_bytes();
            let v = payload(0x8000 + i as u64, 32);
            engine.put(k.clone(), v.clone()).expect("put failed");
            expected.insert(k, v);
        }
        engine.flush().expect("flush failed");
        engine.close().expect("close failed");
    }

    let orphan_sst = tmp.path().join("999999.sst.tmp");
    let orphan_manifest = tmp.path().join("MANIFEST-999999.tmp");
    let orphan_current = tmp.path().join("CURRENT.tmp");
    fs::write(&orphan_sst, b"partial-sst").unwrap();
    fs::write(&orphan_manifest, b"partial-manifest").unwrap();
    fs::write(&orphan_current, b"MANIFEST-999999\n").unwrap();

    let reopened = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x10805, false))
        .expect("reopen with orphan tmp files failed");
    assert_engine_matches_map(&reopened, &expected);
    assert!(!orphan_sst.exists(), "999999.sst.tmp should be removed");
    assert!(
        !orphan_manifest.exists(),
        "MANIFEST-999999.tmp should be removed"
    );
    assert!(!orphan_current.exists(), "CURRENT.tmp should be removed");
    reopened.close().expect("close failed");
}

// ===========================================================================
// Tier 2 — Boundary & Corner Cases (17 specs)
// ===========================================================================

#[test]
fn t2_f06_01_wal_torn_at_every_byte_boundary() {
    let base = TempDir::new("t2-f06-01-base");
    let cases = TempDir::new("t2-f06-01-cases");

    let mut prefixes: Vec<BTreeMap<Vec<u8>, Vec<u8>>> = Vec::with_capacity(7);
    let mut cur = BTreeMap::new();
    prefixes.push(cur.clone());

    let records: Vec<(Vec<u8>, Vec<u8>)> = (0..6usize)
        .map(|i| {
            (
                format!("k{i}").into_bytes(),
                payload(0x2601 + i as u64, 4 + i),
            )
        })
        .collect();

    {
        let engine = LsmEngine::open_with_options(base.path(), recovery_opts(0x20601, true))
            .expect("open failed");
        for (k, v) in &records {
            engine.put(k.clone(), v.clone()).expect("put failed");
            cur.insert(k.clone(), v.clone());
            prefixes.push(cur.clone());
        }
    }

    let base_wal = single_wal_path(base.path());
    let wal_name = base_wal.file_name().unwrap().to_owned();
    let wal_len = fs::metadata(&base_wal).unwrap().len();
    assert!(
        wal_len > 100 && wal_len < 400,
        "unexpected short WAL len: {wal_len}"
    );

    let mut last_prefix_len = 0usize;
    for len in 0..wal_len {
        let case_dir = clone_dir(base.path(), cases.path(), "run");
        truncate_file(&case_dir.join(&wal_name), len);
        let reopened = LsmEngine::open_with_options(&case_dir, recovery_opts(0x20601, true))
            .unwrap_or_else(|e| panic!("truncate len={len}/{wal_len} failed to recover: {e}"));
        let actual: BTreeMap<Vec<u8>, Vec<u8>> = reopened
            .scan_all()
            .unwrap_or_else(|e| panic!("scan_all failed at len={len}: {e}"))
            .into_iter()
            .collect();
        reopened.close().expect("close failed");

        let matched = prefixes
            .iter()
            .position(|p| p == &actual)
            .unwrap_or_else(|| {
                panic!(
                    "len={len}/{wal_len}: recovered map {actual:?} does not match any valid prefix"
                )
            });
        assert!(
            matched >= last_prefix_len,
            "len={len}: prefix regressed from {last_prefix_len} to {matched}"
        );
        last_prefix_len = matched;
        let _ = fs::remove_dir_all(&case_dir);
    }
    assert!(
        last_prefix_len >= 5,
        "expected truncating near EOF to preserve at least 5 of 6 records, got {last_prefix_len}"
    );
}

#[test]
fn t2_f06_02_wal_mid_log_final_and_non_final_bit_flips() {
    let base = TempDir::new("t2-f06-02-base");
    let cases = TempDir::new("t2-f06-02-cases");

    {
        let engine = LsmEngine::open_with_options(base.path(), recovery_opts(0x20602, true))
            .expect("open failed");
        for i in 0..10usize {
            let k = format!("key_{i:02}").into_bytes();
            let v = payload(0x2602 + i as u64, 10);
            engine.put(k.clone(), v.clone()).expect("put failed");
        }
    }

    let base_wal = single_wal_path(base.path());
    let wal_name = base_wal.file_name().unwrap().to_owned();
    let wal_bytes = fs::read(&base_wal).unwrap();
    let offsets = parse_wal_record_offsets(&wal_bytes);
    assert_eq!(offsets.len(), 10);

    // (a) Flip 1 bit in record #3 (index 2) across all 8 fields.
    let (rec_off, rec_payload_len) = offsets[2];
    assert!(
        rec_payload_len >= 18,
        "record #3 payload_len must be >= 18 so flipping LSB triggers CRC mismatch"
    );
    let key_len =
        u32::from_le_bytes(wal_bytes[rec_off + 17..rec_off + 21].try_into().unwrap()) as usize;
    let field_offsets = [
        ("payload_len", rec_off),
        ("crc32c", rec_off + 4),
        ("kind", rec_off + 8),
        ("seq", rec_off + 9),
        ("key_len", rec_off + 17),
        ("key", rec_off + 21),
        ("val_len", rec_off + 21 + key_len),
        ("val", rec_off + 25 + key_len),
    ];
    for (field, off) in field_offsets {
        let case_dir = clone_dir(base.path(), cases.path(), field);
        flip_byte(&case_dir.join(&wal_name), off, 0x01);
        assert_corruption(
            LsmEngine::open_with_options(&case_dir, recovery_opts(0x20602, true)),
            &format!("record #3 field {field}"),
        );
    }

    // (b) Bit flip in final record (#10) without truncation.
    let (last_off, last_len) = offsets[9];
    let case_dir = clone_dir(base.path(), cases.path(), "final_record");
    flip_byte(
        &case_dir.join(&wal_name),
        last_off + 8 + (last_len as usize) - 1,
        0x01,
    );
    assert_corruption(
        LsmEngine::open_with_options(&case_dir, recovery_opts(0x20602, true)),
        "final record bit flip",
    );

    // (c) Corrupt record in non-final 000001.wal while valid 000002.wal exists.
    let multi_tmp = TempDir::new("t2-f06-02-multi");
    {
        let engine = LsmEngine::open_with_options(multi_tmp.path(), recovery_opts(0x20602, true))
            .expect("open failed");
        engine.put(b"base".to_vec(), b"val".to_vec()).unwrap();
        engine.flush().unwrap();
        engine.close().unwrap();
    }
    let info = read_manifest_snapshot_info(multi_tmp.path());
    let id1 = info.next_file_id;
    let id2 = info.next_file_id + 1;
    let rec1 = encode_wal_record(KEY_KIND_PUT, info.next_seq, b"w1", b"val1");
    let rec2 = encode_wal_record(KEY_KIND_PUT, info.next_seq + 1, b"w2", b"val2");
    let w1 = write_wal_file_with_records(multi_tmp.path(), id1, &[rec1]);
    let _w2 = write_wal_file_with_records(multi_tmp.path(), id2, &[rec2]);
    flip_byte(&w1, 12, 0x01);
    assert_corruption(
        LsmEngine::open_with_options(multi_tmp.path(), recovery_opts(0x20602, true)),
        "corrupt non-final WAL alongside valid newer WAL",
    );
}

#[test]
fn t2_f06_03_wal_bounds_oom_inner_fields_and_zero_tail() {
    let base = TempDir::new("t2-f06-03-base");
    let cases = TempDir::new("t2-f06-03-cases");

    {
        let engine = LsmEngine::open_with_options(base.path(), recovery_opts(0x20603, false))
            .expect("open failed");
        engine.put(b"anchor".to_vec(), b"value".to_vec()).unwrap();
        engine.flush().unwrap();
        engine.close().unwrap();
    }
    let info = read_manifest_snapshot_info(base.path());
    let valid_rec = encode_wal_record(KEY_KIND_PUT, info.next_seq, b"good", b"ok");

    // (a) Invalid outer payload_len values (no allocation/OOM).
    for (label, bad_len) in [
        ("len_0", 0u32),
        ("len_1", 1u32),
        ("len_16", 16u32),
        ("len_u32_max_minus_3", u32::MAX - 3),
        ("len_over_max", (MAX_WAL_RECORD_SIZE as u32) + 1),
    ] {
        let dir = clone_dir(base.path(), cases.path(), label);
        let mut tail = Vec::with_capacity(8);
        tail.extend_from_slice(&bad_len.to_le_bytes());
        tail.extend_from_slice(&0u32.to_le_bytes());
        let mut recs = vec![valid_rec.clone()];
        recs.push(tail);
        write_wal_file_with_records(&dir, info.next_file_id, &recs);
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20603, false)),
            label,
        );
    }

    // (b) Inner key_len / val_len with recomputed valid CRC32C.
    let inner_cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "inner_klen_max",
            encode_wal_record_raw(KEY_KIND_PUT, info.next_seq + 1, u32::MAX, b"", 0, b""),
        ),
        (
            "inner_klen_vlen_overflow",
            encode_wal_record_raw(
                KEY_KIND_PUT,
                info.next_seq + 1,
                u32::MAX,
                b"",
                u32::MAX,
                b"",
            ),
        ),
        (
            "inner_len_mismatch_short",
            encode_wal_record_raw(KEY_KIND_PUT, info.next_seq + 1, 2, b"a", 2, b"b"),
        ),
        (
            "inner_trailing_garbage",
            encode_wal_record_raw(KEY_KIND_PUT, info.next_seq + 1, 1, b"ab", 1, b"cd"),
        ),
        // (c) Delete with non-empty value (valid CRC32C).
        (
            "delete_non_empty_val",
            encode_wal_record(KEY_KIND_DELETE, info.next_seq + 1, b"good", b"nope"),
        ),
        // (d) 64-byte zero-filled EOF tail.
        ("zero_filled_tail", vec![0u8; 64]),
    ];
    for (label, bad_rec) in inner_cases {
        let dir = clone_dir(base.path(), cases.path(), label);
        write_wal_file_with_records(&dir, info.next_file_id, &[valid_rec.clone(), bad_rec]);
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20603, false)),
            label,
        );
    }

    // (e) In-range payload_len > remaining file bytes (torn EOF tail) -> Ok & preserves prior.
    let dir = clone_dir(base.path(), cases.path(), "in_range_torn_len");
    let total_so_far = valid_rec.len() as u32;
    let torn_len = total_so_far + 1024;
    assert!((torn_len as usize) <= MAX_WAL_RECORD_SIZE);
    let mut header = Vec::with_capacity(8);
    header.extend_from_slice(&torn_len.to_le_bytes());
    header.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    write_wal_file_with_records(&dir, info.next_file_id, &[valid_rec, header]);
    let reopened = LsmEngine::open_with_options(&dir, recovery_opts(0x20603, false))
        .expect("in-range torn payload_len should recover cleanly");
    assert_eq!(reopened.get(b"anchor").unwrap(), Some(b"value".to_vec()));
    assert_eq!(reopened.get(b"good").unwrap(), Some(b"ok".to_vec()));
    reopened.close().expect("close failed");
}

#[test]
fn t2_f06_04_wal_invalid_kind_with_valid_crc() {
    let tmp = TempDir::new("t2-f06-04");
    {
        let engine = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x20604, false))
            .expect("open failed");
        engine.put(b"a".to_vec(), b"1".to_vec()).unwrap();
        engine.flush().unwrap();
        engine.close().unwrap();
    }
    let info = read_manifest_snapshot_info(tmp.path());
    let good = encode_wal_record(KEY_KIND_PUT, info.next_seq, b"b", b"2");
    let bad = encode_wal_record(0x7F, info.next_seq + 1, b"c", b"3");
    write_wal_file_with_records(tmp.path(), info.next_file_id, &[good, bad]);

    assert_corruption(
        LsmEngine::open_with_options(tmp.path(), recovery_opts(0x20604, false)),
        "invalid WAL kind 0x7F with valid CRC32C",
    );
}

#[test]
fn t2_f06_05_wal_zero_byte_alongside_committed_sst() {
    let tmp = TempDir::new("t2-f06-05");
    let mut expected = BTreeMap::new();
    {
        let engine = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x20605, false))
            .expect("open failed");
        for i in 0..10usize {
            let k = format!("sst_{i:02}").into_bytes();
            let v = payload(0x2605 + i as u64, 32);
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        engine.flush().unwrap();
        engine.close().unwrap();
    }
    let info = read_manifest_snapshot_info(tmp.path());
    let zero_wal = wal_path_for_id(tmp.path(), info.next_file_id);
    fs::write(&zero_wal, b"").unwrap();
    assert_eq!(fs::metadata(&zero_wal).unwrap().len(), 0);

    let reopened = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x20605, false))
        .expect("zero-byte WAL alongside SST should reopen cleanly");
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().expect("close failed");
}

#[test]
fn t2_f06_06_wal_corrupt_record1_in_rotated_newer_wal() {
    let tmp = TempDir::new("t2-f06-06");
    {
        let engine = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x20606, false))
            .expect("open failed");
        for i in 0..10usize {
            let k = format!("old_{i:02}").into_bytes();
            engine.put(k.clone(), b"persisted".to_vec()).unwrap();
        }
        engine.flush().unwrap();
        engine.close().unwrap();
    }
    let info = read_manifest_snapshot_info(tmp.path());
    let rec1 = encode_wal_record(KEY_KIND_PUT, info.next_seq, b"new1", b"val1");
    let rec2 = encode_wal_record(KEY_KIND_PUT, info.next_seq + 1, b"new2", b"val2");
    let newer_wal = write_wal_file_with_records(tmp.path(), info.next_file_id, &[rec1, rec2]);
    // Corrupt record #1 payload byte.
    flip_byte(&newer_wal, 10, 0x01);

    assert_corruption(
        LsmEngine::open_with_options(tmp.path(), recovery_opts(0x20606, false)),
        "corrupt record #1 in rotated newer WAL",
    );
}

#[test]
fn t2_f07_01_sst_corrupt_footer() {
    let base = TempDir::new("t2-f07-01-base");
    let cases = TempDir::new("t2-f07-01-cases");
    let (sst_path, _) = create_multi_block_sst_db(base.path(), 512, 10, 40, 64, 0x20701);
    let sst_name = sst_path.file_name().unwrap().to_owned();
    let orig = fs::read(&sst_path).unwrap();
    let orig_len = orig.len();
    let base_footer = read_sst_footer(&orig);

    // (a) Flip bits in footer crc32c.
    {
        let dir = clone_dir(base.path(), cases.path(), "bad_crc");
        flip_byte(&dir.join(&sst_name), orig_len - 2, 0x01);
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20701, false)),
            "footer bad crc32c",
        );
    }

    // (b) & (c) Mutate footer fields with recomputed valid CRC32C.
    type FooterMutator = (&'static str, Box<dyn Fn(&mut common::SstFooterInfo)>);
    let mut_cases: Vec<FooterMutator> = vec![
        ("bad_magic", Box::new(|f| f.magic ^= 1)),
        ("bad_version", Box::new(|f| f.version = 99)),
        (
            "oob_index_handle",
            Box::new(move |f| f.index_offset = orig_len as u64),
        ),
        (
            "u64_overflow_index_handle",
            Box::new(|f| {
                f.index_offset = u64::MAX - 4;
                f.index_size = 16;
            }),
        ),
        (
            "overlapping_filter_index",
            Box::new(|f| {
                f.filter_offset = f.index_offset;
                f.filter_size = f.index_size;
            }),
        ),
        ("index_size_0", Box::new(|f| f.index_size = 0)),
        ("index_size_8", Box::new(|f| f.index_size = 8)),
        ("filter_size_1", Box::new(|f| f.filter_size = 1)),
        ("filter_size_10", Box::new(|f| f.filter_size = 10)),
        (
            "filter_size_huge_oom",
            Box::new(|f| {
                f.filter_offset = 0;
                f.filter_size = u64::MAX / 2;
            }),
        ),
        (
            "filter_size_over_bloom_max",
            Box::new(|f| {
                f.filter_offset = 0;
                f.filter_size = (BLOOM_MAX_BYTES + 1024) as u64;
            }),
        ),
    ];

    for (label, mutate) in mut_cases {
        let dir = clone_dir(base.path(), cases.path(), label);
        let mut buf = orig.clone();
        let mut footer = base_footer;
        mutate(&mut footer);
        write_sst_footer(&mut buf, &footer);
        let mut raw_footer: [u8; SST_FOOTER_SIZE] =
            buf[orig_len - SST_FOOTER_SIZE..].try_into().unwrap();
        recompute_sst_footer_crc(&mut raw_footer);
        buf[orig_len - SST_FOOTER_SIZE..].copy_from_slice(&raw_footer);
        fs::write(dir.join(&sst_name), buf).unwrap();
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20701, false)),
            label,
        );
    }
}

#[test]
fn t2_f07_02_sst_truncated_and_trailing_bytes() {
    let base = TempDir::new("t2-f07-02-base");
    let cases = TempDir::new("t2-f07-02-cases");
    let (sst_path, _) = create_multi_block_sst_db(base.path(), 512, 10, 40, 64, 0x20702);
    let sst_name = sst_path.file_name().unwrap().to_owned();
    let orig_len = fs::metadata(&sst_path).unwrap().len();

    for new_len in [0u64, 1, 47, 48, orig_len / 2, orig_len - 1] {
        let dir = clone_dir(base.path(), cases.path(), &format!("trunc_{new_len}"));
        truncate_file(&dir.join(&sst_name), new_len);
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20702, false)),
            &format!("SST truncated to {new_len}"),
        );
    }

    for extra in [1usize, 16] {
        let dir = clone_dir(base.path(), cases.path(), &format!("trail_{extra}"));
        append_bytes(&dir.join(&sst_name), &vec![0xAB; extra]);
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20702, false)),
            &format!("SST with +{extra} trailing bytes"),
        );
    }
}

#[test]
fn t2_f07_03_sst_corrupt_data_and_index_blocks() {
    let base = TempDir::new("t2-f07-03-base");
    let cases = TempDir::new("t2-f07-03-cases");
    let (sst_path, _) = create_multi_block_sst_db(base.path(), 256, 10, 80, 100, 0x20703);
    let sst_name = sst_path.file_name().unwrap().to_owned();
    let orig = fs::read(&sst_path).unwrap();
    let footer = read_sst_footer(&orig);

    let idx_start = footer.index_offset as usize;
    let idx_end = idx_start + footer.index_size as usize;
    let handles = parse_index_block_handles(&orig[idx_start..idx_end]);
    assert!(
        handles.len() >= 2,
        "expected >= 2 data blocks, got {}",
        handles.len()
    );

    let b0 = (
        handles[0].0 as usize,
        (handles[0].0 + handles[0].1) as usize,
    );
    let mid_i = handles.len() / 2;
    let bm = (
        handles[mid_i].0 as usize,
        (handles[mid_i].0 + handles[mid_i].1) as usize,
    );
    let key_b0 = parse_data_block_first_user_key(&orig[b0.0..b0.1]);
    let key_bm = parse_data_block_first_user_key(&orig[bm.0..bm.1]);

    // (a) Flip 1 byte inside Data Block 0 payload.
    {
        let dir = clone_dir(base.path(), cases.path(), "flip_data_b0");
        flip_byte(&dir.join(&sst_name), b0.0 + 4, 0x01);
        expect_corruption_on_open_or_read(
            &dir,
            recovery_opts(0x20703, false),
            &key_b0,
            "Data Block 0 bit flip",
        );
    }

    // (b) Flip 1 byte inside non-first Data Block payload.
    {
        let dir = clone_dir(base.path(), cases.path(), "flip_data_bm");
        flip_byte(&dir.join(&sst_name), bm.0 + 4, 0x01);
        expect_corruption_on_open_or_read(
            &dir,
            recovery_opts(0x20703, false),
            &key_bm,
            "non-first Data Block bit flip",
        );
    }

    // (c) Corrupt Data Block structural metadata (num_entries & offset_0) with valid trailer CRC32C.
    for (tag, (bs, be), resident) in [("b0", b0, &key_b0), ("bm", bm, &key_bm)] {
        // Bad num_entries
        {
            let dir = clone_dir(
                base.path(),
                cases.path(),
                &format!("data_{tag}_num_entries"),
            );
            let mut buf = orig.clone();
            let (offsets_start, num_entries, _) = parse_block_layout(&buf[bs..be]);
            let num_pos = bs + offsets_start + num_entries * 4;
            buf[num_pos..num_pos + 4].copy_from_slice(&(num_entries as u32 + 50).to_le_bytes());
            recompute_block_trailer_crc(&mut buf[bs..be]);
            fs::write(dir.join(&sst_name), buf).unwrap();
            expect_corruption_on_open_or_read(
                &dir,
                recovery_opts(0x20703, false),
                resident,
                &format!("Data Block {tag} bad num_entries"),
            );
        }
        // Bad offset_0 (non-zero)
        {
            let dir = clone_dir(base.path(), cases.path(), &format!("data_{tag}_offset0"));
            let mut buf = orig.clone();
            let (offsets_start, _, _) = parse_block_layout(&buf[bs..be]);
            let off0_pos = bs + offsets_start;
            buf[off0_pos..off0_pos + 4].copy_from_slice(&1u32.to_le_bytes());
            recompute_block_trailer_crc(&mut buf[bs..be]);
            fs::write(dir.join(&sst_name), buf).unwrap();
            expect_corruption_on_open_or_read(
                &dir,
                recovery_opts(0x20703, false),
                resident,
                &format!("Data Block {tag} bad offset_0"),
            );
        }
    }

    // (d) Corrupt Index Block: raw bit flip, bad num_entries, bad offset_0, bad BlockHandle.
    {
        let dir = clone_dir(base.path(), cases.path(), "index_flip");
        flip_byte(&dir.join(&sst_name), idx_start + 4, 0x01);
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20703, false)),
            "Index Block bit flip",
        );
    }
    {
        let dir = clone_dir(base.path(), cases.path(), "index_num_entries");
        let mut buf = orig.clone();
        let (offsets_start, num_entries, _) = parse_block_layout(&buf[idx_start..idx_end]);
        let num_pos = idx_start + offsets_start + num_entries * 4;
        buf[num_pos..num_pos + 4].copy_from_slice(&(num_entries as u32 + 99).to_le_bytes());
        recompute_block_trailer_crc(&mut buf[idx_start..idx_end]);
        fs::write(dir.join(&sst_name), buf).unwrap();
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20703, false)),
            "Index Block bad num_entries",
        );
    }
    {
        let dir = clone_dir(base.path(), cases.path(), "index_offset0");
        let mut buf = orig.clone();
        let (offsets_start, _, _) = parse_block_layout(&buf[idx_start..idx_end]);
        let off0_pos = idx_start + offsets_start;
        buf[off0_pos..off0_pos + 4].copy_from_slice(&2u32.to_le_bytes());
        recompute_block_trailer_crc(&mut buf[idx_start..idx_end]);
        fs::write(dir.join(&sst_name), buf).unwrap();
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20703, false)),
            "Index Block bad offset_0",
        );
    }
    {
        let dir = clone_dir(base.path(), cases.path(), "index_bad_handle");
        let mut buf = orig.clone();
        let (_, _, offsets) = parse_block_layout(&buf[idx_start..idx_end]);
        let e0 = idx_start + offsets[0];
        let klen = u32::from_le_bytes(buf[e0..e0 + 4].try_into().unwrap()) as usize;
        let handle_off = e0 + common::INTERNAL_KEY_OVERHEAD + klen;
        // Corrupt BlockHandle.size (+128) breaking contiguity check.
        let orig_sz = u64::from_le_bytes(buf[handle_off + 8..handle_off + 16].try_into().unwrap());
        buf[handle_off + 8..handle_off + 16].copy_from_slice(&(orig_sz + 128).to_le_bytes());
        recompute_block_trailer_crc(&mut buf[idx_start..idx_end]);
        fs::write(dir.join(&sst_name), buf).unwrap();
        expect_corruption_on_open_or_scan(
            &dir,
            recovery_opts(0x20703, false),
            "Index Block bad handle",
        );
    }
}

#[test]
fn t2_f07_04_sst_block_trailer_crc_compression_and_bloom_decode() {
    let base = TempDir::new("t2-f07-04-base");
    let cases = TempDir::new("t2-f07-04-cases");
    let (sst_path, _) = create_multi_block_sst_db(base.path(), 256, 10, 80, 100, 0x20704);
    let sst_name = sst_path.file_name().unwrap().to_owned();
    let orig = fs::read(&sst_path).unwrap();
    let footer = read_sst_footer(&orig);
    assert!(footer.filter_size >= 11, "expected bloom filter block");

    let idx_range = (
        footer.index_offset as usize,
        (footer.index_offset + footer.index_size) as usize,
    );
    let flt_range = (
        footer.filter_offset as usize,
        (footer.filter_offset + footer.filter_size) as usize,
    );
    let handles = parse_index_block_handles(&orig[idx_range.0..idx_range.1]);
    assert!(handles.len() >= 2);
    let b0_range = (
        handles[0].0 as usize,
        (handles[0].0 + handles[0].1) as usize,
    );
    let b1_range = (
        handles[1].0 as usize,
        (handles[1].0 + handles[1].1) as usize,
    );
    let key_b0 = parse_data_block_first_user_key(&orig[b0_range.0..b0_range.1]);
    let key_b1 = parse_data_block_first_user_key(&orig[b1_range.0..b1_range.1]);

    // (a) & (b) Trailer CRC flip & compression_type 1 / 0xFF across all 4 blocks.
    for (name, (bs, be), resident) in [
        ("data0", b0_range, key_b0.as_slice()),
        ("data1", b1_range, key_b1.as_slice()),
        ("index", idx_range, key_b0.as_slice()),
        ("bloom", flt_range, key_b0.as_slice()),
    ] {
        // Flip trailer crc32c byte.
        {
            let dir = clone_dir(base.path(), cases.path(), &format!("{name}_crc"));
            flip_byte(&dir.join(&sst_name), be - 1, 0x01);
            expect_corruption_on_open_or_read(
                &dir,
                recovery_opts(0x20704, false),
                resident,
                &format!("{name} trailer crc flip"),
            );
        }
        // Mutate compression_type with valid recomputed trailer CRC32C.
        for comp in [1u8, 0xFFu8] {
            let dir = clone_dir(base.path(), cases.path(), &format!("{name}_comp_{comp}"));
            let mut buf = orig.clone();
            buf[be - SST_BLOCK_TRAILER_SIZE] = comp;
            recompute_block_trailer_crc(&mut buf[bs..be]);
            fs::write(dir.join(&sst_name), buf).unwrap();
            expect_corruption_on_open_or_read(
                &dir,
                recovery_opts(0x20704, false),
                resident,
                &format!("{name} compression_type={comp}"),
            );
        }
    }

    // Bloom payload corruptions with recomputed valid trailer CRC32C.
    for (label, mutate) in [
        ("bloom_bad_version", (0usize, 2u8)),
        ("bloom_bad_k_zero", (1usize, 0u8)),
        ("bloom_bad_k_high", (1usize, 31u8)),
    ] {
        let dir = clone_dir(base.path(), cases.path(), label);
        let mut buf = orig.clone();
        buf[flt_range.0 + mutate.0] = mutate.1;
        recompute_block_trailer_crc(&mut buf[flt_range.0..flt_range.1]);
        fs::write(dir.join(&sst_name), buf).unwrap();
        expect_corruption_on_open_or_read(&dir, recovery_opts(0x20704, false), &key_b0, label);
    }
    // Bloom mismatched bit_array_len with valid recomputed trailer CRC32C.
    {
        let dir = clone_dir(base.path(), cases.path(), "bloom_bad_bit_len");
        let mut buf = orig.clone();
        let bad_len = (flt_range.1 - flt_range.0) as u32 + 64;
        buf[flt_range.0 + 2..flt_range.0 + 6].copy_from_slice(&bad_len.to_le_bytes());
        recompute_block_trailer_crc(&mut buf[flt_range.0..flt_range.1]);
        fs::write(dir.join(&sst_name), buf).unwrap();
        expect_corruption_on_open_or_read(
            &dir,
            recovery_opts(0x20704, false),
            &key_b0,
            "bloom mismatched bit_array_len",
        );
    }
}

#[test]
fn t2_f08_01_manifest_corruptions() {
    let base = TempDir::new("t2-f08-01-base");
    let cases = TempDir::new("t2-f08-01-cases");

    {
        let engine = LsmEngine::open_with_options(base.path(), recovery_opts(0x20801, false))
            .expect("open failed");
        engine.put(b"m1".to_vec(), b"val1".to_vec()).unwrap();
        engine.flush().unwrap();
        engine.close().unwrap();
    }
    let cur_id = read_current_manifest_id(base.path());
    let mname = format!("MANIFEST-{cur_id:06}");
    let orig = fs::read(base.path().join(&mname)).unwrap();
    let (magic, version, records) = parse_manifest(&orig);

    // (a) 1-byte flip in record payload, record CRC, and footer snapshot CRC.
    for (label, off) in [
        ("flip_rec_payload", MANIFEST_HEADER_SIZE + 8),
        ("flip_rec_crc", MANIFEST_HEADER_SIZE + 4),
        ("flip_footer_snapshot_crc", orig.len() - 1),
    ] {
        let dir = clone_dir(base.path(), cases.path(), label);
        flip_byte(&dir.join(&mname), off, 0x01);
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20801, false)),
            label,
        );
    }

    // (b) 0-byte manifest.
    {
        let dir = clone_dir(base.path(), cases.path(), "zero_bytes");
        fs::write(dir.join(&mname), b"").unwrap();
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20801, false)),
            "0-byte manifest",
        );
    }

    // (c) Truncated mid-record and at EOF-1.
    for (label, new_len) in [
        ("trunc_mid", (orig.len() / 2) as u64),
        ("trunc_eof_minus_1", (orig.len() - 1) as u64),
    ] {
        let dir = clone_dir(base.path(), cases.path(), label);
        truncate_file(&dir.join(&mname), new_len);
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20801, false)),
            label,
        );
    }

    // (d) Bad 12-byte header magic / version (with recomputed snapshot CRC).
    {
        let dir = clone_dir(base.path(), cases.path(), "bad_magic");
        let mut buf = encode_manifest(MANIFEST_MAGIC ^ 1, version, &records);
        recompute_manifest_footer_crc(&mut buf);
        fs::write(dir.join(&mname), buf).unwrap();
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20801, false)),
            "bad manifest header magic",
        );
    }
    {
        let dir = clone_dir(base.path(), cases.path(), "bad_version");
        let mut buf = encode_manifest(magic, 2, &records);
        recompute_manifest_footer_crc(&mut buf);
        fs::write(dir.join(&mname), buf).unwrap();
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20801, false)),
            "bad manifest header version",
        );
    }

    // (e) Bogus payload_len OOM guards (recompute footer snapshot CRC so length guard runs).
    for (label, bad_len) in [
        ("rec_len_0", 0u32),
        ("rec_len_u32_max", u32::MAX),
        (
            "rec_len_over_max",
            (common::MAX_MANIFEST_RECORD_SIZE as u32) + 1,
        ),
    ] {
        let dir = clone_dir(base.path(), cases.path(), label);
        let mut buf = orig.clone();
        buf[MANIFEST_HEADER_SIZE..MANIFEST_HEADER_SIZE + 4].copy_from_slice(&bad_len.to_le_bytes());
        recompute_manifest_footer_crc(&mut buf);
        fs::write(dir.join(&mname), buf).unwrap();
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20801, false)),
            label,
        );
    }

    // (f) Invalid VersionEdit tags (0, 6, 0xFF) rebuilt with valid record + footer CRCs.
    for bad_tag in [0u8, 6u8, 0xFFu8] {
        let dir = clone_dir(base.path(), cases.path(), &format!("bad_tag_{bad_tag}"));
        let mut bad_recs = records.clone();
        bad_recs.push(ManifestRecord {
            tag: bad_tag,
            body: vec![0u8; 8],
        });
        let encoded = encode_manifest(magic, version, &bad_recs);
        fs::write(dir.join(&mname), encoded).unwrap();
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20801, false)),
            &format!("invalid VersionEdit tag {bad_tag}"),
        );
    }

    // (g) Trailing byte after footer, bad footer magic, wrong record_count.
    {
        let dir = clone_dir(base.path(), cases.path(), "trailing_byte");
        append_bytes(&dir.join(&mname), &[0x00]);
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20801, false)),
            "manifest trailing byte",
        );
    }
    {
        let dir = clone_dir(base.path(), cases.path(), "bad_footer_magic");
        let encoded = encode_manifest_with_footer(
            magic,
            version,
            &records,
            records.len() as u64,
            MANIFEST_FOOTER_MAGIC ^ 1,
        );
        fs::write(dir.join(&mname), encoded).unwrap();
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20801, false)),
            "manifest bad footer magic",
        );
    }
    {
        let dir = clone_dir(base.path(), cases.path(), "bad_record_count");
        let encoded = encode_manifest_with_footer(
            magic,
            version,
            &records,
            (records.len() as u64) + 1,
            MANIFEST_FOOTER_MAGIC,
        );
        fs::write(dir.join(&mname), encoded).unwrap();
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20801, false)),
            "manifest wrong record_count",
        );
    }
}

#[test]
fn t2_f08_02_current_corrupt_missing_and_unsafe() {
    let base = TempDir::new("t2-f08-02-base");
    let cases = TempDir::new("t2-f08-02-cases");

    {
        let engine = LsmEngine::open_with_options(base.path(), recovery_opts(0x20802, false))
            .expect("open failed");
        engine.put(b"k".to_vec(), b"v".to_vec()).unwrap();
        engine.flush().unwrap();
        engine.close().unwrap();
    }
    let cur_id = read_current_manifest_id(base.path());

    // (a) 0-byte CURRENT, (b) garbage, (f) path traversal, (e) rejected whitespace/CRLF/bounds.
    let bad_contents: Vec<(&str, String)> = vec![
        ("empty", String::new()),
        ("garbage", "NOT_A_MANIFEST\n".to_string()),
        ("crlf", format!("MANIFEST-{cur_id:06}\r\n")),
        ("double_lf", format!("MANIFEST-{cur_id:06}\n\n")),
        ("leading_space", format!(" MANIFEST-{cur_id:06}\n")),
        ("trailing_space", format!("MANIFEST-{cur_id:06} \n")),
        ("id_zero", "MANIFEST-000000\n".to_string()),
        ("over_64_bytes", "A".repeat(65)),
        ("traversal_dotdot", "../MANIFEST-000001\n".to_string()),
        ("traversal_slash", "sub/MANIFEST-000001\n".to_string()),
        ("traversal_backslash", "..\\MANIFEST-000001\n".to_string()),
    ];
    for (label, content) in bad_contents {
        let dir = clone_dir(base.path(), cases.path(), label);
        fs::write(dir.join("CURRENT"), content.as_bytes()).unwrap();
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20802, false)),
            &format!("CURRENT={label}"),
        );
    }

    // (c) Dangling MANIFEST-999999.
    {
        let dir = clone_dir(base.path(), cases.path(), "dangling");
        fs::write(dir.join("CURRENT"), b"MANIFEST-999999\n").unwrap();
        assert_io_or_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20802, false)),
            "dangling CURRENT",
        );
    }

    // (d) Deleted/missing CURRENT while live DB files exist.
    {
        let dir = clone_dir(base.path(), cases.path(), "missing_current");
        fs::remove_file(dir.join("CURRENT")).unwrap();
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20802, false)),
            "missing CURRENT with live files",
        );
    }

    // (e) Valid canonical CURRENT: with and without single trailing '\n'.
    for (label, content) in [
        ("no_nl", format!("MANIFEST-{cur_id:06}")),
        ("single_nl", format!("MANIFEST-{cur_id:06}\n")),
    ] {
        let dir = clone_dir(base.path(), cases.path(), label);
        fs::write(dir.join("CURRENT"), content.as_bytes()).unwrap();
        let reopened = LsmEngine::open_with_options(&dir, recovery_opts(0x20802, false))
            .unwrap_or_else(|e| panic!("CURRENT {label} should succeed: {e}"));
        assert_eq!(reopened.get(b"k").unwrap(), Some(b"v".to_vec()));
        reopened.close().unwrap();
    }

    // (g) CURRENT pointing to a directory.
    {
        let dir = clone_dir(base.path(), cases.path(), "current_is_dir");
        fs::remove_file(dir.join("CURRENT")).unwrap();
        fs::create_dir(dir.join("CURRENT")).unwrap();
        assert_io_or_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20802, false)),
            "CURRENT is directory",
        );
    }
}

#[test]
fn t2_f08_03_manifest_references_missing_sst() {
    let tmp = TempDir::new("t2-f08-03");
    {
        let engine = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x20803, false))
            .expect("open failed");
        engine.put(b"k".to_vec(), b"v".to_vec()).unwrap();
        engine.flush().unwrap();
        engine.close().unwrap();
    }
    let sst = single_sst_path(tmp.path());
    fs::remove_file(&sst).unwrap();
    assert_io_or_corruption(
        LsmEngine::open_with_options(tmp.path(), recovery_opts(0x20803, false)),
        "missing referenced SST",
    );
}

#[test]
fn t2_f08_04_orphan_sst_superseded_manifest_and_stale_wal_cleaned() {
    let tmp = TempDir::new("t2-f08-04");
    let orphan_src = TempDir::new("t2-f08-04-orphan-src");

    // Create a valid SST in a separate temp dir to plant as orphan 000999.sst.
    let orphan_sst_bytes = {
        let eng = LsmEngine::open_with_options(orphan_src.path(), recovery_opts(0x999, false))
            .expect("open orphan src failed");
        eng.put(b"orphan_key".to_vec(), b"orphan_val".to_vec())
            .unwrap();
        eng.flush().unwrap();
        eng.close().unwrap();
        fs::read(single_sst_path(orphan_src.path())).unwrap()
    };

    {
        let engine = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x20804, false))
            .expect("open failed");
        engine.put(b"k1".to_vec(), b"v1".to_vec()).unwrap();
        engine.flush().unwrap();
        engine.put(b"k2".to_vec(), b"v2".to_vec()).unwrap();
        engine.flush().unwrap();
        engine.close().unwrap();
    }

    let cur_id = read_current_manifest_id(tmp.path());
    let info = read_manifest_snapshot_info(tmp.path());
    assert!(cur_id >= 2, "expected cur_manifest_id >= 2, got {cur_id}");
    assert!(
        info.min_wal_id >= 1,
        "expected min_wal_id >= 1, got {}",
        info.min_wal_id
    );

    // 1. Orphan unreferenced 000999.sst.
    let orphan_sst = tmp.path().join("000999.sst");
    fs::write(&orphan_sst, orphan_sst_bytes).unwrap();

    // 2. Superseded older MANIFEST-{cur_id - 1:06}.
    let superseded_manifest = manifest_path_for_id(tmp.path(), cur_id - 1);
    fs::write(&superseded_manifest, b"superseded-manifest").unwrap();

    // 3. Stale WAL (wal_id < min_wal_id) containing conflicting write.
    let stale_wal = wal_path_for_id(tmp.path(), info.min_wal_id - 1);
    let conflict = encode_wal_record(KEY_KIND_PUT, info.next_seq, b"k1", b"STALE_CONFLICT");
    fs::write(&stale_wal, conflict).unwrap();

    let reopened = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x20804, false))
        .expect("reopen should succeed and clean orphans");
    assert_eq!(reopened.get(b"k1").unwrap(), Some(b"v1".to_vec()));
    assert_eq!(reopened.get(b"k2").unwrap(), Some(b"v2".to_vec()));
    assert_eq!(reopened.get(b"orphan_key").unwrap(), None);
    let scan = reopened.scan_all().unwrap();
    assert_eq!(
        scan,
        vec![
            (b"k1".to_vec(), b"v1".to_vec()),
            (b"k2".to_vec(), b"v2".to_vec())
        ]
    );
    reopened.close().unwrap();

    assert!(!orphan_sst.exists(), "orphan 000999.sst should be deleted");
    assert!(
        !superseded_manifest.exists(),
        "superseded manifest should be deleted"
    );
    assert!(!stale_wal.exists(), "stale WAL should be deleted");
}

#[test]
fn t2_f08_06_manifest_semantic_version_edit_corruption() {
    let base = TempDir::new("t2-f08-06-base");
    let cases = TempDir::new("t2-f08-06-cases");

    {
        let engine = LsmEngine::open_with_options(base.path(), recovery_opts(0x20806, false))
            .expect("open failed");
        engine.put(b"a".to_vec(), b"1".to_vec()).unwrap();
        engine.put(b"z".to_vec(), b"2".to_vec()).unwrap();
        engine.flush().unwrap();
        engine.close().unwrap();
    }

    let cur_id = read_current_manifest_id(base.path());
    let mname = format!("MANIFEST-{cur_id:06}");
    let orig = fs::read(base.path().join(&mname)).unwrap();
    let (magic, version, records) = parse_manifest(&orig);
    let add_rec = records
        .iter()
        .find(|r| r.tag == TAG_ADD_FILE)
        .expect("manifest should have AddFile")
        .clone();
    let file_id = u64::from_le_bytes(add_rec.body[4..12].try_into().unwrap());
    let file_size = u64::from_le_bytes(add_rec.body[12..20].try_into().unwrap());

    let replace_add = |new_body: Vec<u8>| -> Vec<ManifestRecord> {
        records
            .iter()
            .map(|r| {
                if r.tag == TAG_ADD_FILE {
                    ManifestRecord {
                        tag: TAG_ADD_FILE,
                        body: new_body.clone(),
                    }
                } else {
                    r.clone()
                }
            })
            .collect()
    };

    let semantic_cases: Vec<(&str, Vec<ManifestRecord>)> = vec![
        // (a) Duplicate AddFile (same file_id).
        ("dup_add_file", {
            let mut r = records.clone();
            r.push(add_rec.clone());
            r
        }),
        // (b) RemoveFile on absent file_id.
        ("remove_absent_file", {
            let mut r = records.clone();
            r.push(ManifestRecord {
                tag: TAG_REMOVE_FILE,
                body: encode_remove_file_body(0, 99999),
            });
            r
        }),
        // (c) min_user_key > max_user_key.
        (
            "min_key_gt_max_key",
            replace_add(encode_add_file_body(AddFileSpec {
                level: 0,
                file_id,
                file_size,
                min_key: b"zz",
                max_key: b"aa",
                min_seq: 0,
                max_seq: 1,
                entry_count: 2,
            })),
        ),
        // (d) min_seq > max_seq.
        (
            "min_seq_gt_max_seq",
            replace_add(encode_add_file_body(AddFileSpec {
                level: 0,
                file_id,
                file_size,
                min_key: b"a",
                max_key: b"z",
                min_seq: 10,
                max_seq: 5,
                entry_count: 2,
            })),
        ),
        // (e) level >= max_levels (7).
        (
            "level_oob",
            replace_add(encode_add_file_body(AddFileSpec {
                level: 7,
                file_id,
                file_size,
                min_key: b"a",
                max_key: b"z",
                min_seq: 0,
                max_seq: 1,
                entry_count: 2,
            })),
        ),
        // (g) Trailing byte inside VersionEdit payload (SetNextSeq = 9 bytes instead of 8).
        ("trailing_byte_in_edit", {
            records
                .iter()
                .map(|r| {
                    if r.tag == TAG_SET_NEXT_SEQ {
                        let mut b = r.body.clone();
                        b.push(0x42);
                        ManifestRecord {
                            tag: r.tag,
                            body: b,
                        }
                    } else {
                        r.clone()
                    }
                })
                .collect()
        }),
        // (h) min_key_len > MAX_USER_KEY_LEN.
        ("min_key_len_oom", {
            let mut b = Vec::new();
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&file_id.to_le_bytes());
            b.extend_from_slice(&file_size.to_le_bytes());
            b.extend_from_slice(&((MAX_USER_KEY_LEN as u32) + 1).to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&0u64.to_le_bytes());
            b.extend_from_slice(&1u64.to_le_bytes());
            b.extend_from_slice(&1u64.to_le_bytes());
            replace_add(b)
        }),
        // (h2) max_key_len > MAX_USER_KEY_LEN.
        ("max_key_len_oom", {
            let mut b = Vec::new();
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&file_id.to_le_bytes());
            b.extend_from_slice(&file_size.to_le_bytes());
            b.extend_from_slice(&1u32.to_le_bytes());
            b.push(b'a');
            b.extend_from_slice(&((MAX_USER_KEY_LEN as u32) + 1).to_le_bytes());
            b.extend_from_slice(&0u64.to_le_bytes());
            b.extend_from_slice(&1u64.to_le_bytes());
            b.extend_from_slice(&1u64.to_le_bytes());
            replace_add(b)
        }),
    ];

    for (label, recs) in semantic_cases {
        let dir = clone_dir(base.path(), cases.path(), label);
        fs::write(dir.join(&mname), encode_manifest(magic, version, &recs)).unwrap();
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20806, false)),
            label,
        );
    }

    // Active manifest_id == 0 is rejected even with valid snapshot encoding.
    {
        let dir = clone_dir(base.path(), cases.path(), "manifest_id_zero");
        fs::write(
            dir.join("MANIFEST-000000"),
            encode_manifest(magic, version, &records),
        )
        .unwrap();
        fs::write(dir.join("CURRENT"), b"MANIFEST-000000\n").unwrap();
        assert_corruption(
            LsmEngine::open_with_options(&dir, recovery_opts(0x20806, false)),
            "active_manifest_id == 0",
        );
    }

    // (f) max_levels mismatch on reopen:
    // - L0 SST opened with smaller max_levels=3 succeeds (all live SSTs have level < 3).
    {
        let mut opts_small = recovery_opts(0x20806, false);
        opts_small.max_levels = 3;
        let ok_eng = LsmEngine::open_with_options(base.path(), opts_small)
            .expect("reopen with smaller max_levels when all SSTs are at level < new_max_levels should succeed");
        assert_eq!(ok_eng.get(b"a").unwrap(), Some(b"1".to_vec()));
        ok_eng.close().unwrap();
    }
    // - Compacted DB with SST at level 4 reopened with max_levels=3 returns Err(Corruption).
    {
        let ml_tmp = TempDir::new("t2-f08-06-maxlevels");
        let mut opts5 = recovery_opts(0x20806, false);
        opts5.max_levels = 5;
        let eng = LsmEngine::open_with_options(ml_tmp.path(), opts5).unwrap();
        eng.put(b"deep".to_vec(), b"val".to_vec()).unwrap();
        eng.flush().unwrap();
        eng.compact().unwrap();
        assert_eq!(eng.stats().level_file_counts[4], 1);
        eng.close().unwrap();

        let mut opts3 = recovery_opts(0x20806, false);
        opts3.max_levels = 3;
        assert_corruption(
            LsmEngine::open_with_options(ml_tmp.path(), opts3),
            "reopen with max_levels=3 when live SST resides at level 4",
        );
    }
}

// ===========================================================================
// Tier 3 — Cross-Feature Combinations (3 specs: T3-06, T3-09, T3-11)
// ===========================================================================

#[test]
fn t3_06_torn_wal_orphans_and_committed_ssts() {
    let tmp = TempDir::new("t3-06");
    let mut expected = BTreeMap::new();

    {
        let engine = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x306, true))
            .expect("open failed");
        for i in 0..20usize {
            let k = format!("l1_{i:02}").into_bytes();
            let v = payload(0x3060 + i as u64, 48);
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        engine.flush().unwrap();
        engine.compact().unwrap();

        for i in 0..10usize {
            let k = format!("l0_{i:02}").into_bytes();
            let v = payload(0x3160 + i as u64, 48);
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
        engine.flush().unwrap();

        for i in 0..8usize {
            let k = format!("wal_{i:02}").into_bytes();
            let v = payload(0x3260 + i as u64, 32);
            engine.put(k.clone(), v.clone()).unwrap();
            expected.insert(k, v);
        }
    }

    let wal = single_wal_path(tmp.path());
    let valid_wal_len = fs::metadata(&wal).unwrap().len();
    append_bytes(&wal, &[0xFA, 0xCE, 0x01]);
    let orphan_sst_tmp = tmp.path().join("888888.sst.tmp");
    let orphan_man_tmp = tmp.path().join("MANIFEST-999.tmp");
    fs::write(&orphan_sst_tmp, b"tmp-sst").unwrap();
    fs::write(&orphan_man_tmp, b"tmp-manifest").unwrap();

    let reopened = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x306, true))
        .expect("reopen should recover committed SSTs + WAL prefix and clean orphans");
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().unwrap();

    assert_eq!(fs::metadata(&wal).unwrap().len(), valid_wal_len);
    assert!(!orphan_sst_tmp.exists());
    assert!(!orphan_man_tmp.exists());
}

#[test]
fn t3_11_corrupt_rotated_wal_with_clean_ssts() {
    let tmp = TempDir::new("t3-11");

    {
        let engine = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x311, true))
            .expect("open failed");
        for i in 0..20usize {
            let k = format!("deep_{i:02}").into_bytes();
            engine.put(k.clone(), b"clean".to_vec()).unwrap();
        }
        engine.flush().unwrap();
        engine.compact().unwrap();

        for i in 0..10usize {
            let k = format!("l0_{i:02}").into_bytes();
            engine.put(k.clone(), b"clean_l0".to_vec()).unwrap();
        }
        engine.flush().unwrap();

        for i in 0..5usize {
            let k = format!("wal_{i:02}").into_bytes();
            let v = payload(0x3110 + i as u64, 32);
            engine.put(k.clone(), v.clone()).unwrap();
        }
    }

    let wal = single_wal_path(tmp.path());
    let bytes = fs::read(&wal).unwrap();
    let offsets = parse_wal_record_offsets(&bytes);
    assert_eq!(offsets.len(), 5);
    flip_byte(&wal, offsets[1].0 + 12, 0x01);

    assert_corruption(
        LsmEngine::open_with_options(tmp.path(), recovery_opts(0x311, true)),
        "mid-log WAL corruption alongside clean L0/L1 SSTs",
    );
}

// ===========================================================================
// Tier 4 — Real-World Recovery Simulation (`T4-03`)
// ===========================================================================

#[test]
fn t4_03_crash_during_compaction_and_flush_recovery() {
    let tmp = TempDir::new("t4-03");
    let stale_sst_src = TempDir::new("t4-03-stale-sst");

    // Build stale unreferenced SST with obsolete k1 + ghost key.
    let stale_sst_bytes = {
        let eng = LsmEngine::open_with_options(stale_sst_src.path(), recovery_opts(0x9403, false))
            .unwrap();
        eng.put(b"ghost".to_vec(), b"SHOULD_NOT_EXIST".to_vec())
            .unwrap();
        eng.put(b"k1".to_vec(), b"STALE_SST_VAL".to_vec()).unwrap();
        eng.flush().unwrap();
        eng.close().unwrap();
        fs::read(single_sst_path(stale_sst_src.path())).unwrap()
    };

    // Build committed DB where k3 was deleted & GC'd and k1 has NEW_VALUE.
    {
        let eng = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x403, false)).unwrap();
        eng.put(b"k1".to_vec(), b"NEW_VALUE".to_vec()).unwrap();
        eng.put(b"k3".to_vec(), b"TEMP_VAL".to_vec()).unwrap();
        eng.flush().unwrap();
        eng.delete(b"k3").unwrap();
        eng.flush().unwrap();
        eng.compact().unwrap();
        eng.put(b"k0".to_vec(), b"BASE".to_vec()).unwrap();
        eng.flush().unwrap();
        eng.close().unwrap();
    }

    let cur_manifest_id = read_current_manifest_id(tmp.path());
    let info = read_manifest_snapshot_info(tmp.path());
    assert!(info.next_seq >= 1, "expected next_seq >= 1");
    let persisted_seq = info.next_seq - 1;
    if let Some(max_sst_seq) = info.max_sst_seq {
        assert!(
            persisted_seq >= max_sst_seq,
            "persisted_seq {persisted_seq} < max_sst_seq {max_sst_seq}"
        );
    }

    // (a) Pre-commit orphan *.tmp files.
    let orphan_sst_tmp = tmp.path().join("777777.sst.tmp");
    let orphan_man_tmp = tmp.path().join("MANIFEST-777777.tmp");
    fs::write(&orphan_sst_tmp, b"partial-compaction-sst").unwrap();
    fs::write(&orphan_man_tmp, b"partial-manifest").unwrap();

    // (b) Synthetic WAL (wal_id >= min_wal_id) with stale seq <= persisted_seq conflicts,
    //     GC'd zombie k3, and live unflushed seq > persisted_seq k2.
    let wal_recs = vec![
        encode_wal_record(KEY_KIND_PUT, 0, b"k1", b"OLD_VALUE"),
        encode_wal_record(KEY_KIND_DELETE, persisted_seq, b"k1", b""),
        encode_wal_record(KEY_KIND_PUT, persisted_seq, b"k3", b"ZOMBIE_VALUE"),
        encode_wal_record(KEY_KIND_PUT, info.next_seq, b"k2", b"LIVE_VALUE"),
    ];
    let mixed_wal = write_wal_file_with_records(tmp.path(), info.next_file_id, &wal_recs);
    assert!(info.next_file_id >= info.min_wal_id);

    // (c) Post-compaction stale unreferenced .sst.
    let stale_sst = sst_path_for_id(tmp.path(), info.next_file_id + 1);
    fs::write(&stale_sst, stale_sst_bytes).unwrap();

    // (d) Unreferenced corrupt/truncated MANIFEST-{cur_manifest_id + 1:06} (never hardcoded MANIFEST-000002).
    let unref_corrupt_manifest = manifest_path_for_id(tmp.path(), cur_manifest_id + 1);
    fs::write(&unref_corrupt_manifest, b"CORRUPT-UNREF").unwrap();

    assert!(mixed_wal.exists());

    let reopened = LsmEngine::open_with_options(tmp.path(), recovery_opts(0x403, false))
        .expect("crash-during-compaction recovery failed");
    let expected: BTreeMap<Vec<u8>, Vec<u8>> = [
        (b"k0".to_vec(), b"BASE".to_vec()),
        (b"k1".to_vec(), b"NEW_VALUE".to_vec()),
        (b"k2".to_vec(), b"LIVE_VALUE".to_vec()),
    ]
    .into_iter()
    .collect();
    assert_engine_matches_map(&reopened, &expected);
    assert_eq!(
        reopened.get(b"k3").unwrap(),
        None,
        "GC'd k3 must not resurrect"
    );
    assert_eq!(
        reopened.get(b"ghost").unwrap(),
        None,
        "unreferenced stale SST must not be read"
    );
    reopened.close().unwrap();

    assert!(
        !orphan_sst_tmp.exists(),
        "orphan .sst.tmp should be cleaned"
    );
    assert!(
        !orphan_man_tmp.exists(),
        "orphan MANIFEST .tmp should be cleaned"
    );
    assert!(
        !stale_sst.exists(),
        "unreferenced stale .sst should be cleaned"
    );
    assert!(
        !unref_corrupt_manifest.exists(),
        "unreferenced corrupt MANIFEST should be cleaned"
    );
}

// ===========================================================================
// SIGKILL Crash-Recovery Tests & Non-Ignored Child Helpers (`#[cfg(unix)]`)
// ===========================================================================

#[cfg(unix)]
mod sigkill {
    use super::*;
    use common::{
        hex_decode, hex_encode, kill_and_assert_sigkill, spawn_sigkill_child, write_sigkill_line,
        ChildGuard, SIGKILL_SENTINEL,
    };
    use std::io::Read;

    /// Reads one sentinel-framed line directly from `guard.stdout_mut()` without
    /// holding a simultaneous `BufReader` borrow across `guard.try_wait()`.
    fn read_next_payload(guard: &mut ChildGuard) -> String {
        let mut line = Vec::new();
        loop {
            line.clear();
            let stdout = guard
                .stdout_mut()
                .expect("SIGKILL child stdout pipe missing");
            loop {
                let mut byte = [0u8; 1];
                let n = stdout
                    .read(&mut byte)
                    .expect("failed reading SIGKILL child stdout");
                if n == 0 {
                    if line.is_empty() {
                        let status = guard.try_wait().ok().flatten();
                        panic!(
                            "SIGKILL child closed stdout (early EOF) before emitting {SIGKILL_SENTINEL} line (status: {status:?})"
                        );
                    }
                    break;
                }
                if byte[0] == b'\n' {
                    break;
                }
                line.push(byte[0]);
            }
            let text = String::from_utf8_lossy(&line);
            let trimmed = text.trim_end_matches('\r');
            if let Some((_, payload)) = trimmed.split_once(SIGKILL_SENTINEL) {
                return payload.to_string();
            }
        }
    }

    fn env_sigkill_role(expected: &str) -> Option<(PathBuf, u64)> {
        let role = std::env::var("STRATADB_E2E_SIGKILL_ROLE").ok()?;
        if role != expected {
            return None;
        }
        let dir = PathBuf::from(
            std::env::var("STRATADB_E2E_SIGKILL_DIR").expect("missing STRATADB_E2E_SIGKILL_DIR"),
        );
        let seed: u64 = std::env::var("STRATADB_E2E_SIGKILL_SEED")
            .expect("missing STRATADB_E2E_SIGKILL_SEED")
            .parse()
            .expect("invalid STRATADB_E2E_SIGKILL_SEED");
        Some((dir, seed))
    }

    fn t1_f13_04_kv(seed: u64, idx: u64) -> (Vec<u8>, Vec<u8>) {
        let k = format!("sk_{idx:06}").into_bytes();
        let mut v = idx.to_le_bytes().to_vec();
        v.extend_from_slice(&payload(seed.wrapping_add(idx), 40));
        (k, v)
    }

    fn t1_f13_05_kv(seed: u64, batch: u64, idx: u64) -> (Vec<u8>, Vec<u8>) {
        let k = format!("b{batch}_k{idx:04}").into_bytes();
        let v = payload(seed ^ (batch << 16) ^ idx, 32);
        (k, v)
    }

    fn t2_f13_05_kv(seed: u64, tid: u64, idx: u64) -> (Vec<u8>, Vec<u8>) {
        let k = format!("t{tid}_k{idx:06}").into_bytes();
        let v = payload(seed ^ (tid << 32) ^ idx, 48);
        (k, v)
    }

    fn t3_09_sync_op(seed: u64, idx: u64) -> (bool, Vec<u8>, Vec<u8>) {
        let key_id = idx % 16;
        let k = format!("s_{key_id:02}").into_bytes();
        let is_del = idx >= 16 && idx.is_multiple_of(5);
        let mut v = idx.to_le_bytes().to_vec();
        v.extend_from_slice(&payload(seed.wrapping_add(idx * 7), 24));
        (is_del, k, v)
    }

    fn t3_09_unsync_kv(seed: u64, batch: u64, idx: u64) -> (Vec<u8>, Vec<u8>) {
        let k = format!("u{batch}_{idx:04}").into_bytes();
        let v = payload(seed ^ (batch << 12) ^ idx, 28);
        (k, v)
    }

    fn t4_07_op(round_seed: u64, op_idx: u64) -> (bool, Vec<u8>, Vec<u8>) {
        let mut rng = SplitMix64::new(round_seed ^ op_idx.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let key_id = rng.gen_range_usize(48);
        let is_del = rng.gen_bool(1, 5);
        let k = format!("k_{key_id:03}").into_bytes();
        let mut v = Vec::with_capacity(16 + 40);
        v.extend_from_slice(&round_seed.to_le_bytes());
        v.extend_from_slice(&op_idx.to_le_bytes());
        v.extend_from_slice(&payload(round_seed ^ op_idx, 40));
        (is_del, k, v)
    }

    fn hash_recovered_state(base_seed: u64, round: u64, map: &BTreeMap<Vec<u8>, Vec<u8>>) -> u64 {
        let mut h = base_seed ^ round.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        for (k, v) in map {
            h ^= crc32c(k) as u64;
            h = h.rotate_left(7) ^ (crc32c(v) as u64);
        }
        SplitMix64::new(h).next_u64()
    }

    // -----------------------------------------------------------------------
    // Non-ignored Child Helper Functions (return no-op when env var absent)
    // -----------------------------------------------------------------------

    #[test]
    fn sigkill_child_t1_f13_04() {
        let Some((dir, seed)) = env_sigkill_role("t1_f13_04") else {
            return;
        };
        let eng = LsmEngine::open_with_options(&dir, recovery_opts(seed, true))
            .expect("child open failed");
        let mut idx = 0u64;
        loop {
            let (k, v) = t1_f13_04_kv(seed, idx);
            eng.put(k.clone(), v.clone()).expect("child put failed");
            write_sigkill_line(&format!(
                "ACK:PUT:{idx}:{}:{}",
                hex_encode(&k),
                hex_encode(&v)
            ));
            idx += 1;
        }
    }

    #[test]
    fn sigkill_child_t1_f13_05() {
        let Some((dir, seed)) = env_sigkill_role("t1_f13_05") else {
            return;
        };
        let eng = LsmEngine::open_with_options(&dir, recovery_opts(seed, false))
            .expect("child open failed");
        for batch in 1u64..=2 {
            for idx in 0u64..50 {
                let (k, v) = t1_f13_05_kv(seed, batch, idx);
                eng.put(k.clone(), v.clone()).expect("child put failed");
            }
            eng.flush().expect("child flush failed");
            write_sigkill_line(&format!("FLUSHED:{batch}"));
        }
        let mut idx = 0u64;
        loop {
            let (k, v) = t1_f13_05_kv(seed, 3, idx);
            eng.put(k.clone(), v.clone())
                .expect("child batch3 put failed");
            write_sigkill_line(&format!("UNFLUSHED:3:{idx}"));
            idx += 1;
        }
    }

    #[test]
    fn sigkill_child_t2_f13_04() {
        let Some((dir, seed)) = env_sigkill_role("t2_f13_04") else {
            return;
        };
        let _eng = LsmEngine::open_with_options(&dir, recovery_opts(seed, true))
            .expect("child empty open failed");
        write_sigkill_line("OPENED");
        loop {
            std::thread::park();
        }
    }

    #[test]
    fn sigkill_child_t2_f13_05() {
        let Some((dir, seed)) = env_sigkill_role("t2_f13_05") else {
            return;
        };
        let mut opts = recovery_opts(seed, true);
        opts.enable_background_compaction = true;
        opts.memtable_size_bytes = 8 * 1024;
        opts.l0_compaction_trigger = 2;
        let eng = Arc::new(LsmEngine::open_with_options(&dir, opts).expect("child open failed"));

        let mut handles = Vec::new();
        for tid in 0u64..2 {
            let eng_c = Arc::clone(&eng);
            handles.push(std::thread::spawn(move || {
                let mut idx = 0u64;
                loop {
                    let (k, v) = t2_f13_05_kv(seed, tid, idx);
                    eng_c.put(k.clone(), v.clone()).expect("worker put failed");
                    write_sigkill_line(&format!(
                        "ACK:PUT:{idx}:{}:{}",
                        hex_encode(&k),
                        hex_encode(&v)
                    ));
                    if idx > 0 && idx.is_multiple_of(20) {
                        let _ = eng_c.flush();
                    }
                    if idx > 0 && idx.is_multiple_of(40) {
                        let _ = eng_c.compact();
                    }
                    idx += 1;
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }
    }

    #[test]
    fn sigkill_child_t3_09_sync_writer() {
        let Some((dir, seed)) = env_sigkill_role("t3_09_sync") else {
            return;
        };
        let eng = LsmEngine::open_with_options(&dir, recovery_opts(seed, true))
            .expect("child open failed");
        let mut idx = 0u64;
        loop {
            let (is_del, k, v) = t3_09_sync_op(seed, idx);
            if is_del {
                eng.delete(&k).expect("child del failed");
                write_sigkill_line(&format!("ACK:DEL:{idx}:{}", hex_encode(&k)));
            } else {
                eng.put(k.clone(), v.clone()).expect("child put failed");
                write_sigkill_line(&format!(
                    "ACK:PUT:{idx}:{}:{}",
                    hex_encode(&k),
                    hex_encode(&v)
                ));
            }
            idx += 1;
        }
    }

    #[test]
    fn sigkill_child_t3_09_unsync_writer() {
        let Some((dir, seed)) = env_sigkill_role("t3_09_unsync") else {
            return;
        };
        let eng = LsmEngine::open_with_options(&dir, recovery_opts(seed, false))
            .expect("child open failed");
        for idx in 0u64..30 {
            let (k, v) = t3_09_unsync_kv(seed, 1, idx);
            eng.put(k.clone(), v.clone()).expect("child put failed");
        }
        eng.flush().expect("child flush failed");
        write_sigkill_line("FLUSHED:1");
        let mut idx = 0u64;
        loop {
            let (k, v) = t3_09_unsync_kv(seed, 2, idx);
            eng.put(k.clone(), v.clone()).expect("child put failed");
            write_sigkill_line(&format!("UNFLUSHED:2:{idx}"));
            idx += 1;
        }
    }

    #[test]
    fn sigkill_child_t4_07_writer() {
        let Some((dir, round_seed)) = env_sigkill_role("t4_07") else {
            return;
        };
        let mut opts = recovery_opts(round_seed, true);
        opts.enable_background_compaction = true;
        opts.memtable_size_bytes = 8 * 1024;
        opts.l0_compaction_trigger = 2;
        let eng = LsmEngine::open_with_options(&dir, opts).expect("child open failed");
        let mut op_idx = 0u64;
        loop {
            let (is_del, k, v) = t4_07_op(round_seed, op_idx);
            if is_del {
                eng.delete(&k).expect("child del failed");
                write_sigkill_line(&format!("ACK:DEL:{op_idx}:{}", hex_encode(&k)));
            } else {
                eng.put(k.clone(), v.clone()).expect("child put failed");
                write_sigkill_line(&format!(
                    "ACK:PUT:{op_idx}:{}:{}",
                    hex_encode(&k),
                    hex_encode(&v)
                ));
            }
            if op_idx == 15 {
                let _ = eng.flush();
            } else if op_idx == 30 {
                let _ = eng.compact();
            }
            op_idx += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Parent SIGKILL Tests
    // -----------------------------------------------------------------------

    #[test]
    fn t1_f13_04_sigkill_sync_on_write() {
        let tmp = TempDir::new("t1-f13-04");
        let seed = 0x1130_4001u64;
        let mut guard = spawn_sigkill_child(
            "sigkill::sigkill_child_t1_f13_04",
            "t1_f13_04",
            tmp.path(),
            seed,
        );
        let mut acked = BTreeMap::new();
        while acked.len() < 25 {
            let line = read_next_payload(&mut guard);
            let parts: Vec<&str> = line.splitn(5, ':').collect();
            if parts.len() == 5 && parts[0] == "ACK" && parts[1] == "PUT" {
                let k = hex_decode(parts[3]).expect("bad key hex");
                let v = hex_decode(parts[4]).expect("bad val hex");
                acked.insert(k, v);
            }
        }
        kill_and_assert_sigkill(&mut guard);

        let reopened = LsmEngine::open_with_options(tmp.path(), recovery_opts(seed, true))
            .expect("reopen after SIGKILL failed");
        let actual: BTreeMap<Vec<u8>, Vec<u8>> = reopened.scan_all().unwrap().into_iter().collect();
        for (k, v) in &acked {
            assert_eq!(actual.get(k), Some(v), "acked key {k:?} missing or corrupt");
        }
        // Any in-flight un-acked key must match its exact deterministic payload.
        for (k, v) in &actual {
            if !acked.contains_key(k) {
                let idx_str = std::str::from_utf8(k)
                    .expect("utf8 key")
                    .strip_prefix("sk_")
                    .expect("sk_ prefix");
                let idx: u64 = idx_str.parse().expect("idx parse");
                let (exp_k, exp_v) = t1_f13_04_kv(seed, idx);
                assert_eq!(k, &exp_k);
                assert_eq!(v, &exp_v, "in-flight key {k:?} has corrupt payload");
            }
        }
        reopened.close().unwrap();
    }

    #[test]
    fn t1_f13_05_sigkill_flushed_vs_unflushed() {
        let tmp = TempDir::new("t1-f13-05");
        let seed = 0x1130_5002u64;
        let mut guard = spawn_sigkill_child(
            "sigkill::sigkill_child_t1_f13_05",
            "t1_f13_05",
            tmp.path(),
            seed,
        );
        let mut flushed_1 = false;
        let mut flushed_2 = false;
        loop {
            let line = read_next_payload(&mut guard);
            if line == "FLUSHED:1" {
                flushed_1 = true;
            } else if line == "FLUSHED:2" {
                flushed_2 = true;
            } else if line == "UNFLUSHED:3:10" {
                assert!(flushed_1 && flushed_2);
                break;
            }
        }
        kill_and_assert_sigkill(&mut guard);

        let reopened = LsmEngine::open_with_options(tmp.path(), recovery_opts(seed, false))
            .expect("reopen after SIGKILL failed");
        let actual: BTreeMap<Vec<u8>, Vec<u8>> = reopened.scan_all().unwrap().into_iter().collect();
        for batch in 1u64..=2 {
            for idx in 0u64..50 {
                let (k, v) = t1_f13_05_kv(seed, batch, idx);
                assert_eq!(
                    actual.get(&k),
                    Some(&v),
                    "flushed batch {batch} idx {idx} missing or corrupt"
                );
            }
        }
        for (k, v) in &actual {
            let s = std::str::from_utf8(k).expect("utf8 key");
            if let Some(rest) = s.strip_prefix("b3_k") {
                let idx: u64 = rest.parse().expect("idx parse");
                let (_, exp_v) = t1_f13_05_kv(seed, 3, idx);
                assert_eq!(v, &exp_v, "unflushed batch 3 idx {idx} corrupt");
            }
        }
        reopened.close().unwrap();
    }

    #[test]
    fn t2_f13_04_sigkill_empty_open() {
        let tmp = TempDir::new("t2-f13-04");
        let seed = 0x2130_4003u64;
        let mut guard = spawn_sigkill_child(
            "sigkill::sigkill_child_t2_f13_04",
            "t2_f13_04",
            tmp.path(),
            seed,
        );
        let line = read_next_payload(&mut guard);
        assert_eq!(line, "OPENED");
        kill_and_assert_sigkill(&mut guard);

        let reopened = LsmEngine::open_with_options(tmp.path(), recovery_opts(seed, true))
            .expect("reopen empty DB after SIGKILL failed");
        assert!(reopened.scan_all().unwrap().is_empty());
        reopened.close().unwrap();
    }

    #[test]
    fn t2_f13_05_sigkill_concurrent_with_bg_compaction() {
        let tmp = TempDir::new("t2-f13-05");
        let seed = 0x2130_5004u64;
        let mut guard = spawn_sigkill_child(
            "sigkill::sigkill_child_t2_f13_05",
            "t2_f13_05",
            tmp.path(),
            seed,
        );
        let mut acked = BTreeMap::new();
        while acked.len() < 40 {
            let line = read_next_payload(&mut guard);
            let parts: Vec<&str> = line.splitn(5, ':').collect();
            if parts.len() == 5 && parts[0] == "ACK" && parts[1] == "PUT" {
                let k = hex_decode(parts[3]).expect("bad key hex");
                let v = hex_decode(parts[4]).expect("bad val hex");
                acked.insert(k, v);
            }
        }
        kill_and_assert_sigkill(&mut guard);

        let reopened = LsmEngine::open_with_options(tmp.path(), recovery_opts(seed, true))
            .expect("reopen after concurrent SIGKILL failed");
        let actual: BTreeMap<Vec<u8>, Vec<u8>> = reopened.scan_all().unwrap().into_iter().collect();
        for (k, v) in &acked {
            assert_eq!(actual.get(k), Some(v), "acked key {k:?} missing or corrupt");
        }
        for (k, v) in &actual {
            if !acked.contains_key(k) {
                let s = std::str::from_utf8(k).expect("utf8 key");
                let (tid_s, idx_s) = s.split_once("_k").expect("expected t{tid}_k{idx}");
                let tid: u64 = tid_s.strip_prefix('t').unwrap().parse().unwrap();
                let idx: u64 = idx_s.parse().unwrap();
                let (exp_k, exp_v) = t2_f13_05_kv(seed, tid, idx);
                assert_eq!(k, &exp_k);
                assert_eq!(v, &exp_v, "in-flight concurrent key {k:?} corrupt");
            }
        }
        assert!(
            common::find_files_with_ext(tmp.path(), "tmp").is_empty(),
            "orphan .tmp files should be cleaned on reopen"
        );
        reopened.close().unwrap();
    }

    #[test]
    fn t3_09_sigkill_sync_vs_unsync_comparison() {
        // Child A: sync_on_write: true (no flush) with puts & deletes.
        {
            let tmp = TempDir::new("t3-09-sync");
            let seed = 0x3090_0001u64;
            let mut guard = spawn_sigkill_child(
                "sigkill::sigkill_child_t3_09_sync_writer",
                "t3_09_sync",
                tmp.path(),
                seed,
            );
            let mut last_acked_op = 0u64;
            let mut count = 0usize;
            while count < 30 {
                let line = read_next_payload(&mut guard);
                let parts: Vec<&str> = line.splitn(5, ':').collect();
                if parts[0] == "ACK" {
                    last_acked_op = parts[2].parse().unwrap();
                    count += 1;
                }
            }
            kill_and_assert_sigkill(&mut guard);

            let reopened = LsmEngine::open_with_options(tmp.path(), recovery_opts(seed, true))
                .expect("reopen sync child failed");
            let actual: BTreeMap<Vec<u8>, Vec<u8>> =
                reopened.scan_all().unwrap().into_iter().collect();
            let mut candidate = BTreeMap::new();
            let mut matched = false;
            for op_idx in 0..=(last_acked_op + 100_000) {
                let (is_del, k, v) = t3_09_sync_op(seed, op_idx);
                if is_del {
                    candidate.remove(&k);
                } else {
                    candidate.insert(k, v);
                }
                if op_idx >= last_acked_op && candidate == actual {
                    matched = true;
                    break;
                }
            }
            assert!(
                matched,
                "sync child recovered state did not match any op_0..=k (last_acked_op={last_acked_op})"
            );
            reopened.close().unwrap();
        }

        // Child B: sync_on_write: false with explicit flush barrier.
        {
            let tmp = TempDir::new("t3-09-unsync");
            let seed = 0x3090_0002u64;
            let mut guard = spawn_sigkill_child(
                "sigkill::sigkill_child_t3_09_unsync_writer",
                "t3_09_unsync",
                tmp.path(),
                seed,
            );
            let mut flushed = false;
            loop {
                let line = read_next_payload(&mut guard);
                if line == "FLUSHED:1" {
                    flushed = true;
                } else if line == "UNFLUSHED:2:10" {
                    assert!(flushed);
                    break;
                }
            }
            kill_and_assert_sigkill(&mut guard);

            let reopened = LsmEngine::open_with_options(tmp.path(), recovery_opts(seed, false))
                .expect("reopen unsync child failed");
            let actual: BTreeMap<Vec<u8>, Vec<u8>> =
                reopened.scan_all().unwrap().into_iter().collect();
            for idx in 0u64..30 {
                let (k, v) = t3_09_unsync_kv(seed, 1, idx);
                assert_eq!(actual.get(&k), Some(&v), "flushed key {idx} missing");
            }
            for (k, v) in &actual {
                let s = std::str::from_utf8(k).expect("utf8 key");
                if let Some(rest) = s.strip_prefix("u2_") {
                    let idx: u64 = rest.parse().unwrap();
                    let (_, exp_v) = t3_09_unsync_kv(seed, 2, idx);
                    assert_eq!(v, &exp_v, "unflushed batch 2 key {idx} corrupt");
                }
            }
            reopened.close().unwrap();
        }
    }

    fn run_t4_07_cumulative_rounds(tag: &str, rounds: u64, base_seed: u64) {
        let tmp = TempDir::new(tag);
        let mut recovered_state: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let mut prev_next_seq = 0u64;

        for round in 0..rounds {
            let round_seed = hash_recovered_state(base_seed, round, &recovered_state);
            let mut guard = spawn_sigkill_child(
                "sigkill::sigkill_child_t4_07_writer",
                "t4_07",
                tmp.path(),
                round_seed,
            );
            let target_acks = 35usize;
            let mut last_acked_op = 0u64;
            let mut acks = 0usize;
            while acks < target_acks {
                let line = read_next_payload(&mut guard);
                let parts: Vec<&str> = line.splitn(5, ':').collect();
                if parts[0] == "ACK" {
                    last_acked_op = parts[2].parse().unwrap();
                    acks += 1;
                }
            }
            kill_and_assert_sigkill(&mut guard);

            let reopened =
                LsmEngine::open_with_options(tmp.path(), recovery_opts(round_seed, true))
                    .unwrap_or_else(|e| panic!("round {round} reopen after SIGKILL failed: {e}"));
            let cur_next_seq = reopened.stats().next_seq;
            assert!(
                cur_next_seq >= prev_next_seq,
                "round {round}: next_seq regressed from {prev_next_seq} to {cur_next_seq}"
            );
            prev_next_seq = cur_next_seq;

            let actual: BTreeMap<Vec<u8>, Vec<u8>> =
                reopened.scan_all().unwrap().into_iter().collect();
            let mut candidate = recovered_state.clone();
            let mut matched = false;
            for op_idx in 0..=(last_acked_op + 100_000) {
                let (is_del, k, v) = t4_07_op(round_seed, op_idx);
                if is_del {
                    candidate.remove(&k);
                } else {
                    candidate.insert(k, v);
                }
                if op_idx >= last_acked_op && candidate == actual {
                    matched = true;
                    break;
                }
            }
            assert!(
                matched,
                "round {round} (seed={round_seed:#x}): recovered state did not match any op_0..=k (last_acked_op={last_acked_op})"
            );
            recovered_state = actual;
            reopened.close().unwrap();
        }
    }

    #[test]
    fn t4_07_sigkill_crash_recovery_ci() {
        run_t4_07_cumulative_rounds("t4-07-ci", 2, 0x4070_C100_0000_0001);
    }

    #[test]
    #[ignore]
    fn t4_07_sigkill_cumulative_soak() {
        run_t4_07_cumulative_rounds("t4-07-soak", 10, 0x4070_50A4_0000_0001);
    }
}
