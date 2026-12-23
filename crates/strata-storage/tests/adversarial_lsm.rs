//! Tier 5 white-box adversarial integration tests for `strata-storage`.
//!
//! Strictly pure-`std`, zero external dependencies, zero `unsafe`. Every test
//! isolates its filesystem state in an RAII [`TempDir`] under `std::env::temp_dir()`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use strata_common::{StorageEngine, StrataError};
use strata_storage::checksum::{crc32c, splitmix64_next};
use strata_storage::manifest::{
    manifest_file_name, parse_manifest_id, parse_sst_id, parse_wal_id, Manifest,
    ManifestCommitError, VersionEdit, VersionState, CURRENT_FILE_NAME, MANIFEST_FOOTER_MAGIC,
    MANIFEST_FORMAT_VERSION, MANIFEST_MAGIC,
};
use strata_storage::sstable::{sst_file_name, SstBuilder, SstMeta, SstReader};
use strata_storage::wal::{wal_file_name, WalReader, WalRecord, WalWriter};
use strata_storage::{LsmEngine, LsmOptions};

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("stratadb-adv-{label}-{}-{id}", std::process::id()));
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

#[cfg(unix)]
struct RestorePermsGuard {
    path: PathBuf,
    mode: u32,
}

#[cfg(unix)]
impl Drop for RestorePermsGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
    }
}

fn dir_file_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .expect("read_dir")
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    names
}

fn wal_file_names(dir: &Path) -> Vec<String> {
    dir_file_names(dir)
        .into_iter()
        .filter(|n| parse_wal_id(n).is_some())
        .collect()
}

fn sst_file_names(dir: &Path) -> Vec<String> {
    dir_file_names(dir)
        .into_iter()
        .filter(|n| parse_sst_id(n).is_some())
        .collect()
}

fn manifest_file_names(dir: &Path) -> Vec<String> {
    dir_file_names(dir)
        .into_iter()
        .filter(|n| parse_manifest_id(n).is_some())
        .collect()
}

fn assert_engine_matches_map(engine: &LsmEngine, expected: &BTreeMap<Vec<u8>, Vec<u8>>) {
    let actual: BTreeMap<Vec<u8>, Vec<u8>> =
        engine.scan_all().expect("scan_all").into_iter().collect();
    assert_eq!(&actual, expected, "scan_all mismatch vs BTreeMap oracle");
    for (k, v) in expected {
        assert_eq!(engine.get(k).expect("get"), Some(v.clone()));
    }
}

#[cfg(target_os = "linux")]
fn count_open_fds_under(dir: &Path) -> usize {
    let canonical = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let Ok(entries) = fs::read_dir("/proc/self/fd") else {
        return 0;
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        if let Ok(target) = fs::read_link(entry.path()) {
            let target_str = target.to_string_lossy();
            let trimmed = target_str.strip_suffix(" (deleted)").unwrap_or(&target_str);
            let target_path = Path::new(trimmed);
            if target_path.starts_with(&canonical) || target_path.starts_with(dir) {
                count += 1;
            }
        }
    }
    count
}

#[cfg(unix)]
fn create_fifo(path: &Path) {
    let status = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .expect("invoke mkfifo");
    assert!(status.success(), "mkfifo failed for {}", path.display());
}

fn encode_manifest_bytes(edits: &[VersionEdit]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&MANIFEST_MAGIC.to_le_bytes());
    buf.extend_from_slice(&MANIFEST_FORMAT_VERSION.to_le_bytes());
    for edit in edits {
        let payload = edit.encode_payload().expect("encode payload");
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&crc32c(&payload).to_le_bytes());
        buf.extend_from_slice(&payload);
    }
    buf.extend_from_slice(&(edits.len() as u64).to_le_bytes());
    buf.extend_from_slice(&MANIFEST_FOOTER_MAGIC.to_le_bytes());
    let snap_crc = crc32c(&buf);
    buf.extend_from_slice(&snap_crc.to_le_bytes());
    buf
}

fn write_current_and_manifest(dir: &Path, manifest_id: u64, bytes: &[u8]) {
    let mf_name = manifest_file_name(manifest_id);
    fs::write(dir.join(&mf_name), bytes).expect("write manifest");
    fs::write(dir.join(CURRENT_FILE_NAME), format!("{mf_name}\n")).expect("write CURRENT");
}

fn make_single_entry_sst(dir: &Path, file_id: u64, key: &[u8], val: &[u8], seq: u64) -> SstMeta {
    let mut builder = SstBuilder::create(dir, file_id, 4096, 10).expect("SstBuilder::create");
    builder
        .add_owned(
            &strata_storage::key::InternalKey::put(key.to_vec(), seq),
            val,
        )
        .expect("add_owned");
    builder.finish().expect("finish")
}

// ---------------------------------------------------------------------------
// 1. M3-4 / N-2: FIFO and symlink rejection without blocking
// ---------------------------------------------------------------------------
#[cfg(unix)]
#[test]
fn adv_fifo_rejected_without_blocking_engine_open() {
    use std::sync::mpsc;

    let dir = TempDir::new("fifo_engine");
    let opts = LsmOptions {
        memtable_size_bytes: 64 * 1024,
        enable_background_compaction: false,
        ..LsmOptions::default()
    };
    let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).expect("open");
    engine.put(b"k".to_vec(), b"v".to_vec()).expect("put");
    engine.flush().expect("flush");
    engine.close().expect("close");

    let live_sst_name = sst_file_names(dir.path()).pop().expect("live sst");
    let live_sst_path = dir.path().join(&live_sst_name);
    let backup_path = dir.path().join("backup.real");
    fs::rename(&live_sst_path, &backup_path).expect("move sst aside");
    create_fifo(&live_sst_path);

    let dir_c = dir.path().to_path_buf();
    let opts_c = opts.clone();
    let (tx, rx) = mpsc::channel();
    let h = thread::spawn(move || {
        let res = LsmEngine::open_with_options(&dir_c, opts_c);
        let _ = tx.send(res.err());
    });
    let err = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("LsmEngine::open_with_options blocked on FIFO SST");
    h.join().expect("thread panicked");
    assert!(
        matches!(err, Some(StrataError::Corruption(_))),
        "expected Corruption on FIFO SST, got {err:?}"
    );

    // Replace FIFO with symlink to the real SST — must also be rejected as Corruption.
    fs::remove_file(&live_sst_path).expect("remove fifo");
    std::os::unix::fs::symlink(&backup_path, &live_sst_path).expect("symlink sst");
    assert!(matches!(
        LsmEngine::open_with_options(dir.path(), opts.clone()),
        Err(StrataError::Corruption(_))
    ));

    // Also confirm direct WalReader, WalWriter::open_append, SstReader, and Manifest reject FIFOs.
    let fifo_wal = dir.path().join(wal_file_name(500));
    create_fifo(&fifo_wal);
    assert!(matches!(
        WalReader::open(&fifo_wal),
        Err(StrataError::Corruption(_))
    ));
    assert!(matches!(
        WalWriter::open_append(&fifo_wal, 500, false),
        Err(StrataError::Corruption(_))
    ));
    assert!(matches!(
        SstReader::open(&fifo_wal, 500, 0, None),
        Err(StrataError::Corruption(_))
    ));
    let mf_dir = TempDir::new("fifo_mf");
    create_fifo(&mf_dir.path().join(CURRENT_FILE_NAME));
    assert!(matches!(
        Manifest::load(mf_dir.path(), 4),
        Err(StrataError::Corruption(_))
    ));
}

// ---------------------------------------------------------------------------
// 2. M3-1: Global numeric file_id uniqueness across MANIFEST, WAL, and SST
// ---------------------------------------------------------------------------
#[test]
fn adv_manifest_wal_sst_file_ids_never_collide_under_concurrent_rotation_and_flush() {
    let dir = TempDir::new("m3_1_ids");
    let opts = LsmOptions {
        memtable_size_bytes: 128,
        max_immutable_memtables: 4,
        block_size_bytes: 128,
        l0_compaction_trigger: 2,
        max_levels: 4,
        l1_max_bytes: 512,
        level_size_multiplier: 2,
        sync_on_write: false,
        enable_background_compaction: true,
        ..LsmOptions::default()
    };
    let engine = Arc::new(LsmEngine::open_with_options(dir.path(), opts.clone()).expect("open"));
    let stop = Arc::new(AtomicBool::new(false));
    let mut expected = BTreeMap::new();

    let dir_obs = dir.path().to_path_buf();
    let stop_obs = Arc::clone(&stop);
    let observer = thread::spawn(move || {
        while !stop_obs.load(Ordering::Acquire) {
            let names = dir_file_names(&dir_obs);
            let mf_ids: HashSet<u64> = names.iter().filter_map(|n| parse_manifest_id(n)).collect();
            let wal_ids: HashSet<u64> = names.iter().filter_map(|n| parse_wal_id(n)).collect();
            let sst_ids: HashSet<u64> = names.iter().filter_map(|n| parse_sst_id(n)).collect();
            assert!(
                mf_ids.is_disjoint(&wal_ids),
                "MANIFEST/WAL ID collision: mf={mf_ids:?} wal={wal_ids:?}"
            );
            assert!(
                mf_ids.is_disjoint(&sst_ids),
                "MANIFEST/SST ID collision: mf={mf_ids:?} sst={sst_ids:?}"
            );
            assert!(
                wal_ids.is_disjoint(&sst_ids),
                "WAL/SST ID collision: wal={wal_ids:?} sst={sst_ids:?}"
            );
            thread::yield_now();
        }
    });

    let eng_f = Arc::clone(&engine);
    let stop_f = Arc::clone(&stop);
    let flusher = thread::spawn(move || {
        while !stop_f.load(Ordering::Acquire) {
            eng_f.flush().expect("concurrent flush");
            thread::yield_now();
        }
    });

    for i in 0..250u64 {
        let k = format!("k_{i:04}").into_bytes();
        let v = vec![(i % 251) as u8; 96];
        engine.put(k.clone(), v.clone()).expect("put");
        expected.insert(k, v);
    }
    engine.flush().expect("final flush");

    stop.store(true, Ordering::Release);
    flusher.join().expect("flusher panicked");
    observer.join().expect("observer panicked");

    // Final snapshot check after threads stopped.
    let names = dir_file_names(dir.path());
    let mf_ids: HashSet<u64> = names.iter().filter_map(|n| parse_manifest_id(n)).collect();
    let wal_ids: HashSet<u64> = names.iter().filter_map(|n| parse_wal_id(n)).collect();
    let sst_ids: HashSet<u64> = names.iter().filter_map(|n| parse_sst_id(n)).collect();
    assert!(mf_ids.is_disjoint(&wal_ids));
    assert!(mf_ids.is_disjoint(&sst_ids));
    assert!(wal_ids.is_disjoint(&sst_ids));

    let eng = Arc::try_unwrap(engine).ok().expect("unique Arc");
    eng.close().expect("close");

    let reopened = LsmEngine::open_with_options(dir.path(), opts).expect("reopen");
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().expect("close reopened");
}

// ---------------------------------------------------------------------------
// 3. M4-1c: No empty WAL proliferation on repeated read-only opens
// ---------------------------------------------------------------------------
#[test]
fn adv_empty_wal_no_proliferation_on_readonly_opens() {
    let dir = TempDir::new("m4_1c_wal");
    let opts = LsmOptions {
        memtable_size_bytes: 64 * 1024,
        sync_on_write: false,
        enable_background_compaction: false,
        ..LsmOptions::default()
    };

    {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).expect("open");
        engine
            .put(b"only".to_vec(), b"value".to_vec())
            .expect("put");
        engine.close().expect("close");
    }
    let baseline_wals = wal_file_names(dir.path());
    assert_eq!(
        baseline_wals.len(),
        1,
        "expected 1 non-empty WAL: {baseline_wals:?}"
    );

    for _ in 0..20 {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).expect("reopen");
        assert_eq!(engine.get(b"only").expect("get"), Some(b"value".to_vec()));
        engine.close().expect("close");
    }

    let after_wals = wal_file_names(dir.path());
    assert_eq!(
        after_wals, baseline_wals,
        "read-only open/close cycles must not proliferate empty WALs"
    );
}

// ---------------------------------------------------------------------------
// 4. M4-1c + torn WAL tail recovery after many empty opens
// ---------------------------------------------------------------------------
#[test]
fn adv_reopen_after_many_empty_opens_preserves_seq_and_recovery() {
    let dir = TempDir::new("m4_1c_torn");
    let opts = LsmOptions {
        memtable_size_bytes: 64 * 1024,
        sync_on_write: true,
        enable_background_compaction: false,
        ..LsmOptions::default()
    };

    let orig_wal_path = {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).expect("open");
        engine.put(b"a".to_vec(), b"1".to_vec()).expect("put a");
        let wals = wal_file_names(dir.path());
        assert_eq!(wals.len(), 1);
        let p = dir.path().join(&wals[0]);
        drop(engine);
        p
    };

    for _ in 0..5 {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).expect("ro reopen");
        assert_eq!(engine.get(b"a").expect("get a"), Some(b"1".to_vec()));
        engine.close().expect("close");
    }

    // Append 3 torn bytes to the original non-empty WAL (must still exist intact).
    let valid_len = fs::metadata(&orig_wal_path).expect("wal meta").len();
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&orig_wal_path)
            .expect("open orig wal");
        f.write_all(&[0xDE, 0xAD, 0xBE]).expect("write torn tail");
        f.sync_all().expect("sync torn tail");
    }

    let reopened = LsmEngine::open_with_options(dir.path(), opts).expect("final reopen");
    assert_eq!(reopened.get(b"a").expect("get a"), Some(b"1".to_vec()));
    assert_eq!(
        fs::metadata(&orig_wal_path).expect("wal meta after").len(),
        valid_len,
        "torn WAL tail must be truncated on reopen"
    );
    let seq_before = reopened.stats().next_seq;
    assert!(seq_before >= 1);
    reopened.put(b"b".to_vec(), b"2".to_vec()).expect("put b");
    assert!(reopened.stats().next_seq > seq_before);
    reopened.close().expect("close");
}

// ---------------------------------------------------------------------------
// 5. M4-4: Clean single-SST bottommost level skips redundant self-compaction
// ---------------------------------------------------------------------------
#[test]
fn adv_compact_on_clean_single_sst_bottom_level_skips_redundant_rewrite() {
    let dir = TempDir::new("m4_4_clean");
    let opts = LsmOptions {
        memtable_size_bytes: 64 * 1024,
        max_levels: 7,
        enable_background_compaction: false,
        ..LsmOptions::default()
    };
    let engine = LsmEngine::open_with_options(dir.path(), opts).expect("open");
    engine.put(b"k1".to_vec(), b"v1".to_vec()).expect("put");
    engine.flush().expect("flush");
    engine.compact().expect("compact #1");

    let s1 = engine.stats();
    assert_eq!(s1.level_file_counts, vec![0, 0, 0, 0, 0, 0, 1]);
    // L0->L1..L5->L6 = 6 compactions; redundant L6->L6 pass must be skipped.
    assert_eq!(s1.compactions_completed, 6);
    let ssts_1 = sst_file_names(dir.path());
    let mfs_1 = manifest_file_names(dir.path());

    // Second compact() with zero writes must be a complete no-op.
    engine.compact().expect("compact #2");
    let s2 = engine.stats();
    assert_eq!(s2.compactions_completed, s1.compactions_completed);
    assert_eq!(sst_file_names(dir.path()), ssts_1);
    assert_eq!(manifest_file_names(dir.path()), mfs_1);
    assert_eq!(engine.get(b"k1").expect("get"), Some(b"v1".to_vec()));
    engine.close().expect("close");
}

// ---------------------------------------------------------------------------
// 6. Delete storm with preseeded multi-level SSTs
// ---------------------------------------------------------------------------
#[test]
fn adv_compact_after_delete_storm_with_preseeded_levels() {
    let dir = TempDir::new("del_storm");
    let opts = LsmOptions {
        memtable_size_bytes: 2048,
        block_size_bytes: 256,
        l0_compaction_trigger: 2,
        l1_max_bytes: 1024,
        level_size_multiplier: 2,
        max_levels: 5,
        enable_background_compaction: false,
        ..LsmOptions::default()
    };
    let mut expected = BTreeMap::new();
    {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).expect("open");
        for i in 0..100u64 {
            let k = format!("key_{i:04}").into_bytes();
            let v = vec![b'A' + (i % 26) as u8; 160];
            engine.put(k.clone(), v.clone()).expect("put");
            expected.insert(k, v);
            if i % 20 == 19 {
                engine.flush().expect("flush batch");
            }
        }
        engine.compact().expect("seed compact");
        let bytes_before: u64 = engine.stats().level_bytes.iter().sum();

        // Delete 70% with interleaved flushes.
        for i in 0..70u64 {
            let k = format!("key_{i:04}").into_bytes();
            engine.delete(&k).expect("delete");
            expected.remove(&k);
            if i % 15 == 14 {
                engine.flush().expect("flush deletes");
            }
        }
        engine.flush().expect("final delete flush");
        engine.close().expect("close pre-compact");

        // Reopen without compact: zero zombies.
        let mid = LsmEngine::open_with_options(dir.path(), opts.clone()).expect("reopen mid");
        assert_engine_matches_map(&mid, &expected);

        mid.compact().expect("compact after deletes");
        let st = mid.stats();
        assert_eq!(st.level_file_counts[..4], [0, 0, 0, 0]);
        assert!(st.level_file_counts[4] >= 1);
        let bytes_after: u64 = st.level_bytes.iter().sum();
        assert!(
            bytes_after < bytes_before,
            "expected reclaimed bytes: before={bytes_before}, after={bytes_after}"
        );
        mid.close().expect("close post-compact");
    }

    let final_eng = LsmEngine::open_with_options(dir.path(), opts).expect("reopen final");
    assert_engine_matches_map(&final_eng, &expected);
    final_eng.close().expect("close final");
}

// ---------------------------------------------------------------------------
// 7. Read-only directory fails cleanly without corruption or FD leaks
// ---------------------------------------------------------------------------
#[cfg(unix)]
#[test]
fn adv_readonly_dir_does_not_corrupt_or_leak_fds() {
    use std::os::unix::fs::PermissionsExt;

    let is_root = std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .is_some_and(|s| s.trim() == "0");
    if is_root {
        return;
    }

    let dir = TempDir::new("ro_dir");
    let opts = LsmOptions {
        memtable_size_bytes: 64 * 1024,
        enable_background_compaction: false,
        ..LsmOptions::default()
    };
    {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).expect("open");
        engine
            .put(b"alpha".to_vec(), b"beta".to_vec())
            .expect("put");
        engine.compact().expect("compact");
        engine.close().expect("close");
    }

    let orig_mode = fs::metadata(dir.path()).expect("meta").permissions().mode();
    let guard = RestorePermsGuard {
        path: dir.path().to_path_buf(),
        mode: orig_mode,
    };
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).expect("chmod 0555");

    for _ in 0..5 {
        let res = LsmEngine::open_with_options(dir.path(), opts.clone());
        assert!(
            matches!(res, Err(StrataError::Io(_))),
            "expected Io error on 0o555 dir"
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            count_open_fds_under(dir.path()),
            0,
            "FD leaked on failed open"
        );
    }

    drop(guard);
    let reopened = LsmEngine::open_with_options(dir.path(), opts).expect("reopen after restore");
    assert_eq!(reopened.get(b"alpha").expect("get"), Some(b"beta".to_vec()));
    reopened.close().expect("close");
}

// ---------------------------------------------------------------------------
// 8. Concurrent reads, writes, manual compact, and clean shutdown
// ---------------------------------------------------------------------------
#[test]
fn adv_shutdown_idempotent_under_concurrent_compact_and_reads() {
    let dir = TempDir::new("conc_shutdown");
    let opts = LsmOptions {
        memtable_size_bytes: 1024,
        max_immutable_memtables: 4,
        block_size_bytes: 256,
        l0_compaction_trigger: 2,
        max_levels: 5,
        enable_background_compaction: true,
        ..LsmOptions::default()
    };
    let engine = Arc::new(LsmEngine::open_with_options(dir.path(), opts.clone()).expect("open"));
    let stop = Arc::new(AtomicBool::new(false));
    let mut expected = BTreeMap::new();

    for i in 0..40u64 {
        let k = format!("seed_{i:03}").into_bytes();
        let v = format!("val_{i:03}").into_bytes();
        engine.put(k.clone(), v.clone()).expect("seed put");
        expected.insert(k, v);
    }

    let mut handles = Vec::new();
    for tid in 0..2 {
        let e = Arc::clone(&engine);
        let s = Arc::clone(&stop);
        handles.push(thread::spawn(move || {
            let mut idx = 0u64;
            while !s.load(Ordering::Acquire) {
                let k = format!("seed_{:03}", (idx + tid) % 40).into_bytes();
                let _ = e.get(&k).expect("concurrent get");
                idx += 1;
            }
        }));
    }

    let ec = Arc::clone(&engine);
    let sc = Arc::clone(&stop);
    handles.push(thread::spawn(move || {
        while !sc.load(Ordering::Acquire) {
            ec.compact().expect("concurrent compact");
            thread::yield_now();
        }
    }));

    for i in 0..120u64 {
        let k = format!("w_{i:04}").into_bytes();
        let v = vec![(i % 200) as u8; 48];
        engine.put(k.clone(), v.clone()).expect("writer put");
        expected.insert(k, v);
    }

    stop.store(true, Ordering::Release);
    for h in handles {
        h.join().expect("worker panicked");
    }

    let eng = Arc::try_unwrap(engine).ok().expect("unique Arc");
    eng.close().expect("close");

    let has_tmp = dir_file_names(dir.path())
        .iter()
        .any(|n| n.ends_with(".tmp"));
    assert!(!has_tmp, "leftover .tmp file after clean close");
    #[cfg(target_os = "linux")]
    assert_eq!(count_open_fds_under(dir.path()), 0, "FD leaked after close");

    let reopened = LsmEngine::open_with_options(dir.path(), opts).expect("reopen");
    assert_engine_matches_map(&reopened, &expected);
    reopened.close().expect("close reopened");
}

// ---------------------------------------------------------------------------
// 9. Manifest snapshot corruption matrix
// ---------------------------------------------------------------------------
#[test]
fn adv_manifest_snapshot_corruption_matrix() {
    // (a) CURRENT pointing to MANIFEST-000000.
    {
        let dir = TempDir::new("mf_id_zero");
        let valid = encode_manifest_bytes(&[
            VersionEdit::SetNextFileId(1),
            VersionEdit::SetNextSeq(0),
            VersionEdit::SetMinWalId(0),
        ]);
        write_current_and_manifest(dir.path(), 0, &valid);
        assert!(matches!(
            Manifest::load(dir.path(), 4),
            Err(StrataError::Corruption(_))
        ));
    }

    // (b) AddFile with file_id == active_manifest_id.
    {
        let dir = TempDir::new("mf_self_id");
        let meta = make_single_entry_sst(dir.path(), 5, b"a", b"v", 1);
        let bytes = encode_manifest_bytes(&[
            VersionEdit::SetNextFileId(10),
            VersionEdit::SetNextSeq(2),
            VersionEdit::SetMinWalId(0),
            VersionEdit::AddFile { level: 0, meta },
        ]);
        write_current_and_manifest(dir.path(), 5, &bytes);
        assert!(matches!(
            Manifest::load(dir.path(), 4),
            Err(StrataError::Corruption(_))
        ));
    }

    // (c) min_wal_id > next_file_id.
    {
        let dir = TempDir::new("mf_min_wal_gt_next");
        let bytes = encode_manifest_bytes(&[
            VersionEdit::SetNextFileId(5),
            VersionEdit::SetNextSeq(0),
            VersionEdit::SetMinWalId(6),
        ]);
        write_current_and_manifest(dir.path(), 1, &bytes);
        assert!(matches!(
            Manifest::load(dir.path(), 4),
            Err(StrataError::Corruption(_))
        ));
    }

    // (d) Duplicate SetNextSeq.
    {
        let dir = TempDir::new("mf_dup_seq");
        let bytes = encode_manifest_bytes(&[
            VersionEdit::SetNextFileId(5),
            VersionEdit::SetNextSeq(1),
            VersionEdit::SetNextSeq(2),
            VersionEdit::SetMinWalId(0),
        ]);
        write_current_and_manifest(dir.path(), 1, &bytes);
        assert!(matches!(
            Manifest::load(dir.path(), 4),
            Err(StrataError::Corruption(_))
        ));
    }

    // (e) Missing SetMinWalId.
    {
        let dir = TempDir::new("mf_missing_wal_id");
        let bytes =
            encode_manifest_bytes(&[VersionEdit::SetNextFileId(5), VersionEdit::SetNextSeq(1)]);
        write_current_and_manifest(dir.path(), 1, &bytes);
        assert!(matches!(
            Manifest::load(dir.path(), 4),
            Err(StrataError::Corruption(_))
        ));
    }

    // (f) Footer record_count mismatch (recomputed CRC).
    {
        let dir = TempDir::new("mf_bad_count");
        let mut bytes = encode_manifest_bytes(&[
            VersionEdit::SetNextFileId(5),
            VersionEdit::SetNextSeq(1),
            VersionEdit::SetMinWalId(0),
        ]);
        let count_off = bytes.len() - 20;
        let bad_count = 4u64;
        bytes[count_off..count_off + 8].copy_from_slice(&bad_count.to_le_bytes());
        let crc_off = bytes.len() - 4;
        let new_crc = crc32c(&bytes[..crc_off]);
        bytes[crc_off..].copy_from_slice(&new_crc.to_le_bytes());
        write_current_and_manifest(dir.path(), 1, &bytes);
        assert!(matches!(
            Manifest::load(dir.path(), 4),
            Err(StrataError::Corruption(_))
        ));
    }

    // (g) Trailing byte after footer.
    {
        let dir = TempDir::new("mf_trailing");
        let mut bytes = encode_manifest_bytes(&[
            VersionEdit::SetNextFileId(5),
            VersionEdit::SetNextSeq(1),
            VersionEdit::SetMinWalId(0),
        ]);
        bytes.push(0x00);
        write_current_and_manifest(dir.path(), 1, &bytes);
        assert!(matches!(
            Manifest::load(dir.path(), 4),
            Err(StrataError::Corruption(_))
        ));
    }

    // (h) CURRENT containing CRLF.
    {
        let dir = TempDir::new("mf_crlf");
        let bytes = encode_manifest_bytes(&[
            VersionEdit::SetNextFileId(5),
            VersionEdit::SetNextSeq(1),
            VersionEdit::SetMinWalId(0),
        ]);
        fs::write(dir.path().join(manifest_file_name(1)), &bytes).expect("write mf");
        fs::write(dir.path().join(CURRENT_FILE_NAME), "MANIFEST-000001\r\n").expect("write CRLF");
        assert!(matches!(
            Manifest::load(dir.path(), 4),
            Err(StrataError::Corruption(_))
        ));
    }

    // (i) CURRENT is a directory.
    {
        let dir = TempDir::new("mf_cur_dir");
        fs::create_dir(dir.path().join(CURRENT_FILE_NAME)).expect("mkdir CURRENT");
        assert!(matches!(
            Manifest::load(dir.path(), 4),
            Err(StrataError::Corruption(_))
        ));
    }

    // (j) CURRENT is a symlink (Unix).
    #[cfg(unix)]
    {
        let dir = TempDir::new("mf_cur_symlink");
        let bytes = encode_manifest_bytes(&[
            VersionEdit::SetNextFileId(5),
            VersionEdit::SetNextSeq(1),
            VersionEdit::SetMinWalId(0),
        ]);
        fs::write(dir.path().join(manifest_file_name(1)), &bytes).expect("write mf");
        let real_cur = dir.path().join("REAL_CURRENT");
        fs::write(&real_cur, "MANIFEST-000001\n").expect("write real cur");
        std::os::unix::fs::symlink(&real_cur, dir.path().join(CURRENT_FILE_NAME))
            .expect("symlink CURRENT");
        assert!(matches!(
            Manifest::load(dir.path(), 4),
            Err(StrataError::Corruption(_))
        ));
    }
}

// ---------------------------------------------------------------------------
// 10. Tombstone GC skipping multiple empty intermediate levels across reopen
// ---------------------------------------------------------------------------
#[test]
fn adv_tombstone_gc_skipping_multiple_empty_intermediate_levels_and_reopen() {
    let dir = TempDir::new("tomb_skip_lvl");
    let opts = LsmOptions {
        memtable_size_bytes: 64 * 1024,
        l0_compaction_trigger: 1,
        l1_max_bytes: 1,
        level_size_multiplier: 2,
        max_levels: 7,
        enable_background_compaction: false,
        ..LsmOptions::default()
    };

    // Place Put("k", "old") at L6, non-overlapping dummy at L5, keep L1..=L4 empty.
    let meta_l6 = make_single_entry_sst(dir.path(), 1, b"k", b"old", 1);
    let meta_l5 = make_single_entry_sst(dir.path(), 2, b"zzz", b"dummy", 2);
    let mut vs = VersionState::new(opts.max_levels).expect("vs");
    vs.next_file_id = 3;
    vs.next_seq = 3;
    vs.min_wal_id = 0;
    vs.apply_edit(VersionEdit::AddFile {
        level: 6,
        meta: meta_l6,
    })
    .expect("add L6");
    vs.apply_edit(VersionEdit::AddFile {
        level: 5,
        meta: meta_l5,
    })
    .expect("add L5");
    Manifest::commit_snapshot(dir.path(), &mut vs, None)
        .map_err(ManifestCommitError::into_error)
        .expect("commit seeded manifest");

    {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).expect("open");
        assert_eq!(engine.get(b"k").expect("get k"), Some(b"old".to_vec()));
        engine.delete(b"k").expect("delete k");
        engine.flush().expect("flush tombstone");
        assert_eq!(engine.get(b"k").expect("get k after del"), None);
        engine.close().expect("close");
    }

    let reopened = LsmEngine::open_with_options(dir.path(), opts.clone()).expect("reopen 1");
    assert_eq!(reopened.get(b"k").expect("get k"), None);
    assert!(!reopened
        .scan_all()
        .expect("scan")
        .iter()
        .any(|(k, _)| k == b"k"));
    reopened.compact().expect("full compact");
    assert_eq!(reopened.get(b"k").expect("get k post compact"), None);
    let st = reopened.stats();
    assert_eq!(st.level_file_counts[..6], [0, 0, 0, 0, 0, 0]);
    reopened.close().expect("close 2");

    let final_eng = LsmEngine::open_with_options(dir.path(), opts).expect("reopen 2");
    assert_eq!(final_eng.get(b"k").expect("get k final"), None);
    assert_eq!(
        final_eng.get(b"zzz").expect("get zzz"),
        Some(b"dummy".to_vec())
    );
    final_eng.close().expect("close final");
}

// ---------------------------------------------------------------------------
// 11. Prefix keys & empty values fuzz across flush/compact/reopen
// ---------------------------------------------------------------------------
#[test]
fn adv_prefix_key_and_empty_value_fuzz_with_reopen() {
    let dir = TempDir::new("prefix_fuzz");
    let opts = LsmOptions {
        memtable_size_bytes: 512,
        block_size_bytes: 128,
        bloom_bits_per_key: 10,
        l0_compaction_trigger: 2,
        max_levels: 5,
        enable_background_compaction: false,
        ..LsmOptions::default()
    };
    let keys: &[&[u8]] = &[
        b"",
        b"\x00",
        b"\x00\x00",
        b"a",
        b"a\x00",
        b"a\xff",
        b"ab",
        b"\xff",
        b"\xff\xff",
    ];
    let mut rng = 0xC0FF_EE42_1234_5678u64;
    let mut model = BTreeMap::new();

    {
        let engine = LsmEngine::open_with_options(dir.path(), opts.clone()).expect("open");
        for step in 0..300u64 {
            let r = splitmix64_next(&mut rng);
            let k = keys[(r as usize) % keys.len()].to_vec();
            match (r >> 8) % 4 {
                0 => {
                    // Empty value Put (distinct from tombstone!).
                    engine.put(k.clone(), Vec::new()).expect("put empty");
                    model.insert(k, Vec::new());
                }
                1 => {
                    engine.delete(&k).expect("delete");
                    model.remove(&k);
                }
                _ => {
                    let vlen = ((r >> 16) % 24) as usize;
                    let v = vec![((step ^ r) & 0xFF) as u8; vlen];
                    engine.put(k.clone(), v.clone()).expect("put val");
                    model.insert(k, v);
                }
            }
            if step % 37 == 0 {
                engine.flush().expect("flush");
            }
            if step % 97 == 0 {
                engine.compact().expect("compact");
            }
        }
        assert_engine_matches_map(&engine, &model);
        engine.close().expect("close");
    }

    let reopened = LsmEngine::open_with_options(dir.path(), opts).expect("reopen");
    assert_engine_matches_map(&reopened, &model);

    // Check inclusive/exclusive bound combos around tricky prefix keys.
    for s in [
        Bound::Unbounded,
        Bound::Included(b"".as_slice()),
        Bound::Excluded(b"\x00".as_slice()),
        Bound::Included(b"a".as_slice()),
    ] {
        for e in [
            Bound::Unbounded,
            Bound::Excluded(b"a\xff".as_slice()),
            Bound::Included(b"ab".as_slice()),
            Bound::Included(b"\xff".as_slice()),
        ] {
            let actual = reopened.scan_bounds(s, e).expect("scan_bounds");
            let expected_slice: Vec<(Vec<u8>, Vec<u8>)> = model
                .range::<[u8], _>((s, e))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            assert_eq!(
                actual, expected_slice,
                "scan_bounds mismatch for ({s:?}, {e:?})"
            );
        }
    }
    reopened.close().expect("close reopened");
}

// ---------------------------------------------------------------------------
// 12. No FD leaks after error paths (Linux /proc/self/fd)
// ---------------------------------------------------------------------------
#[cfg(target_os = "linux")]
#[test]
fn adv_no_fd_leak_after_error_paths() {
    let dir = TempDir::new("fd_errors");

    // Corrupt SST
    let bad_sst = dir.path().join(sst_file_name(10));
    fs::write(
        &bad_sst,
        b"not-an-sstable-at-all-definitely-corrupt-footer-data-bytes",
    )
    .expect("write bad sst");
    assert!(SstReader::open(&bad_sst, 10, 0, None).is_err());

    // Corrupt WAL
    let bad_wal = dir.path().join(wal_file_name(11));
    fs::write(&bad_wal, [0xFFu8; 32]).expect("write bad wal");
    let mut r = WalReader::open(&bad_wal).expect("open bad wal");
    assert!(r.next_record().is_err());
    drop(r);

    // Corrupt Manifest
    let mf_dir = TempDir::new("fd_errors_mf");
    fs::write(mf_dir.path().join(CURRENT_FILE_NAME), "MANIFEST-000001\n").expect("cur");
    fs::write(mf_dir.path().join(manifest_file_name(1)), b"bad-manifest").expect("mf");
    assert!(Manifest::load(mf_dir.path(), 4).is_err());
    assert!(LsmEngine::open_with_options(mf_dir.path(), LsmOptions::default()).is_err());

    // Check zero leaked FDs under both temp directories.
    assert_eq!(count_open_fds_under(dir.path()), 0);
    assert_eq!(count_open_fds_under(mf_dir.path()), 0);

    // Also verify missing SST error path leaves 0 FDs.
    let missing_dir = TempDir::new("fd_errors_missing");
    let mut vs = VersionState::new(4).expect("vs");
    vs.next_file_id = 10;
    vs.next_seq = 1;
    vs.min_wal_id = 0;
    vs.apply_edit(VersionEdit::AddFile {
        level: 0,
        meta: SstMeta {
            file_id: 2,
            file_size: 128,
            min_user_key: b"a".to_vec(),
            max_user_key: b"z".to_vec(),
            min_seq: 0,
            max_seq: 0,
            entry_count: 1,
        },
    })
    .expect("add missing sst");
    Manifest::commit_snapshot(missing_dir.path(), &mut vs, None)
        .map_err(ManifestCommitError::into_error)
        .expect("commit");
    assert!(LsmEngine::open_with_options(missing_dir.path(), LsmOptions::default()).is_err());
    assert_eq!(count_open_fds_under(missing_dir.path()), 0);

    // Confirm valid WALRecord can still be written/read cleanly in dir.
    let good_wal = dir.path().join(wal_file_name(20));
    let mut w = WalWriter::create(&good_wal, 20, true).expect("create wal");
    w.append(&WalRecord::put(0, b"ok".to_vec(), b"1".to_vec()))
        .expect("append");
    drop(w);
    let mut rd = WalReader::open(&good_wal).expect("open wal");
    assert!(rd.next_record().expect("next").is_some());
    drop(rd);
    assert_eq!(count_open_fds_under(dir.path()), 0);
}

// ---------------------------------------------------------------------------
// 13. N-1: O(N) to_version_state() scaling smoke with ~200 small SSTs
// ---------------------------------------------------------------------------
#[test]
fn adv_to_version_state_scaling_smoke() {
    let dir = TempDir::new("n1_scaling");
    let opts = LsmOptions {
        memtable_size_bytes: 64 * 1024,
        block_size_bytes: 128,
        l0_compaction_trigger: 1000, // Keep SSTs uncompacted in L0 to stress to_version_state.
        max_levels: 4,
        enable_background_compaction: false,
        ..LsmOptions::default()
    };

    // Pre-seed 200 small non-overlapping L1 SSTs + 20 L0 SSTs in Manifest directly
    // so the test runs fast on virtio ROTA=1 disks while still exercising N=220.
    let mut vs = VersionState::new(opts.max_levels).expect("vs");
    let mut expected = BTreeMap::new();
    let mut next_id = 1u64;
    let mut next_seq = 1u64;
    for i in 0..200u64 {
        let k = format!("l1_{i:04}").into_bytes();
        let v = format!("v_{i:04}").into_bytes();
        let meta = make_single_entry_sst(dir.path(), next_id, &k, &v, next_seq);
        vs.apply_edit(VersionEdit::AddFile { level: 1, meta })
            .expect("add l1");
        expected.insert(k, v);
        next_id += 1;
        next_seq += 1;
    }
    for i in 0..20u64 {
        let k = format!("l0_{i:04}").into_bytes();
        let v = format!("v0_{i:04}").into_bytes();
        let meta = make_single_entry_sst(dir.path(), next_id, &k, &v, next_seq);
        vs.apply_edit(VersionEdit::AddFile { level: 0, meta })
            .expect("add l0");
        expected.insert(k, v);
        next_id += 1;
        next_seq += 1;
    }
    vs.next_file_id = next_id;
    vs.next_seq = next_seq;
    vs.min_wal_id = 0;
    Manifest::commit_snapshot(dir.path(), &mut vs, None)
        .map_err(ManifestCommitError::into_error)
        .expect("commit 220 SSTs");

    let start = Instant::now();
    let engine = LsmEngine::open_with_options(dir.path(), opts).expect("open 220 SSTs");
    for i in 0..5u64 {
        engine
            .put(format!("extra_{i}").into_bytes(), b"x".to_vec())
            .expect("put extra");
        expected.insert(format!("extra_{i}").into_bytes(), b"x".to_vec());
        engine.flush().expect("flush extra");
    }
    assert_eq!(engine.stats().level_file_counts, vec![25, 200, 0, 0]);
    assert_engine_matches_map(&engine, &expected);
    engine.compact().expect("compact 225 SSTs");
    let elapsed = start.elapsed();
    assert_eq!(engine.stats().level_file_counts[..3], [0, 0, 0]);
    assert_engine_matches_map(&engine, &expected);
    assert!(
        elapsed < Duration::from_secs(30),
        "N-1 scaling smoke unexpectedly slow: {elapsed:?}"
    );
    engine.close().expect("close");
}
