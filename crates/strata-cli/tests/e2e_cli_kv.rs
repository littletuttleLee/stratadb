#![forbid(unsafe_code)]

//! Opaque-box E2E tests for `strata-cli` Phase 1 embedded KV subcommands.
//!
//! Covers all 19 CLI specs from `TEST_INFRA.md`:
//! - Tier 1 (`F11`): `T1-F11-01` .. `T1-F11-05`
//! - Tier 2 (`F11`): `T2-F11-01` .. `T2-F11-09`
//! - Tier 3: `T3-04`, `T3-16`, `T3-18`, `T3-19`
//! - Tier 4: `T4-05`

use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use strata_common::{ManualClock, StorageEngine};
use strata_storage::{LsmEngine, LsmOptions};

const CLI_BIN: &str = env!("CARGO_BIN_EXE_strata-cli");
const PKG_VERSION: &str = env!("CARGO_PKG_VERSION");
const USAGE_HINT_SUFFIX: &str = "Run `strata-cli --help` for usage.\n";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Local RAII temporary directory under `std::env::temp_dir()`.
///
/// Uses `create_dir` with retry on `AlreadyExists` to avoid PID-reuse collisions.
/// Never panics on `Drop`. Keeps directory on panic when `STRATADB_E2E_KEEP_TMP=1`.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..1024 {
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("stratadb-e2e-cli-{pid}-{seq}-{tag}"));
            match fs::create_dir(&candidate) {
                Ok(()) => return Self { path: candidate },
                Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("failed to create temp dir {}: {err}", candidate.display()),
            }
        }
        panic!("exhausted retries creating temp dir for tag '{tag}'");
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let keep = std::env::var_os("STRATADB_E2E_KEEP_TMP").is_some_and(|v| v == "1");
        if keep && std::thread::panicking() {
            eprintln!("preserving temp dir on panic: {}", self.path.display());
            return;
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn cli() -> Command {
    Command::new(CLI_BIN)
}

fn run_cli<I, S>(args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    cli()
        .args(args)
        .output()
        .expect("failed to execute strata-cli")
}

fn run_cli_in<I, S>(cwd: &Path, args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    cli()
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("failed to execute strata-cli")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap_or_else(|e| {
        panic!(
            "expected valid UTF-8 stdout, got error {e}; raw={:?}",
            out.stdout
        )
    })
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap_or_else(|e| {
        panic!(
            "expected valid UTF-8 stderr, got error {e}; raw={:?}",
            out.stderr
        )
    })
}

fn assert_exit_0(out: &Output, ctx: &str) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{ctx}: expected exit 0, got {:?}\nstdout: {:?}\nstderr: {:?}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        out.stderr.is_empty(),
        "{ctx}: expected empty stderr on exit 0, got {:?}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn assert_exit_1(out: &Output, ctx: &str) {
    let stderr = stderr_str(out);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{ctx}: expected exit 1, got {:?}\nstdout: {:?}\nstderr: {:?}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        stderr,
    );
    assert!(
        out.stdout.is_empty(),
        "{ctx}: expected empty stdout on exit 1, got {:?}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        stderr.starts_with("Error: "),
        "{ctx}: expected stderr to start with \"Error: \", got {stderr:?}"
    );
    assert!(
        !stderr.contains("panicked at") && !stderr.contains("stack backtrace:"),
        "{ctx}: unexpected Rust panic backtrace in stderr: {stderr:?}"
    );
}

fn assert_exit_2(out: &Output, ctx: &str) {
    let stderr = stderr_str(out);
    assert_eq!(
        out.status.code(),
        Some(2),
        "{ctx}: expected exit 2, got {:?}\nstdout: {:?}\nstderr: {:?}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        stderr,
    );
    assert!(
        out.stdout.is_empty(),
        "{ctx}: expected empty stdout on exit 2, got {:?}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        !stderr.starts_with("Error: "),
        "{ctx}: exit 2 usage stderr must not start with \"Error: \", got {stderr:?}"
    );
    assert!(
        stderr.ends_with(USAGE_HINT_SUFFIX),
        "{ctx}: expected stderr to end with {USAGE_HINT_SUFFIX:?}, got {stderr:?}"
    );
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn find_files_with_ext(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read dir {}: {e}", dir.display()))
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(OsStr::to_str) == Some(ext))
        .collect();
    paths.sort();
    paths
}

fn assert_compact_summary(stdout: &str, ctx: &str) {
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        7,
        "{ctx}: expected 7 lines in compact summary, got {stdout:?}"
    );
    assert_eq!(lines[0], "Compaction completed", "{ctx}: line 0");
    assert!(lines[1].starts_with("flushes_completed: "), "{ctx}: line 1");
    assert!(
        lines[2].starts_with("compactions_completed: "),
        "{ctx}: line 2"
    );
    assert!(lines[3].starts_with("next_seq: "), "{ctx}: line 3");
    assert!(lines[4].starts_with("levels: "), "{ctx}: line 4");
    assert!(lines[5].starts_with("total_sst_files: "), "{ctx}: line 5");
    assert!(lines[6].starts_with("total_sst_bytes: "), "{ctx}: line 6");
}

fn dir_arg(path: &Path) -> &OsStr {
    path.as_os_str()
}

fn os(s: &str) -> OsString {
    OsString::from(s)
}

fn append_bytes_and_sync(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .append(true)
        .open(path)
        .unwrap_or_else(|e| panic!("failed to open {}: {e}", path.display()));
    file.write_all(bytes)
        .unwrap_or_else(|e| panic!("failed to append {}: {e}", path.display()));
    file.sync_all()
        .unwrap_or_else(|e| panic!("failed to sync {}: {e}", path.display()));
}

fn seed_wal_only_with_torn_tail_and_orphans(db: &Path) -> (PathBuf, u64) {
    let opts = LsmOptions {
        sync_on_write: true,
        enable_background_compaction: false,
        clock: Arc::new(ManualClock::new(0)),
        ..LsmOptions::default()
    };
    let engine = LsmEngine::open_with_options(db, opts).expect("open engine to seed WAL");
    engine
        .put(b"wal_k1".to_vec(), b"wal_v1".to_vec())
        .expect("seed wal_k1");
    engine
        .put(b"wal_k2".to_vec(), b"wal_v2".to_vec())
        .expect("seed wal_k2");
    // Drop without flush() so records live strictly in the active WAL.
    drop(engine);

    let wals = find_files_with_ext(db, "wal");
    assert!(!wals.is_empty(), "expected at least one WAL file after put");
    let active_wal = wals.last().unwrap().clone();
    let orig_len = fs::metadata(&active_wal).expect("stat active WAL").len();
    assert!(orig_len > 0, "expected non-empty active WAL");

    append_bytes_and_sync(&active_wal, &[0xDE, 0xAD, 0xBE]);
    fs::write(db.join("999999.sst.tmp"), b"orphan-sst-tmp").expect("write orphan sst.tmp");
    fs::write(db.join("CURRENT.tmp"), b"orphan-current-tmp").expect("write orphan CURRENT.tmp");

    (active_wal, orig_len)
}

fn assert_orphans_cleaned_and_wal_truncated(
    db: &Path,
    active_wal: &Path,
    orig_len: u64,
    ctx: &str,
) {
    assert!(
        !db.join("999999.sst.tmp").exists(),
        "{ctx}: expected 999999.sst.tmp to be deleted"
    );
    assert!(
        !db.join("CURRENT.tmp").exists(),
        "{ctx}: expected CURRENT.tmp to be deleted"
    );
    let actual_len = fs::metadata(active_wal)
        .unwrap_or_else(|e| panic!("{ctx}: failed to stat {}: {e}", active_wal.display()))
        .len();
    assert_eq!(
        actual_len, orig_len,
        "{ctx}: expected torn 3-byte WAL tail to be truncated back to {orig_len}, got {actual_len}"
    );
}

// ============================================================================
// Tier 1: Feature Coverage (F11)
// ============================================================================

#[test]
fn t1_f11_01_version_flag() {
    let expected = format!("strata-cli {PKG_VERSION}\n");
    for flag in ["--version", "-V"] {
        let out = run_cli([flag]);
        assert_exit_0(&out, flag);
        assert_eq!(stdout_str(&out), expected, "{flag}");
    }
}

#[test]
fn t1_f11_02_help_outputs() {
    let no_args = run_cli(std::iter::empty::<&str>());
    assert_exit_0(&no_args, "no args");
    let baseline = stdout_str(&no_args);

    for required in [
        "status",
        "put",
        "get",
        "delete",
        "scan",
        "compact",
        "--data-dir",
        "--path",
        "--hex",
        "--all",
    ] {
        assert!(
            baseline.contains(required),
            "help output missing {required:?}:\n{baseline}"
        );
    }

    for args in [vec!["--help"], vec!["-h"], vec!["help"]] {
        let out = run_cli(&args);
        assert_exit_0(&out, &format!("{args:?}"));
        assert_eq!(stdout_str(&out), baseline, "{args:?}");
    }
}

#[test]
fn t1_f11_03_status_self_check() {
    let out = run_cli(["status"]);
    assert_exit_0(&out, "status");
    let stdout = stdout_str(&out);
    assert!(
        stdout.contains("Phase: 1"),
        "expected Phase: 1 in status output, got:\n{stdout}"
    );
    assert!(
        stdout.contains("Storage contract self-check: OK"),
        "expected self-check OK in status output, got:\n{stdout}"
    );
    assert!(
        stdout.contains(&format!("StrataDB v{PKG_VERSION}")),
        "expected version header in status output, got:\n{stdout}"
    );
}

#[test]
fn t1_f11_04_put_get_delete_lifecycle() {
    let tmp = TempDir::new("t1-f11-04");
    let db = tmp.path().join("db");

    let out = run_cli([
        os("put"),
        os("--data-dir"),
        db.as_os_str().to_owned(),
        os("hello"),
        os("world"),
    ]);
    assert_exit_0(&out, "put hello world");
    assert!(out.stdout.is_empty(), "put should produce empty stdout");

    let out = run_cli([
        os("get"),
        os("--data-dir"),
        db.as_os_str().to_owned(),
        os("hello"),
    ]);
    assert_exit_0(&out, "get hello");
    assert_eq!(stdout_str(&out), "world\n");

    let out = run_cli([
        os("delete"),
        os("--data-dir"),
        db.as_os_str().to_owned(),
        os("hello"),
    ]);
    assert_exit_0(&out, "delete hello");
    assert!(out.stdout.is_empty(), "delete should produce empty stdout");

    let out = run_cli([
        os("get"),
        os("--data-dir"),
        db.as_os_str().to_owned(),
        os("hello"),
    ]);
    assert_exit_0(&out, "get deleted hello");
    assert_eq!(stdout_str(&out), "(not found)\n");
}

#[test]
fn t1_f11_05_scan_range_all_and_compact() {
    let tmp = TempDir::new("t1-f11-05");
    let db = tmp.path().join("db");

    for (k, v) in [("a", "1"), ("b", "2"), ("c", "3"), ("d", "4")] {
        let out = run_cli([
            os("put"),
            os("--data-dir"),
            db.as_os_str().to_owned(),
            os(k),
            os(v),
        ]);
        assert_exit_0(&out, &format!("put {k}={v}"));
    }

    let out = run_cli([
        os("scan"),
        os("--path"),
        db.as_os_str().to_owned(),
        os("b"),
        os("d"),
    ]);
    assert_exit_0(&out, "scan b d");
    assert_eq!(stdout_str(&out), "b=2\nc=3\n");

    let out = run_cli([
        os("scan"),
        os("--data-dir"),
        db.as_os_str().to_owned(),
        os("--all"),
    ]);
    assert_exit_0(&out, "scan --all");
    assert_eq!(stdout_str(&out), "a=1\nb=2\nc=3\nd=4\n");

    let out = run_cli([os("compact"), os("--data-dir"), db.as_os_str().to_owned()]);
    assert_exit_0(&out, "compact");
    assert_compact_summary(&stdout_str(&out), "t1_f11_05 compact");
}

// ============================================================================
// Tier 2: Boundary & Corner Cases (F11)
// ============================================================================

#[test]
fn t2_f11_01_unknown_command_and_flag() {
    let out = run_cli(["bogus"]);
    assert_exit_2(&out, "unknown command bogus");

    let out = run_cli(["--nope"]);
    assert_exit_2(&out, "unknown flag --nope");
}

#[test]
fn t2_f11_02_missing_required_args() {
    let tmp = TempDir::new("t2-f11-02");
    let db = tmp.path().join("db");

    let cases: Vec<Vec<OsString>> = vec![
        vec![os("put")],
        vec![os("put"), os("k")],
        vec![
            os("put"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            os("k"),
        ],
        vec![os("get")],
        vec![os("get"), os("--data-dir"), dir_arg(&db).to_owned()],
        vec![os("delete")],
        vec![os("delete"), os("--data-dir"), dir_arg(&db).to_owned()],
        vec![os("--data-dir")],
        vec![os("--path")],
        vec![os("scan"), os("only_one_arg")],
    ];

    for args in cases {
        let out = run_cli(&args);
        assert_exit_2(&out, &format!("missing arg case {args:?}"));
    }
}

#[test]
fn t2_f11_03_invalid_hex_no_mutation() {
    let tmp = TempDir::new("t2-f11-03");
    let untouched_db = tmp.path().join("never-created");

    for (k, v) in [
        ("abc", "00"),
        ("00", "zzzz"),
        ("0x12", "34"),
        ("41 42", "00"),
    ] {
        let out = run_cli([
            os("put"),
            os("--hex"),
            os("--data-dir"),
            untouched_db.as_os_str().to_owned(),
            os(k),
            os(v),
        ]);
        assert_exit_2(&out, &format!("invalid hex put {k} {v}"));
    }
    assert!(
        !untouched_db.exists(),
        "invalid --hex must not create DB directory"
    );

    // Ensure invalid --hex does not mutate an existing DB either.
    let db = tmp.path().join("existing");
    let out = run_cli([
        os("put"),
        os("--data-dir"),
        db.as_os_str().to_owned(),
        os("k"),
        os("v"),
    ]);
    assert_exit_0(&out, "seed existing db");

    for bad in ["abc", "zzzz", "0x12", "41 42"] {
        let out = run_cli([
            os("put"),
            os("--hex"),
            os("--data-dir"),
            db.as_os_str().to_owned(),
            os("6b"),
            os(bad),
        ]);
        assert_exit_2(&out, &format!("invalid hex overwrite {bad}"));
    }

    let out = run_cli([
        os("get"),
        os("--data-dir"),
        db.as_os_str().to_owned(),
        os("k"),
    ]);
    assert_exit_0(&out, "verify existing db unchanged");
    assert_eq!(stdout_str(&out), "v\n");
}

#[test]
fn t2_f11_04_runtime_error_file_and_corrupt_current() {
    let tmp = TempDir::new("t2-f11-04");

    // Case A: regular file passed as --data-dir.
    let file_path = tmp.path().join("not-a-dir");
    fs::write(&file_path, b"regular file content").expect("create regular file");

    for args in [
        vec![
            os("get"),
            os("--data-dir"),
            file_path.as_os_str().to_owned(),
            os("k"),
        ],
        vec![
            os("put"),
            os("--data-dir"),
            file_path.as_os_str().to_owned(),
            os("k"),
            os("v"),
        ],
        vec![
            os("delete"),
            os("--data-dir"),
            file_path.as_os_str().to_owned(),
            os("k"),
        ],
        vec![
            os("scan"),
            os("--data-dir"),
            file_path.as_os_str().to_owned(),
            os("--all"),
        ],
        vec![
            os("compact"),
            os("--data-dir"),
            file_path.as_os_str().to_owned(),
        ],
    ] {
        let out = run_cli(&args);
        assert_exit_1(&out, &format!("regular file data-dir {args:?}"));
    }
    assert_eq!(
        fs::read(&file_path).expect("read regular file"),
        b"regular file content"
    );

    // Case B: corrupt CURRENT in populated DB dir.
    let db = tmp.path().join("corrupt-db");
    let out = run_cli([
        os("put"),
        os("--data-dir"),
        db.as_os_str().to_owned(),
        os("k"),
        os("v"),
    ]);
    assert_exit_0(&out, "seed corrupt-db");
    fs::write(db.join("CURRENT"), b"NOT_A_MANIFEST\n").expect("corrupt CURRENT");

    for args in [
        vec![
            os("get"),
            os("--data-dir"),
            db.as_os_str().to_owned(),
            os("k"),
        ],
        vec![
            os("put"),
            os("--data-dir"),
            db.as_os_str().to_owned(),
            os("k2"),
            os("v2"),
        ],
        vec![
            os("delete"),
            os("--data-dir"),
            db.as_os_str().to_owned(),
            os("k"),
        ],
        vec![
            os("scan"),
            os("--data-dir"),
            db.as_os_str().to_owned(),
            os("--all"),
        ],
        vec![os("compact"), os("--data-dir"), db.as_os_str().to_owned()],
    ] {
        let out = run_cli(&args);
        assert_exit_1(&out, &format!("corrupt CURRENT {args:?}"));
    }
}

#[test]
fn t2_f11_05_empty_hex_kv_and_reversed_scan() {
    let tmp = TempDir::new("t2-f11-05");
    let db = tmp.path().join("db");

    let out = run_cli([
        os("put"),
        os("--hex"),
        os("--data-dir"),
        db.as_os_str().to_owned(),
        os(""),
        os(""),
    ]);
    assert_exit_0(&out, "put --hex empty empty");

    let out = run_cli([
        os("get"),
        os("--hex"),
        os("--data-dir"),
        db.as_os_str().to_owned(),
        os(""),
    ]);
    assert_exit_0(&out, "get --hex empty");
    assert_eq!(
        stdout_str(&out),
        "\n",
        "empty value must differ from (not found)"
    );

    let out = run_cli([
        os("scan"),
        os("--hex"),
        os("--data-dir"),
        db.as_os_str().to_owned(),
    ]);
    assert_exit_0(&out, "scan --hex empty kv");
    assert_eq!(stdout_str(&out), "=\n");

    let out = run_cli([
        os("put"),
        os("--data-dir"),
        db.as_os_str().to_owned(),
        os("a"),
        os("1"),
    ]);
    assert_exit_0(&out, "put a");
    let out = run_cli([
        os("put"),
        os("--data-dir"),
        db.as_os_str().to_owned(),
        os("z"),
        os("2"),
    ]);
    assert_exit_0(&out, "put z");

    let out = run_cli([
        os("scan"),
        os("--data-dir"),
        db.as_os_str().to_owned(),
        os("z"),
        os("a"),
    ]);
    assert_exit_0(&out, "reversed scan z a");
    assert!(
        out.stdout.is_empty(),
        "reversed scan must emit empty stdout"
    );
}

#[test]
fn t2_f11_06_newline_and_binary_nul_roundtrip() {
    let tmp = TempDir::new("t2-f11-06");
    let db = tmp.path().join("db");

    let out = run_cli([
        os("put"),
        os("--data-dir"),
        db.as_os_str().to_owned(),
        os("k"),
        os("line1\nline2"),
    ]);
    assert_exit_0(&out, "put newline value");

    // Key 'k' in hex is "6b".
    let out = run_cli([
        os("get"),
        os("--hex"),
        os("--data-dir"),
        db.as_os_str().to_owned(),
        os("6b"),
    ]);
    assert_exit_0(&out, "get --hex 6b");
    assert_eq!(
        stdout_str(&out),
        format!("{}\n", encode_hex(b"line1\nline2"))
    );

    let out = run_cli([
        os("get"),
        os("--data-dir"),
        db.as_os_str().to_owned(),
        os("k"),
    ]);
    assert_exit_0(&out, "get k display escaped LF");
    assert_eq!(stdout_str(&out), "line1\\x0aline2\n");

    let out = run_cli([
        os("put"),
        os("--hex"),
        os("--data-dir"),
        db.as_os_str().to_owned(),
        os("00ff"),
        os("deadbeef"),
    ]);
    assert_exit_0(&out, "put --hex 00ff deadbeef");

    let out = run_cli([
        os("get"),
        os("--hex"),
        os("--data-dir"),
        db.as_os_str().to_owned(),
        os("00ff"),
    ]);
    assert_exit_0(&out, "get --hex 00ff");
    assert_eq!(stdout_str(&out), "deadbeef\n");

    let out = run_cli([
        os("scan"),
        os("--hex"),
        os("--data-dir"),
        db.as_os_str().to_owned(),
        os("--all"),
    ]);
    assert_exit_0(&out, "scan --hex --all");
    assert_eq!(
        stdout_str(&out),
        format!("00ff=deadbeef\n6b={}\n", encode_hex(b"line1\nline2"))
    );
}

#[test]
fn t2_f11_07_flag_ordering_equals_syntax_and_default_dir() {
    let tmp = TempDir::new("t2-f11-07");
    let db = tmp.path().join("db");
    let db_str = db.to_str().expect("temp dir should be UTF-8");

    // Various supported orderings and `=` forms.
    let out = run_cli(["--data-dir", db_str, "put", "k1", "v1"]);
    assert_exit_0(&out, "global --data-dir before put");

    let out = run_cli(["put", "k2", "v2", "--data-dir", db_str]);
    assert_exit_0(&out, "trailing --data-dir after put");

    let out = run_cli(["put", &format!("--data-dir={db_str}"), "k3", "v3"]);
    assert_exit_0(&out, "--data-dir= form");

    let out = run_cli(["put", &format!("--path={db_str}"), "k4", "v4"]);
    assert_exit_0(&out, "--path= form");

    let out = run_cli(["--hex", "put", "--data-dir", db_str, "00ff", "cafe"]);
    assert_exit_0(&out, "global --hex before put");

    let out = run_cli(["--hex", "get", "--data-dir", db_str, "00ff"]);
    assert_exit_0(&out, "--hex get --data-dir");
    assert_eq!(stdout_str(&out), "cafe\n");

    for (k, v) in [("k1", "v1"), ("k2", "v2"), ("k3", "v3"), ("k4", "v4")] {
        let out = run_cli([&format!("--path={db_str}"), "get", k]);
        assert_exit_0(&out, &format!("verify {k}"));
        assert_eq!(stdout_str(&out), format!("{v}\n"));
    }

    // Empty / duplicate / mixed --data-dir and --path must exit 2.
    let bad_cases: Vec<Vec<String>> = vec![
        vec!["put".into(), "--data-dir=".into(), "k".into(), "v".into()],
        vec![
            "put".into(),
            "--data-dir".into(),
            "".into(),
            "k".into(),
            "v".into(),
        ],
        vec!["put".into(), "--path=".into(), "k".into(), "v".into()],
        vec![
            "put".into(),
            "--path".into(),
            "".into(),
            "k".into(),
            "v".into(),
        ],
        vec![
            "put".into(),
            "--data-dir".into(),
            db_str.into(),
            "--data-dir".into(),
            db_str.into(),
            "k".into(),
            "v".into(),
        ],
        vec![
            "put".into(),
            "--path".into(),
            db_str.into(),
            "--path".into(),
            db_str.into(),
            "k".into(),
            "v".into(),
        ],
        vec![
            "put".into(),
            "--data-dir".into(),
            db_str.into(),
            "--path".into(),
            db_str.into(),
            "k".into(),
            "v".into(),
        ],
    ];
    for args in bad_cases {
        let out = run_cli(&args);
        assert_exit_2(&out, &format!("bad flag case {args:?}"));
    }

    // Default `./strata-data` isolated strictly inside a fresh temp cwd.
    let cwd = TempDir::new("t2-f11-07-cwd");
    let out = run_cli_in(cwd.path(), ["put", "default_k", "default_v"]);
    assert_exit_0(&out, "default dir put");
    assert!(
        cwd.path().join("strata-data").is_dir(),
        "expected default strata-data dir inside temp cwd"
    );

    let out = run_cli_in(cwd.path(), ["get", "default_k"]);
    assert_exit_0(&out, "default dir get");
    assert_eq!(stdout_str(&out), "default_v\n");
}

#[test]
fn t2_f11_08_extra_args_bare_scan_equals_and_empty_non_hex() {
    let tmp = TempDir::new("t2-f11-08");
    let db = tmp.path().join("db");

    // Extra positional args and forbidden flags.
    let bad_cases: Vec<Vec<OsString>> = vec![
        vec![
            os("put"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            os("k"),
            os("v"),
            os("extra"),
        ],
        vec![
            os("get"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            os("k"),
            os("extra"),
        ],
        vec![
            os("delete"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            os("k"),
            os("extra"),
        ],
        vec![
            os("scan"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            os("a"),
            os("b"),
            os("extra"),
        ],
        vec![
            os("scan"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            os("--all"),
            os("a"),
            os("b"),
        ],
        vec![
            os("compact"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            os("extra"),
        ],
        vec![os("status"), os("extra")],
        vec![os("status"), os("--data-dir"), dir_arg(&db).to_owned()],
        vec![os("help"), os("extra")],
        vec![os("--version"), os("extra")],
        vec![os("-V"), os("--")],
        vec![os("--help"), os("--")],
    ];
    for args in bad_cases {
        let out = run_cli(&args);
        assert_exit_2(&out, &format!("extra arg case {args:?}"));
    }

    // Bare `scan` outputs all live keys.
    for (k, v) in [("a", "1"), ("b", "2")] {
        let out = run_cli([
            os("put"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            os(k),
            os(v),
        ]);
        assert_exit_0(&out, &format!("seed {k}"));
    }
    let out = run_cli([os("scan"), os("--data-dir"), dir_arg(&db).to_owned()]);
    assert_exit_0(&out, "bare scan");
    assert_eq!(stdout_str(&out), "a=1\nb=2\n");

    // Keys and values containing `=` are emitted verbatim without escaping.
    let out = run_cli([
        os("put"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("a=b"),
        os("c=d"),
    ]);
    assert_exit_0(&out, "put a=b c=d");
    let out = run_cli([
        os("scan"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("a=b"),
        os("a=c"),
    ]);
    assert_exit_0(&out, "scan a=b..a=c");
    assert_eq!(stdout_str(&out), "a=b=c=d\n");

    // Empty non-hex key/value semantics.
    let empty_db = tmp.path().join("empty-db");
    let out = run_cli([
        os("get"),
        os("--data-dir"),
        dir_arg(&empty_db).to_owned(),
        os(""),
    ]);
    assert_exit_0(&out, "get missing empty key");
    assert_eq!(stdout_str(&out), "(not found)\n");

    let out = run_cli([
        os("put"),
        os("--data-dir"),
        dir_arg(&empty_db).to_owned(),
        os(""),
        os("v"),
    ]);
    assert_exit_0(&out, "put empty key");
    let out = run_cli([
        os("get"),
        os("--data-dir"),
        dir_arg(&empty_db).to_owned(),
        os(""),
    ]);
    assert_exit_0(&out, "get empty key");
    assert_eq!(stdout_str(&out), "v\n");

    let out = run_cli([
        os("put"),
        os("--data-dir"),
        dir_arg(&empty_db).to_owned(),
        os("k"),
        os(""),
    ]);
    assert_exit_0(&out, "put empty value");
    let out = run_cli([
        os("get"),
        os("--data-dir"),
        dir_arg(&empty_db).to_owned(),
        os("k"),
    ]);
    assert_exit_0(&out, "get empty value");
    assert_eq!(
        stdout_str(&out),
        "\n",
        "present empty value must not print (not found)"
    );

    let out = run_cli([
        os("delete"),
        os("--data-dir"),
        dir_arg(&empty_db).to_owned(),
        os(""),
    ]);
    assert_exit_0(&out, "delete empty key");
    let out = run_cli([
        os("get"),
        os("--data-dir"),
        dir_arg(&empty_db).to_owned(),
        os(""),
    ]);
    assert_exit_0(&out, "get deleted empty key");
    assert_eq!(stdout_str(&out), "(not found)\n");
}

#[test]
fn t2_f11_09_dash_hex_and_non_utf8_argv() {
    let tmp = TempDir::new("t2-f11-09");
    let db = tmp.path().join("db");

    // Dash-prefixed keys/values require `--`.
    let out = run_cli([
        os("put"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("-k"),
        os("v"),
    ]);
    assert_exit_2(&out, "dash key without --");
    let out = run_cli([
        os("get"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("--v"),
    ]);
    assert_exit_2(&out, "double-dash key without --");

    let out = run_cli([
        os("put"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("--"),
        os("-k"),
        os("--v"),
    ]);
    assert_exit_0(&out, "put dash key/value with --");

    let out = run_cli([
        os("get"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("--"),
        os("-k"),
    ]);
    assert_exit_0(&out, "get dash key with --");
    assert_eq!(stdout_str(&out), "--v\n");

    let out = run_cli([
        os("delete"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("--"),
        os("-k"),
    ]);
    assert_exit_0(&out, "delete dash key with --");

    // Single dash `-` is accepted as positional without `--`.
    let out = run_cli([
        os("put"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("-"),
        os("-"),
    ]);
    assert_exit_0(&out, "put single dash");
    let out = run_cli([
        os("get"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("-"),
    ]);
    assert_exit_0(&out, "get single dash");
    assert_eq!(stdout_str(&out), "-\n");

    // Uppercase / mixed-case hex input round-trips as lowercase.
    let out = run_cli([
        os("put"),
        os("--hex"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("DeAdBeEf"),
        os("CaFeBaBe"),
    ]);
    assert_exit_0(&out, "put uppercase hex");
    let out = run_cli([
        os("get"),
        os("--hex"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("deadbeef"),
    ]);
    assert_exit_0(&out, "get lowercase hex");
    assert_eq!(stdout_str(&out), "cafebabe\n");
    let out = run_cli([
        os("get"),
        os("--hex"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("DEADBEEF"),
    ]);
    assert_exit_0(&out, "get uppercase hex");
    assert_eq!(stdout_str(&out), "cafebabe\n");

    // Odd-length / invalid hex on put, delete, scan.
    let bad_hex_cases: Vec<Vec<OsString>> = vec![
        vec![
            os("put"),
            os("--hex"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            os("a"),
            os("00"),
        ],
        vec![
            os("delete"),
            os("--hex"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            os("a"),
        ],
        vec![
            os("delete"),
            os("--hex"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            os("zz"),
        ],
        vec![
            os("delete"),
            os("--hex"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            os("0x01"),
        ],
        vec![
            os("scan"),
            os("--hex"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            os("a"),
            os("01"),
        ],
        vec![
            os("scan"),
            os("--hex"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            os("00"),
            os("zz"),
        ],
        vec![
            os("scan"),
            os("--hex"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            os("0x00"),
            os("0x01"),
        ],
    ];
    for args in bad_hex_cases {
        let out = run_cli(&args);
        assert_exit_2(&out, &format!("invalid hex case {args:?}"));
    }

    // Non-UTF-8 value displayed without --hex escapes invalid UTF-8 and control bytes
    // while keeping valid multibyte UTF-8 verbatim (0xDE 0xAD is U+07AD).
    let out = run_cli([
        os("put"),
        os("--hex"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("62696e"),
        os("ff8000c0afdead"),
    ]);
    assert_exit_0(&out, "put non-utf8 value");
    let out = run_cli([
        os("get"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("bin"),
    ]);
    assert_exit_0(&out, "get non-utf8 value without --hex");
    assert_eq!(stdout_str(&out), "\\xff\\x80\\x00\\xc0\\xaf\u{07ad}\n");

    let out = run_cli([
        os("put"),
        os("--hex"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("696e76"),
        os("fffe"),
    ]);
    assert_exit_0(&out, "put pure invalid utf8");
    let out = run_cli([
        os("get"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("inv"),
    ]);
    assert_exit_0(&out, "get pure invalid utf8 without --hex");
    assert_eq!(stdout_str(&out), "\\xff\\xfe\n");

    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;

        let raw_key = OsString::from_vec(b"k\xff\xfe".to_vec());
        let raw_val = OsString::from_vec(b"v\x80\x01".to_vec());
        let out = run_cli([
            os("put"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            raw_key.clone(),
            raw_val,
        ]);
        assert_exit_0(&out, "unix non-utf8 put");

        let out = run_cli([
            os("get"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            raw_key,
        ]);
        assert_exit_0(&out, "unix non-utf8 get");
        assert_eq!(stdout_str(&out), "v\\x80\\x01\n");

        let out = run_cli([
            os("get"),
            os("--hex"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            os("6bfffe"),
        ]);
        assert_exit_0(&out, "unix non-utf8 get --hex");
        assert_eq!(stdout_str(&out), "768001\n");

        // Non-UTF-8 command and flag must exit 2 without panicking.
        let out = run_cli([OsString::from_vec(b"cmd\xff".to_vec())]);
        assert_exit_2(&out, "unix non-utf8 command");
        let out = run_cli([OsString::from_vec(b"--bad\xff".to_vec())]);
        assert_exit_2(&out, "unix non-utf8 flag");

        // Non-UTF-8 --data-dir path must work cleanly.
        let mut raw_dir = tmp.path().as_os_str().to_owned();
        raw_dir.push(OsString::from_vec(b"/dir-\xff".to_vec()));
        let out = run_cli([
            os("put"),
            os("--data-dir"),
            raw_dir.clone(),
            os("ok"),
            os("yes"),
        ]);
        assert_exit_0(&out, "unix non-utf8 data-dir put");
        let out = run_cli([os("get"), os("--data-dir"), raw_dir, os("ok")]);
        assert_exit_0(&out, "unix non-utf8 data-dir get");
        assert_eq!(stdout_str(&out), "yes\n");
    }
}

// ============================================================================
// Tier 3: Cross-Feature Combinations
// ============================================================================

#[test]
fn t3_04_multi_process_cli_workflow() {
    let tmp = TempDir::new("t3-04");
    let db = tmp.path().join("db");

    // Subprocess wave 1: put 10 keys.
    for i in 0..10 {
        let out = run_cli([
            os("put"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            os(&format!("k{i:02}")),
            os(&format!("v{i:02}")),
        ]);
        assert_exit_0(&out, &format!("seed k{i:02}"));
    }

    // Subprocess wave 2: overwrite 3 and delete 2.
    for (k, v) in [("k01", "v01_new"), ("k05", "v05_new"), ("k09", "v09_new")] {
        let out = run_cli([
            os("put"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            os(k),
            os(v),
        ]);
        assert_exit_0(&out, &format!("overwrite {k}"));
    }
    for k in ["k02", "k07"] {
        let out = run_cli([
            os("delete"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            os(k),
        ]);
        assert_exit_0(&out, &format!("delete {k}"));
    }

    // Subprocess 3: scan --all.
    let expected_scan = concat!(
        "k00=v00\n",
        "k01=v01_new\n",
        "k03=v03\n",
        "k04=v04\n",
        "k05=v05_new\n",
        "k06=v06\n",
        "k08=v08\n",
        "k09=v09_new\n",
    );
    let out = run_cli([
        os("scan"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("--all"),
    ]);
    assert_exit_0(&out, "scan --all");
    assert_eq!(stdout_str(&out), expected_scan);

    // Subprocess 4: compact.
    let out = run_cli([os("compact"), os("--data-dir"), dir_arg(&db).to_owned()]);
    assert_exit_0(&out, "compact");
    assert_compact_summary(&stdout_str(&out), "t3_04 compact");

    // Subprocess 5: verify gets and status (without --data-dir).
    for (k, expected) in [
        ("k00", "v00\n"),
        ("k01", "v01_new\n"),
        ("k02", "(not found)\n"),
        ("k05", "v05_new\n"),
        ("k07", "(not found)\n"),
        ("k09", "v09_new\n"),
    ] {
        let out = run_cli([os("get"), os("--data-dir"), dir_arg(&db).to_owned(), os(k)]);
        assert_exit_0(&out, &format!("verify get {k}"));
        assert_eq!(stdout_str(&out), expected);
    }

    let out = run_cli(["status"]);
    assert_exit_0(&out, "status");
    let stdout = stdout_str(&out);
    assert!(stdout.contains("Phase: 1"), "{stdout}");
    assert!(
        stdout.contains("Storage contract self-check: OK"),
        "{stdout}"
    );
}

#[test]
fn t3_16_cli_error_on_corrupt_current_and_manifest() {
    let tmp = TempDir::new("t3-16");

    // Case A: corrupt CURRENT.
    let db_cur = tmp.path().join("db-corrupt-current");
    let out = run_cli([
        os("put"),
        os("--data-dir"),
        dir_arg(&db_cur).to_owned(),
        os("a"),
        os("1"),
    ]);
    assert_exit_0(&out, "seed db_cur");
    let out = run_cli([os("compact"), os("--data-dir"), dir_arg(&db_cur).to_owned()]);
    assert_exit_0(&out, "compact db_cur");

    let current_path = db_cur.join("CURRENT");
    fs::write(&current_path, b"BROKEN\n").expect("corrupt CURRENT");

    for args in [
        vec![
            os("get"),
            os("--data-dir"),
            dir_arg(&db_cur).to_owned(),
            os("a"),
        ],
        vec![
            os("put"),
            os("--data-dir"),
            dir_arg(&db_cur).to_owned(),
            os("b"),
            os("2"),
        ],
        vec![
            os("delete"),
            os("--data-dir"),
            dir_arg(&db_cur).to_owned(),
            os("a"),
        ],
        vec![
            os("scan"),
            os("--data-dir"),
            dir_arg(&db_cur).to_owned(),
            os("--all"),
        ],
        vec![os("compact"), os("--data-dir"), dir_arg(&db_cur).to_owned()],
    ] {
        let out = run_cli(&args);
        assert_exit_1(&out, &format!("corrupt CURRENT {args:?}"));
    }
    assert_eq!(
        fs::read(&current_path).expect("read CURRENT"),
        b"BROKEN\n",
        "CLI must not silently overwrite corrupt CURRENT"
    );

    // Case B: corrupt active MANIFEST-*.
    let db_man = tmp.path().join("db-corrupt-manifest");
    let out = run_cli([
        os("put"),
        os("--data-dir"),
        dir_arg(&db_man).to_owned(),
        os("a"),
        os("1"),
    ]);
    assert_exit_0(&out, "seed db_man");
    let out = run_cli([os("compact"), os("--data-dir"), dir_arg(&db_man).to_owned()]);
    assert_exit_0(&out, "compact db_man");

    let manifest_name = fs::read_to_string(db_man.join("CURRENT"))
        .expect("read CURRENT")
        .trim()
        .to_string();
    assert!(
        manifest_name.starts_with("MANIFEST-"),
        "expected MANIFEST-* in CURRENT, got {manifest_name:?}"
    );
    let manifest_path = db_man.join(&manifest_name);
    fs::write(&manifest_path, b"CORRUPT_MANIFEST_BYTES").expect("corrupt MANIFEST");

    for args in [
        vec![
            os("get"),
            os("--data-dir"),
            dir_arg(&db_man).to_owned(),
            os("a"),
        ],
        vec![
            os("put"),
            os("--data-dir"),
            dir_arg(&db_man).to_owned(),
            os("b"),
            os("2"),
        ],
        vec![
            os("delete"),
            os("--data-dir"),
            dir_arg(&db_man).to_owned(),
            os("a"),
        ],
        vec![
            os("scan"),
            os("--data-dir"),
            dir_arg(&db_man).to_owned(),
            os("--all"),
        ],
        vec![os("compact"), os("--data-dir"), dir_arg(&db_man).to_owned()],
    ] {
        let out = run_cli(&args);
        assert_exit_1(&out, &format!("corrupt MANIFEST {args:?}"));
    }
    assert_eq!(
        fs::read(&manifest_path).expect("read MANIFEST"),
        b"CORRUPT_MANIFEST_BYTES",
        "CLI must not silently overwrite corrupt MANIFEST"
    );
}

#[test]
fn t3_18_empty_value_and_binary_key_api_cli_interop() {
    let tmp = TempDir::new("t3-18");
    let db = tmp.path().join("db");
    let key = b"bin\x00\xff";
    let key_hex = encode_hex(key);
    assert_eq!(key_hex, "62696e00ff");

    // Step 1: API writes (bin\x00\xff, b"").
    {
        let engine = LsmEngine::open(&db).expect("api open");
        engine
            .put(key.to_vec(), Vec::new())
            .expect("api put empty value");
        engine.close().expect("api close");
    }

    // Step 2: CLI get --hex distinguishes empty value from missing key.
    let out = run_cli([
        os("get"),
        os("--hex"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os(&key_hex),
    ]);
    assert_exit_0(&out, "cli get empty value");
    assert_eq!(stdout_str(&out), "\n");

    // Step 3: CLI put --hex overwrites with deadbeef.
    let out = run_cli([
        os("put"),
        os("--hex"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os(&key_hex),
        os("deadbeef"),
    ]);
    assert_exit_0(&out, "cli put deadbeef");

    {
        let engine = LsmEngine::open(&db).expect("api reopen after cli put");
        assert_eq!(
            engine.get(key).expect("api get"),
            Some(vec![0xDE, 0xAD, 0xBE, 0xEF])
        );
        engine.close().expect("api close");
    }

    // Step 4: CLI delete --hex removes key.
    let out = run_cli([
        os("delete"),
        os("--hex"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os(&key_hex),
    ]);
    assert_exit_0(&out, "cli delete");

    let out = run_cli([
        os("get"),
        os("--hex"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os(&key_hex),
    ]);
    assert_exit_0(&out, "cli get after delete");
    assert_eq!(stdout_str(&out), "(not found)\n");

    {
        let engine = LsmEngine::open(&db).expect("api reopen after cli delete");
        assert_eq!(engine.get(key).expect("api get after delete"), None);
        engine.close().expect("api close");
    }

    // Step 5: CLI put --hex re-inserts empty value.
    let out = run_cli([
        os("put"),
        os("--hex"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os(&key_hex),
        os(""),
    ]);
    assert_exit_0(&out, "cli re-insert empty value");

    // Step 6: CLI compact.
    let out = run_cli([os("compact"), os("--data-dir"), dir_arg(&db).to_owned()]);
    assert_exit_0(&out, "cli compact");
    assert_compact_summary(&stdout_str(&out), "t3_18 compact");

    // Step 7: API confirms empty value survived compaction.
    {
        let engine = LsmEngine::open(&db).expect("api reopen after compact");
        assert_eq!(engine.get(key).expect("api final get"), Some(Vec::new()));
        assert_eq!(
            engine.scan_all().expect("api scan_all"),
            vec![(key.to_vec(), Vec::new())]
        );
        engine.close().expect("api close");
    }

    // Step 8: CLI scan --hex --all confirms exact representation.
    let out = run_cli([
        os("scan"),
        os("--hex"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("--all"),
    ]);
    assert_exit_0(&out, "cli scan --hex --all");
    assert_eq!(stdout_str(&out), format!("{key_hex}=\n"));
}

#[test]
fn t3_19_cli_recovery_torn_wal_and_orphans() {
    let tmp = TempDir::new("t3-19");

    // Verify `get` recovers WAL-only record, truncates torn tail, and deletes orphans.
    let db_get = tmp.path().join("db-get");
    let (wal_get, len_get) = seed_wal_only_with_torn_tail_and_orphans(&db_get);
    let out = run_cli([
        os("get"),
        os("--data-dir"),
        dir_arg(&db_get).to_owned(),
        os("wal_k1"),
    ]);
    assert_exit_0(&out, "recovery via get");
    assert_eq!(stdout_str(&out), "wal_v1\n");
    assert_orphans_cleaned_and_wal_truncated(&db_get, &wal_get, len_get, "get");

    // Verify `scan --all` recovers both WAL-only records and cleans up.
    let db_scan = tmp.path().join("db-scan");
    let (wal_scan, len_scan) = seed_wal_only_with_torn_tail_and_orphans(&db_scan);
    let out = run_cli([
        os("scan"),
        os("--data-dir"),
        dir_arg(&db_scan).to_owned(),
        os("--all"),
    ]);
    assert_exit_0(&out, "recovery via scan --all");
    assert_eq!(stdout_str(&out), "wal_k1=wal_v1\nwal_k2=wal_v2\n");
    assert_orphans_cleaned_and_wal_truncated(&db_scan, &wal_scan, len_scan, "scan --all");

    // Verify `put` recovers, cleans up, and appends new write cleanly (not behind garbage).
    let db_put = tmp.path().join("db-put");
    let (wal_put, len_put) = seed_wal_only_with_torn_tail_and_orphans(&db_put);
    let out = run_cli([
        os("put"),
        os("--data-dir"),
        dir_arg(&db_put).to_owned(),
        os("wal_k3"),
        os("wal_v3"),
    ]);
    assert_exit_0(&out, "recovery via put");
    assert_orphans_cleaned_and_wal_truncated(&db_put, &wal_put, len_put, "put");
    let total_wal_bytes: u64 = find_files_with_ext(&db_put, "wal")
        .iter()
        .map(|p| fs::metadata(p).expect("stat wal").len())
        .sum();
    assert!(
        total_wal_bytes > len_put,
        "new WAL write should persist beyond truncated WAL prefix ({total_wal_bytes} <= {len_put})"
    );
    let out = run_cli([
        os("scan"),
        os("--data-dir"),
        dir_arg(&db_put).to_owned(),
        os("--all"),
    ]);
    assert_exit_0(&out, "verify scan after recovery put");
    assert_eq!(
        stdout_str(&out),
        "wal_k1=wal_v1\nwal_k2=wal_v2\nwal_k3=wal_v3\n"
    );

    // Verify `compact` recovers, cleans up, and persists all records.
    let db_compact = tmp.path().join("db-compact");
    let (wal_cmp, len_cmp) = seed_wal_only_with_torn_tail_and_orphans(&db_compact);
    let out = run_cli([
        os("compact"),
        os("--data-dir"),
        dir_arg(&db_compact).to_owned(),
    ]);
    assert_exit_0(&out, "recovery via compact");
    assert_compact_summary(&stdout_str(&out), "t3_19 compact");
    assert!(!db_compact.join("999999.sst.tmp").exists());
    assert!(!db_compact.join("CURRENT.tmp").exists());
    if wal_cmp.exists() {
        assert_eq!(
            fs::metadata(&wal_cmp).expect("stat wal_cmp").len(),
            len_cmp,
            "expected torn 3-byte WAL tail to be truncated on compact"
        );
    }
    let out = run_cli([
        os("scan"),
        os("--data-dir"),
        dir_arg(&db_compact).to_owned(),
        os("--all"),
    ]);
    assert_exit_0(&out, "verify scan after recovery compact");
    assert_eq!(stdout_str(&out), "wal_k1=wal_v1\nwal_k2=wal_v2\n");
}

// ============================================================================
// Tier 4: Real-World Application Scenario
// ============================================================================

#[test]
fn t4_05_scripted_cli_kv_workflow() {
    let tmp = TempDir::new("t4-05");
    let db = tmp.path().join("app-db");

    // 1. status (no --data-dir).
    let out = run_cli(["status"]);
    assert_exit_0(&out, "status");
    let status_out = stdout_str(&out);
    assert!(status_out.contains("Phase: 1"), "{status_out}");
    assert!(
        status_out.contains("Storage contract self-check: OK"),
        "{status_out}"
    );

    // 2. put ASCII, empty value, and --hex binary.
    for (k, v) in [
        ("alpha", "100"),
        ("beta", "200"),
        ("gamma", "300"),
        ("delta", "400"),
        ("empty", ""),
    ] {
        let out = run_cli([
            os("put"),
            os("--data-dir"),
            dir_arg(&db).to_owned(),
            os(k),
            os(v),
        ]);
        assert_exit_0(&out, &format!("put {k}"));
    }
    let out = run_cli([
        os("put"),
        os("--hex"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("0001ff"),
        os("deadbeef"),
    ]);
    assert_exit_0(&out, "put --hex binary");

    // 3. get found & missing.
    for (k, expected) in [
        ("alpha", "100\n"),
        ("empty", "\n"),
        ("missing", "(not found)\n"),
    ] {
        let out = run_cli([os("get"), os("--data-dir"), dir_arg(&db).to_owned(), os(k)]);
        assert_exit_0(&out, &format!("get {k}"));
        assert_eq!(stdout_str(&out), expected);
    }
    let out = run_cli([
        os("get"),
        os("--hex"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("0001ff"),
    ]);
    assert_exit_0(&out, "get --hex 0001ff");
    assert_eq!(stdout_str(&out), "deadbeef\n");

    // 4. delete beta and confirm missing.
    let out = run_cli([
        os("delete"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("beta"),
    ]);
    assert_exit_0(&out, "delete beta");
    let out = run_cli([
        os("get"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("beta"),
    ]);
    assert_exit_0(&out, "get deleted beta");
    assert_eq!(stdout_str(&out), "(not found)\n");

    // 5. scan half-open [alpha, gamma), scan --all, bare scan, scan --hex --all.
    let out = run_cli([
        os("scan"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("alpha"),
        os("gamma"),
    ]);
    assert_exit_0(&out, "scan alpha gamma");
    assert_eq!(stdout_str(&out), "alpha=100\ndelta=400\nempty=\n");

    let expected_hex_all = format!(
        "0001ff=deadbeef\n{}={}\n{}={}\n{}=\n{}={}\n",
        encode_hex(b"alpha"),
        encode_hex(b"100"),
        encode_hex(b"delta"),
        encode_hex(b"400"),
        encode_hex(b"empty"),
        encode_hex(b"gamma"),
        encode_hex(b"300"),
    );
    let out = run_cli([
        os("scan"),
        os("--hex"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("--all"),
    ]);
    assert_exit_0(&out, "scan --hex --all");
    assert_eq!(stdout_str(&out), expected_hex_all);

    let out_all = run_cli([
        os("scan"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("--all"),
    ]);
    assert_exit_0(&out_all, "scan --all");
    let out_bare = run_cli([os("scan"), os("--data-dir"), dir_arg(&db).to_owned()]);
    assert_exit_0(&out_bare, "bare scan");
    let all_stdout = stdout_str(&out_all);
    assert_eq!(all_stdout, stdout_str(&out_bare));
    let lines: Vec<&str> = all_stdout.lines().collect();
    assert_eq!(lines.len(), 5, "expected 5 live entries: {lines:?}");
    assert_eq!(
        &lines[1..],
        ["alpha=100", "delta=400", "empty=", "gamma=300"]
    );

    // 6. compact.
    let out = run_cli([os("compact"), os("--data-dir"), dir_arg(&db).to_owned()]);
    assert_exit_0(&out, "compact");
    assert_compact_summary(&stdout_str(&out), "t4_05 compact");

    // 7. Reopen verification via fresh subprocesses.
    let out = run_cli([
        os("scan"),
        os("--hex"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("--all"),
    ]);
    assert_exit_0(&out, "reopen scan --hex --all");
    assert_eq!(stdout_str(&out), expected_hex_all);

    let out = run_cli([
        os("get"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("beta"),
    ]);
    assert_exit_0(&out, "reopen get beta");
    assert_eq!(stdout_str(&out), "(not found)\n");

    // 8. Error paths.
    let out = run_cli(["bogus"]);
    assert_exit_2(&out, "workflow unknown command");

    let out = run_cli([
        os("put"),
        os("--hex"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("xyz"),
        os("00"),
    ]);
    assert_exit_2(&out, "workflow invalid hex");

    // Corrupt a separate DB dir and verify exit 1.
    let bad_db = tmp.path().join("corrupt-db");
    let out = run_cli([
        os("put"),
        os("--data-dir"),
        dir_arg(&bad_db).to_owned(),
        os("x"),
        os("y"),
    ]);
    assert_exit_0(&out, "seed corrupt-db");
    fs::write(bad_db.join("CURRENT"), b"INVALID_CURRENT\n").expect("corrupt CURRENT");
    let out = run_cli([
        os("get"),
        os("--data-dir"),
        dir_arg(&bad_db).to_owned(),
        os("x"),
    ]);
    assert_exit_1(&out, "workflow corrupt db get");

    // Original healthy DB remains untouched after error paths.
    let out = run_cli([
        os("scan"),
        os("--hex"),
        os("--data-dir"),
        dir_arg(&db).to_owned(),
        os("--all"),
    ]);
    assert_exit_0(&out, "healthy db after error paths");
    assert_eq!(stdout_str(&out), expected_hex_all);
}
