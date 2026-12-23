#![allow(dead_code)]
#![forbid(unsafe_code)]

//! Shared zero-dependency, pure-`std`, opaque-box E2E test harness for
//! `crates/strata-storage/tests/e2e_*.rs`.
//!
//! All wire-format constants and fault-injection helpers follow
//! `docs/adr/0002-lsm-sstable-block-format.md` §§1.1–1.7 verbatim.
//! Zero internal `strata_storage` modules are imported.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use strata_common::{Clock, KvPair, ManualClock, StorageEngine};
use strata_storage::{LsmEngine, LsmOptions};

// ---------------------------------------------------------------------------
// ADR 0002 §1.1 & §1.3–§1.6 Exact Wire-Format Constants
// ---------------------------------------------------------------------------

pub const CRC32C_POLY: u32 = 0x82F6_3B78;
pub const COMPRESSION_NONE: u8 = 0;

pub const KEY_KIND_DELETE: u8 = 0;
pub const KEY_KIND_PUT: u8 = 1;

pub const SST_FORMAT_VERSION: u32 = 1;
pub const SST_MAGIC: u64 = 0x5453_5354_4152_5453;
pub const SST_FOOTER_SIZE: usize = 48;
pub const SST_BLOCK_TRAILER_SIZE: usize = 5;

pub const MANIFEST_FORMAT_VERSION: u32 = 1;
pub const MANIFEST_MAGIC: u64 = 0x464D_4154_4152_5453;
pub const MANIFEST_HEADER_SIZE: usize = 12;
pub const MANIFEST_FOOTER_MAGIC: u64 = 0x4546_4D54_4152_5453;
pub const MANIFEST_FOOTER_SIZE: usize = 20;

pub const MAX_CURRENT_FILE_BYTES: usize = 64;
pub const BLOOM_FORMAT_VERSION: u8 = 1;
pub const BLOOM_HEADER_SIZE: usize = 6;
pub const INTERNAL_KEY_OVERHEAD: usize = 13;

pub const MAX_USER_KEY_LEN: usize = 16 * 1024 * 1024;
pub const MAX_VALUE_LEN: usize = 48 * 1024 * 1024;
pub const MAX_WAL_RECORD_SIZE: usize = 64 * 1024 * 1024 + 17;
pub const MAX_MANIFEST_RECORD_SIZE: usize = 33 * 1024 * 1024;
pub const BLOOM_MAX_BYTES: usize = 64 * 1024 * 1024;

pub const TAG_ADD_FILE: u8 = 1;
pub const TAG_REMOVE_FILE: u8 = 2;
pub const TAG_SET_NEXT_FILE_ID: u8 = 3;
pub const TAG_SET_NEXT_SEQ: u8 = 4;
pub const TAG_SET_MIN_WAL_ID: u8 = 5;

// ---------------------------------------------------------------------------
// RAII TempDir & Permission Guards
// ---------------------------------------------------------------------------

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// RAII temporary directory placed under `std::env::temp_dir()`.
///
/// Uses `fs::create_dir` (not `create_dir_all`) inside a retry loop on
/// `ErrorKind::AlreadyExists` to avoid PID-reuse collisions.
/// Set `STRATADB_E2E_KEEP_TMP=1` to preserve the directory when a test panics.
#[derive(Debug)]
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        loop {
            let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("stratadb-e2e-{pid}-{seq}-{tag}"));
            match fs::create_dir(&candidate) {
                Ok(()) => return Self { path: candidate },
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("failed to create temp dir {}: {err}", candidate.display()),
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let keep_on_panic = std::env::var("STRATADB_E2E_KEEP_TMP").as_deref() == Ok("1");
        if keep_on_panic && std::thread::panicking() {
            eprintln!(
                "STRATADB_E2E_KEEP_TMP=1: preserving temp dir {}",
                self.path.display()
            );
            return;
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// RAII Unix permission guard so panics inside `chmod 0o555` tests still let
/// `TempDir::drop` remove the directory. Construct *after* `TempDir` so it
/// drops *before* `TempDir`.
#[cfg(unix)]
#[derive(Debug)]
pub struct RestorePermsGuard {
    path: PathBuf,
    mode: u32,
}

#[cfg(unix)]
impl RestorePermsGuard {
    pub fn new(path: impl Into<PathBuf>, mode: u32) -> Self {
        Self {
            path: path.into(),
            mode,
        }
    }

    pub fn with_default(path: impl Into<PathBuf>) -> Self {
        Self::new(path, 0o755)
    }

    pub fn capture(path: impl Into<PathBuf>) -> io::Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        let path = path.into();
        let mode = fs::metadata(&path)?.permissions().mode();
        Ok(Self { path, mode })
    }
}

#[cfg(unix)]
impl Drop for RestorePermsGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
    }
}

/// Pure-`std` check for effective UID 0 on Linux by parsing `/proc/self/status`.
#[cfg(target_os = "linux")]
pub fn is_running_as_root() -> bool {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return false;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            // Fields are: real effective saved fs
            return rest
                .split_whitespace()
                .nth(1)
                .and_then(|euid| euid.parse::<u32>().ok())
                == Some(0);
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Deterministic PRNG & Payloads
// ---------------------------------------------------------------------------

/// Deterministic 64-bit SplitMix64 PRNG (never uses `SystemTime` or `RandomState`).
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn gen_range_usize(&mut self, upper_exclusive: usize) -> usize {
        assert!(upper_exclusive > 0, "upper_exclusive must be > 0");
        (self.next_u64() % (upper_exclusive as u64)) as usize
    }

    pub fn gen_bool(&mut self, numerator: u64, denominator: u64) -> bool {
        assert!(denominator > 0, "denominator must be > 0");
        (self.next_u64() % denominator) < numerator
    }

    pub fn gen_bytes(&mut self, min_len: usize, max_len: usize) -> Vec<u8> {
        assert!(min_len <= max_len, "min_len must be <= max_len");
        let len = if min_len == max_len {
            min_len
        } else {
            min_len + self.gen_range_usize(max_len - min_len + 1)
        };
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let chunk = self.next_u64().to_le_bytes();
            let take = (len - out.len()).min(chunk.len());
            out.extend_from_slice(&chunk[..take]);
        }
        out
    }
}

/// Deterministic payload covering the full `0x00..=0xFF` byte spectrum.
///
/// Each 256-byte window is a bijection over `0x00..=0xFF` shifted by a
/// window-dependent salt so both UTF-8/NUL truncation and block swaps are caught.
pub fn payload(seed: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let block = (i / 256) as u64;
        let salt = (seed.wrapping_add(block.wrapping_mul(0x9E37_79B9_7F4A_7C15)) >> 8) as u8
            ^ (seed as u8);
        let b = ((i as u8).wrapping_mul(17)).wrapping_add(salt);
        out.push(b);
    }
    out
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err(format!("hex string has odd length: {}", s.len()));
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = decode_nibble(bytes[i])
            .ok_or_else(|| format!("invalid hex byte at index {i}: {}", bytes[i]))?;
        let lo = decode_nibble(bytes[i + 1])
            .ok_or_else(|| format!("invalid hex byte at index {}: {}", i + 1, bytes[i + 1]))?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn decode_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Pure-std Castagnoli CRC32C (0x82F6_3B78, reflected)
// ---------------------------------------------------------------------------

const fn make_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static CRC32C_TABLE: [u32; 256] = make_crc32c_table();

pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

pub fn self_check_crc32c() {
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
}

// ---------------------------------------------------------------------------
// Standard Fast E2E Options
// ---------------------------------------------------------------------------

pub fn fast_opts(clock: Arc<dyn Clock>, seed: u64) -> LsmOptions {
    LsmOptions {
        memtable_size_bytes: 16 * 1024,
        max_immutable_memtables: 4,
        block_size_bytes: 1024,
        block_cache_bytes: 1024 * 1024,
        bloom_bits_per_key: 10,
        l0_compaction_trigger: 2,
        max_levels: 7,
        l1_max_bytes: 64 * 1024,
        level_size_multiplier: 10,
        sync_on_write: false,
        enable_background_compaction: false,
        clock,
        rng_seed: seed,
    }
}

pub fn manual_clock_opts(start: u64, seed: u64) -> LsmOptions {
    fast_opts(Arc::new(ManualClock::new(start)), seed)
}

// ---------------------------------------------------------------------------
// Open File Descriptor Inspection (Linux)
// ---------------------------------------------------------------------------

/// Counts open FDs in `/proc/self/fd` whose resolved target lies strictly under
/// the canonicalized `dir` (component-wise `Path::starts_with`).
///
/// Must be called strictly before `TempDir::drop`.
#[cfg(target_os = "linux")]
pub fn count_open_fds_under(dir: &Path) -> usize {
    let canon_dir = dir
        .canonicalize()
        .unwrap_or_else(|e| panic!("failed to canonicalize {}: {e}", dir.display()));
    let entries = match fs::read_dir("/proc/self/fd") {
        Ok(rd) => rd,
        Err(e) => panic!("failed to read /proc/self/fd: {e}"),
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        if fs::read_link(entry.path()).is_ok_and(|target| target.starts_with(&canon_dir)) {
            count += 1;
        }
    }
    count
}

#[cfg(target_os = "linux")]
pub fn count_open_fds() -> usize {
    fs::read_dir("/proc/self/fd")
        .expect("failed to read /proc/self/fd")
        .count()
}

pub fn global_fd_check_enabled() -> bool {
    std::env::var("STRATADB_E2E_GLOBAL_FD").as_deref() == Ok("1")
}

// ---------------------------------------------------------------------------
// Filesystem & File Mutation Helpers
// ---------------------------------------------------------------------------

pub fn find_files_with_ext(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some(ext) {
            out.push(path);
        }
    }
    out.sort();
    out
}

pub fn find_files_with_prefix(dir: &Path, prefix: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_string_lossy().starts_with(prefix) {
            out.push(entry.path());
        }
    }
    out.sort();
    out
}

pub fn total_dir_bytes(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        } else if meta.is_dir() {
            total = total.saturating_add(total_dir_bytes(&entry.path()));
        }
    }
    total
}

pub fn total_ext_bytes(dir: &Path, ext: &str) -> u64 {
    find_files_with_ext(dir, ext)
        .into_iter()
        .filter_map(|p| fs::metadata(p).ok().map(|m| m.len()))
        .sum()
}

pub fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let dst_path = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path)?;
        } else if file_type.is_file() {
            fs::copy(entry.path(), dst_path)?;
        }
    }
    Ok(())
}

pub fn flip_byte(path: &Path, offset: usize, mask: u8) {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap_or_else(|e| panic!("flip_byte open {}: {e}", path.display()));
    let len = f
        .metadata()
        .unwrap_or_else(|e| panic!("flip_byte metadata {}: {e}", path.display()))
        .len();
    assert!(
        (offset as u64) < len,
        "flip_byte offset {offset} out of bounds for {} (len {len})",
        path.display()
    );
    f.seek(SeekFrom::Start(offset as u64)).unwrap();
    let mut byte = [0u8; 1];
    f.read_exact(&mut byte).unwrap();
    byte[0] ^= mask;
    f.seek(SeekFrom::Start(offset as u64)).unwrap();
    f.write_all(&byte).unwrap();
    f.sync_all().unwrap();
}

pub fn truncate_file(path: &Path, new_len: u64) {
    let f = OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap_or_else(|e| panic!("truncate_file open {}: {e}", path.display()));
    f.set_len(new_len)
        .unwrap_or_else(|e| panic!("truncate_file set_len {}: {e}", path.display()));
    f.sync_all().unwrap();
}

pub fn patch_bytes(path: &Path, offset: usize, bytes: &[u8]) {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap_or_else(|e| panic!("patch_bytes open {}: {e}", path.display()));
    let len = f
        .metadata()
        .unwrap_or_else(|e| panic!("patch_bytes metadata {}: {e}", path.display()))
        .len();
    let end = (offset as u64)
        .checked_add(bytes.len() as u64)
        .expect("patch_bytes offset overflow");
    assert!(
        end <= len,
        "patch_bytes [{offset}..{end}) out of bounds for {} (len {len})",
        path.display()
    );
    f.seek(SeekFrom::Start(offset as u64)).unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
}

pub fn patch_u32_le(path: &Path, offset: usize, val: u32) {
    patch_bytes(path, offset, &val.to_le_bytes());
}

pub fn patch_u64_le(path: &Path, offset: usize, val: u64) {
    patch_bytes(path, offset, &val.to_le_bytes());
}

pub fn append_bytes(path: &Path, bytes: &[u8]) {
    let mut f = OpenOptions::new()
        .append(true)
        .open(path)
        .unwrap_or_else(|e| panic!("append_bytes open {}: {e}", path.display()));
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
}

// ---------------------------------------------------------------------------
// ADR 0002 Wire-Format Fault-Injection Helpers
// ---------------------------------------------------------------------------

pub fn encode_wal_record_raw(
    kind: u8,
    seq: u64,
    key_len: u32,
    key: &[u8],
    val_len: u32,
    val: &[u8],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(17 + key.len() + val.len());
    payload.push(kind);
    payload.extend_from_slice(&seq.to_le_bytes());
    payload.extend_from_slice(&key_len.to_le_bytes());
    payload.extend_from_slice(key);
    payload.extend_from_slice(&val_len.to_le_bytes());
    payload.extend_from_slice(val);

    let payload_len = payload.len() as u32;
    let crc = crc32c(&payload);

    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

pub fn encode_wal_record(kind: u8, seq: u64, key: &[u8], val: &[u8]) -> Vec<u8> {
    let key_len = u32::try_from(key.len()).expect("key length exceeds u32");
    let val_len = u32::try_from(val.len()).expect("value length exceeds u32");
    encode_wal_record_raw(kind, seq, key_len, key, val_len, val)
}

/// Scans a WAL byte slice and returns `(record_offset, payload_len)` for each
/// framed record whose header and payload fit within `bytes`.
pub fn parse_wal_record_offsets(bytes: &[u8]) -> Vec<(usize, u32)> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset.saturating_add(8) <= bytes.len() {
        let payload_len = u32::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]);
        let total = match (offset + 8).checked_add(payload_len as usize) {
            Some(end) if end <= bytes.len() => end,
            _ => break,
        };
        out.push((offset, payload_len));
        offset = total;
    }
    out
}

pub fn read_current_manifest_id(dir: &Path) -> u64 {
    let raw = fs::read_to_string(dir.join("CURRENT")).expect("failed to read CURRENT");
    let trimmed = raw.strip_suffix('\n').unwrap_or(&raw);
    let digits = trimmed
        .strip_prefix("MANIFEST-")
        .unwrap_or_else(|| panic!("CURRENT has invalid format: {trimmed:?}"));
    digits
        .parse::<u64>()
        .unwrap_or_else(|e| panic!("CURRENT has invalid manifest id {digits:?}: {e}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestRecord {
    pub tag: u8,
    pub body: Vec<u8>,
}

pub fn parse_manifest(bytes: &[u8]) -> (u64, u32, Vec<ManifestRecord>) {
    assert!(
        bytes.len() >= MANIFEST_HEADER_SIZE + MANIFEST_FOOTER_SIZE,
        "manifest too short: {} bytes",
        bytes.len()
    );
    let magic = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    let version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    assert_eq!(magic, MANIFEST_MAGIC, "unexpected manifest header magic");
    assert_eq!(
        version, MANIFEST_FORMAT_VERSION,
        "unexpected manifest header version"
    );

    let footer_start = bytes.len() - MANIFEST_FOOTER_SIZE;
    let footer_magic = u64::from_le_bytes(
        bytes[footer_start + 8..footer_start + 16]
            .try_into()
            .unwrap(),
    );
    assert_eq!(
        footer_magic, MANIFEST_FOOTER_MAGIC,
        "unexpected manifest footer magic"
    );

    let mut records = Vec::new();
    let mut offset = MANIFEST_HEADER_SIZE;
    while offset < footer_start {
        assert!(
            offset + 8 <= footer_start,
            "truncated manifest record header at offset {offset}"
        );
        let payload_len =
            u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        assert!(payload_len >= 1, "manifest record payload_len must be >= 1");
        let rec_end = offset + 8 + payload_len;
        assert!(
            rec_end <= footer_start,
            "manifest record at offset {offset} extends past footer ({rec_end} > {footer_start})"
        );
        let tag = bytes[offset + 8];
        let body = bytes[offset + 9..rec_end].to_vec();
        records.push(ManifestRecord { tag, body });
        offset = rec_end;
    }
    assert_eq!(offset, footer_start, "manifest record framing misalignment");
    (magic, version, records)
}

pub fn encode_manifest_with_footer(
    magic: u64,
    version: u32,
    records: &[ManifestRecord],
    footer_record_count: u64,
    footer_magic: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(MANIFEST_HEADER_SIZE + MANIFEST_FOOTER_SIZE);
    out.extend_from_slice(&magic.to_le_bytes());
    out.extend_from_slice(&version.to_le_bytes());

    for rec in records {
        let mut payload = Vec::with_capacity(1 + rec.body.len());
        payload.push(rec.tag);
        payload.extend_from_slice(&rec.body);
        let payload_len = u32::try_from(payload.len()).expect("manifest record too large");
        let crc = crc32c(&payload);
        out.extend_from_slice(&payload_len.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&payload);
    }

    out.extend_from_slice(&footer_record_count.to_le_bytes());
    out.extend_from_slice(&footer_magic.to_le_bytes());
    let snapshot_crc = crc32c(&out);
    out.extend_from_slice(&snapshot_crc.to_le_bytes());
    out
}

pub fn encode_manifest(magic: u64, version: u32, records: &[ManifestRecord]) -> Vec<u8> {
    encode_manifest_with_footer(
        magic,
        version,
        records,
        records.len() as u64,
        MANIFEST_FOOTER_MAGIC,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestSnapshotInfo {
    pub next_file_id: u64,
    pub next_seq: u64,
    pub min_wal_id: u64,
    pub max_sst_seq: Option<u64>,
    pub live_sst_ids: Vec<(u32, u64)>,
}

pub fn read_manifest_snapshot_info(dir: &Path) -> ManifestSnapshotInfo {
    let id = read_current_manifest_id(dir);
    let path = dir.join(format!("MANIFEST-{id:06}"));
    let bytes = fs::read(&path)
        .unwrap_or_else(|e| panic!("failed to read manifest {}: {e}", path.display()));
    let (_magic, _version, records) = parse_manifest(&bytes);

    let mut next_file_id = None;
    let mut next_seq = None;
    let mut min_wal_id = None;
    let mut max_sst_seq: Option<u64> = None;
    let mut live_sst_ids: Vec<(u32, u64)> = Vec::new();

    for rec in records {
        let body = &rec.body;
        match rec.tag {
            TAG_SET_NEXT_FILE_ID => {
                assert_eq!(body.len(), 8, "SetNextFileId body must be 8 bytes");
                next_file_id = Some(u64::from_le_bytes(body[0..8].try_into().unwrap()));
            }
            TAG_SET_NEXT_SEQ => {
                assert_eq!(body.len(), 8, "SetNextSeq body must be 8 bytes");
                next_seq = Some(u64::from_le_bytes(body[0..8].try_into().unwrap()));
            }
            TAG_SET_MIN_WAL_ID => {
                assert_eq!(body.len(), 8, "SetMinWalId body must be 8 bytes");
                min_wal_id = Some(u64::from_le_bytes(body[0..8].try_into().unwrap()));
            }
            TAG_ADD_FILE => {
                assert!(body.len() >= 24 + 24, "AddFile body too short");
                let level = u32::from_le_bytes(body[0..4].try_into().unwrap());
                let file_id = u64::from_le_bytes(body[4..12].try_into().unwrap());
                // Skip file_size (12..20)
                let min_key_len = u32::from_le_bytes(body[20..24].try_into().unwrap()) as usize;
                let p = 24 + min_key_len;
                let max_key_len = u32::from_le_bytes(body[p..p + 4].try_into().unwrap()) as usize;
                let q = p + 4 + max_key_len;
                // min_seq = q..q+8, max_seq = q+8..q+16, entry_count = q+16..q+24
                let file_max_seq = u64::from_le_bytes(body[q + 8..q + 16].try_into().unwrap());
                max_sst_seq = Some(max_sst_seq.map_or(file_max_seq, |cur| cur.max(file_max_seq)));
                live_sst_ids.push((level, file_id));
            }
            TAG_REMOVE_FILE => {
                assert_eq!(body.len(), 12, "RemoveFile body must be 12 bytes");
                let level = u32::from_le_bytes(body[0..4].try_into().unwrap());
                let file_id = u64::from_le_bytes(body[4..12].try_into().unwrap());
                live_sst_ids.retain(|&entry| entry != (level, file_id));
            }
            other => panic!("unexpected manifest record tag: {other}"),
        }
    }

    ManifestSnapshotInfo {
        next_file_id: next_file_id.expect("manifest missing SetNextFileId"),
        next_seq: next_seq.expect("manifest missing SetNextSeq"),
        min_wal_id: min_wal_id.expect("manifest missing SetMinWalId"),
        max_sst_seq,
        live_sst_ids,
    }
}

pub fn recompute_sst_footer_crc(footer: &mut [u8; SST_FOOTER_SIZE]) {
    let crc = crc32c(&footer[..44]);
    footer[44..48].copy_from_slice(&crc.to_le_bytes());
}

pub fn recompute_block_trailer_crc(block: &mut [u8]) {
    let len = block.len();
    assert!(
        len >= SST_BLOCK_TRAILER_SIZE,
        "block too short for trailer: {len}"
    );
    let crc = crc32c(&block[..len - 4]);
    block[len - 4..len].copy_from_slice(&crc.to_le_bytes());
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SstFooterInfo {
    pub index_offset: u64,
    pub index_size: u64,
    pub filter_offset: u64,
    pub filter_size: u64,
    pub version: u32,
    pub magic: u64,
    pub crc: u32,
}

pub fn read_sst_footer(bytes: &[u8]) -> SstFooterInfo {
    assert!(
        bytes.len() >= SST_FOOTER_SIZE,
        "SSTable too short for footer: {} bytes",
        bytes.len()
    );
    let f = &bytes[bytes.len() - SST_FOOTER_SIZE..];
    SstFooterInfo {
        index_offset: u64::from_le_bytes(f[0..8].try_into().unwrap()),
        index_size: u64::from_le_bytes(f[8..16].try_into().unwrap()),
        filter_offset: u64::from_le_bytes(f[16..24].try_into().unwrap()),
        filter_size: u64::from_le_bytes(f[24..32].try_into().unwrap()),
        version: u32::from_le_bytes(f[32..36].try_into().unwrap()),
        magic: u64::from_le_bytes(f[36..44].try_into().unwrap()),
        crc: u32::from_le_bytes(f[44..48].try_into().unwrap()),
    }
}

pub fn write_sst_footer(bytes: &mut [u8], info: &SstFooterInfo) {
    assert!(
        bytes.len() >= SST_FOOTER_SIZE,
        "SSTable buffer too short for footer: {} bytes",
        bytes.len()
    );
    let start = bytes.len() - SST_FOOTER_SIZE;
    let f = &mut bytes[start..];
    f[0..8].copy_from_slice(&info.index_offset.to_le_bytes());
    f[8..16].copy_from_slice(&info.index_size.to_le_bytes());
    f[16..24].copy_from_slice(&info.filter_offset.to_le_bytes());
    f[24..32].copy_from_slice(&info.filter_size.to_le_bytes());
    f[32..36].copy_from_slice(&info.version.to_le_bytes());
    f[36..44].copy_from_slice(&info.magic.to_le_bytes());
    f[44..48].copy_from_slice(&info.crc.to_le_bytes());
}

/// Parses `(data_block_offset, data_block_size)` handles from an ADR 0002 Index
/// Block (including its 5-byte trailing compression+CRC32C trailer).
pub fn parse_index_block_handles(block_with_trailer: &[u8]) -> Vec<(u64, u64)> {
    assert!(
        block_with_trailer.len() >= 9,
        "index block too short: {} bytes",
        block_with_trailer.len()
    );
    let payload_len = block_with_trailer.len() - SST_BLOCK_TRAILER_SIZE;
    let payload = &block_with_trailer[..payload_len];
    let num_entries =
        u32::from_le_bytes(payload[payload_len - 4..payload_len].try_into().unwrap()) as usize;
    let offsets_bytes = num_entries
        .checked_mul(4)
        .expect("index block offsets overflow");
    let offsets_start = payload_len
        .checked_sub(4)
        .and_then(|x| x.checked_sub(offsets_bytes))
        .expect("index block offsets out of bounds");

    let mut handles = Vec::with_capacity(num_entries);
    for i in 0..num_entries {
        let off_pos = offsets_start + i * 4;
        let entry_off =
            u32::from_le_bytes(payload[off_pos..off_pos + 4].try_into().unwrap()) as usize;
        let key_len =
            u32::from_le_bytes(payload[entry_off..entry_off + 4].try_into().unwrap()) as usize;
        let handle_off = entry_off + INTERNAL_KEY_OVERHEAD + key_len;
        let data_offset =
            u64::from_le_bytes(payload[handle_off..handle_off + 8].try_into().unwrap());
        let data_size =
            u64::from_le_bytes(payload[handle_off + 8..handle_off + 16].try_into().unwrap());
        handles.push((data_offset, data_size));
    }
    handles
}

pub fn encode_bloom_block_with_trailer(
    version: u8,
    k: u8,
    bit_array: &[u8],
    compression: u8,
) -> Vec<u8> {
    let bit_len = u32::try_from(bit_array.len()).expect("bloom bit_array too large");
    let mut out = Vec::with_capacity(BLOOM_HEADER_SIZE + bit_array.len() + SST_BLOCK_TRAILER_SIZE);
    out.push(version);
    out.push(k);
    out.extend_from_slice(&bit_len.to_le_bytes());
    out.extend_from_slice(bit_array);
    out.push(compression);
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

// ---------------------------------------------------------------------------
// BTreeMap Oracle Helpers
// ---------------------------------------------------------------------------

/// Safe `BTreeMap` range oracle for `LsmEngine::scan_bounds`.
/// Short-circuits inverted/empty bounds before calling `BTreeMap::range` so
/// std's panic on `s > e` or `(Excluded(x), Excluded(x))` is never triggered.
pub fn oracle_scan_bounds(
    map: &BTreeMap<Vec<u8>, Vec<u8>>,
    start: Bound<&[u8]>,
    end: Bound<&[u8]>,
) -> Vec<KvPair> {
    match (start, end) {
        (Bound::Included(s), Bound::Included(e)) if s > e => return Vec::new(),
        (Bound::Included(s), Bound::Excluded(e))
        | (Bound::Excluded(s), Bound::Included(e))
        | (Bound::Excluded(s), Bound::Excluded(e))
            if s >= e =>
        {
            return Vec::new();
        }
        _ => {}
    }
    map.range::<[u8], _>((start, end))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// Asserts that `engine` matches `map` via `scan_all()`, point `get()` on every
/// live key, and sampled absent-key probes.
pub fn assert_engine_matches_map(engine: &LsmEngine, map: &BTreeMap<Vec<u8>, Vec<u8>>) {
    let actual = engine.scan_all().expect("scan_all failed");
    let expected: Vec<KvPair> = map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    assert_eq!(actual, expected, "scan_all() mismatch vs BTreeMap oracle");

    for (k, v) in map {
        let got = engine
            .get(k)
            .unwrap_or_else(|e| panic!("get({k:?}) failed: {e}"));
        assert_eq!(
            got.as_deref(),
            Some(v.as_slice()),
            "get({k:?}) mismatch vs BTreeMap oracle"
        );
    }

    // Spot-check fixed absent probes.
    let fixed_probes: &[&[u8]] = &[
        b"",
        b"__stratadb_absent_probe_0__",
        b"\xff\xff\xff\xff\xff\xff\xff\xff",
    ];
    for probe in fixed_probes {
        if !map.contains_key(*probe) {
            let got = engine
                .get(probe)
                .unwrap_or_else(|e| panic!("get(absent {probe:?}) failed: {e}"));
            assert_eq!(
                got, None,
                "absent probe {probe:?} unexpectedly returned Some"
            );
        }
    }

    // Spot-check up to 16 derived absent keys adjacent to live keys.
    let stride = (map.len() / 16).max(1);
    for (idx, k) in map.keys().enumerate() {
        if idx % stride != 0 {
            continue;
        }
        let mut probe = k.clone();
        probe.push(0x00);
        if !map.contains_key(&probe) {
            let got = engine
                .get(&probe)
                .unwrap_or_else(|e| panic!("get(absent {probe:?}) failed: {e}"));
            assert_eq!(
                got, None,
                "absent probe {probe:?} unexpectedly returned Some"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Standardized SIGKILL Subprocess Protocol (TEST_INFRA.md §2.3, Unix only)
// ---------------------------------------------------------------------------

#[cfg(unix)]
pub const SIGKILL_SENTINEL: &str = "@@SIGKILL@@";

#[cfg(unix)]
pub struct ChildGuard {
    child: Option<std::process::Child>,
    stdout: Option<io::BufReader<std::process::ChildStdout>>,
}

#[cfg(unix)]
impl ChildGuard {
    pub fn new(mut child: std::process::Child) -> Self {
        let stdout = child.stdout.take().map(io::BufReader::new);
        Self {
            child: Some(child),
            stdout,
        }
    }

    pub fn kill_and_reap(&mut self) -> std::process::ExitStatus {
        let mut child = self
            .child
            .take()
            .expect("ChildGuard::kill_and_reap called more than once");
        let _ = child.kill();
        let status = child.wait().expect("failed to reap SIGKILL child");
        self.stdout = None;
        status
    }

    pub fn try_wait(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        match self.child.as_mut() {
            Some(child) => child.try_wait(),
            None => Ok(None),
        }
    }
}

#[cfg(unix)]
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(unix)]
pub fn spawn_sigkill_child(
    child_test_fn: &str,
    role: &str,
    db_dir: &Path,
    seed: u64,
) -> ChildGuard {
    use std::process::{Command, Stdio};

    let exe = std::env::current_exe().expect("failed to resolve current test executable");
    let child = Command::new(exe)
        .args(["--exact", child_test_fn, "--nocapture", "--test-threads=1"])
        .env("STRATADB_E2E_SIGKILL_ROLE", role)
        .env("STRATADB_E2E_SIGKILL_DIR", db_dir)
        .env("STRATADB_E2E_SIGKILL_SEED", seed.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn SIGKILL child {child_test_fn}: {e}"));
    ChildGuard::new(child)
}

#[cfg(unix)]
pub fn read_next_sigkill_payload(guard: &mut ChildGuard) -> String {
    let mut line = String::new();
    loop {
        line.clear();
        let reader = guard
            .stdout
            .as_mut()
            .expect("SIGKILL child stdout pipe missing");
        let n = reader
            .read_line(&mut line)
            .expect("failed reading SIGKILL child stdout");
        if n == 0 {
            let status = guard.try_wait().ok().flatten();
            panic!(
                "SIGKILL child closed stdout (early EOF) before emitting {SIGKILL_SENTINEL} line (status: {status:?})"
            );
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if let Some((_, payload)) = trimmed.split_once(SIGKILL_SENTINEL) {
            return payload.to_string();
        }
    }
}

#[cfg(unix)]
pub fn write_sigkill_line(payload: &str) {
    let mut out = io::stdout().lock();
    out.write_all(SIGKILL_SENTINEL.as_bytes())
        .expect("failed writing SIGKILL sentinel");
    out.write_all(payload.as_bytes())
        .expect("failed writing SIGKILL payload");
    out.write_all(b"\n")
        .expect("failed writing SIGKILL newline");
    out.flush().expect("failed flushing SIGKILL line");
}

#[cfg(unix)]
pub fn kill_and_assert_sigkill(guard: &mut ChildGuard) {
    use std::os::unix::process::ExitStatusExt;

    let status = guard.kill_and_reap();
    assert_eq!(
        status.signal(),
        Some(9),
        "expected child to terminate via SIGKILL (9), got status: {status:?}"
    );
}
