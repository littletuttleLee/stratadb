use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::Path;

use strata_common::{Result, StrataError};

use crate::checksum::{crc32c, crc32c_update};
use crate::key::MAX_USER_KEY_LEN;
use crate::sstable::SstMeta;
use crate::wal::sync_dir;

/// `u64::from_le_bytes(*b"STRATAMF")`
pub const MANIFEST_MAGIC: u64 = 0x464D_4154_4152_5453;

/// `u64::from_le_bytes(*b"STRATMFE")` (distinct from `MANIFEST_MAGIC` and `SST_MAGIC`).
pub const MANIFEST_FOOTER_MAGIC: u64 = 0x4546_4D54_4152_5453;

/// Manifest header format version.
pub const MANIFEST_FORMAT_VERSION: u32 = 1;

/// Fixed Manifest header size: `magic (8) + version (4)`.
pub const MANIFEST_HEADER_SIZE: usize = 12;

/// Fixed Manifest snapshot footer size: `record_count (8) + footer_magic (8) + snapshot_crc32c (4)`.
pub const MANIFEST_FOOTER_SIZE: usize = 20;

/// Fixed per-record frame header size: `payload_len (4) + crc32c (4)`.
pub const MANIFEST_RECORD_HEADER_SIZE: usize = 8;

const MIN_MANIFEST_FILE_SIZE: u64 = (MANIFEST_HEADER_SIZE + MANIFEST_FOOTER_SIZE) as u64;
const MIN_MANIFEST_RECORD_FRAME_SIZE: u64 = (MANIFEST_RECORD_HEADER_SIZE + 1) as u64;
const MIN_MANDATORY_SNAPSHOT_RECORDS: u64 = 3; // SetNextFileId, SetNextSeq, SetMinWalId

/// Maximum valid `VersionEdit` payload size (33 MiB).
///
/// Sized to accommodate a worst-case `AddFile` record with two `MAX_USER_KEY_LEN`
/// (16 MiB) keys plus 53 bytes of fixed tag/header fields (`33_554_485 <= 34_603_008`).
pub const MAX_MANIFEST_RECORD_SIZE: usize = 33 * 1024 * 1024;

/// Active manifest pointer filename.
pub const CURRENT_FILE_NAME: &str = "CURRENT";

/// Staging filename used when atomically replacing `CURRENT`.
pub const CURRENT_TMP_FILE_NAME: &str = "CURRENT.tmp";

/// Maximum accepted byte length for the `CURRENT` pointer file.
pub const MAX_CURRENT_FILE_BYTES: usize = 64;

const TAG_ADD_FILE: u8 = 1;
const TAG_REMOVE_FILE: u8 = 2;
const TAG_SET_NEXT_FILE_ID: u8 = 3;
const TAG_SET_NEXT_SEQ: u8 = 4;
const TAG_SET_MIN_WAL_ID: u8 = 5;

/// Fixed bytes in an `AddFile` payload: `tag (1) + level (4) + file_id (8) +
/// file_size (8) + min_key_len (4) + max_key_len (4) + min_seq (8) + max_seq (8) +
/// entry_count (8)`.
const ADD_FILE_MIN_PAYLOAD_LEN: usize = 53;
const REMOVE_FILE_PAYLOAD_LEN: usize = 13;
const SET_U64_PAYLOAD_LEN: usize = 9;

/// Returns the canonical Manifest filename (`MANIFEST-{:06}`, ADR 0002 §1.2).
pub fn manifest_file_name(id: u64) -> String {
    format!("MANIFEST-{id:06}")
}

/// Returns the staging temporary Manifest filename (`MANIFEST-{:06}.tmp`).
pub fn manifest_tmp_file_name(id: u64) -> String {
    format!("MANIFEST-{id:06}.tmp")
}

/// Strictly parses a decimal `u64` that matches Rust's `{:06}` formatting bijectively.
fn parse_canonical_u64(digits: &str) -> Option<u64> {
    if digits.len() < 6 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if digits.len() > 6 && digits.starts_with('0') {
        return None;
    }
    digits.parse::<u64>().ok()
}

/// Strictly parses a canonical Manifest filename (`MANIFEST-{:06}`).
pub fn parse_manifest_id(name: &str) -> Option<u64> {
    let digits = name.strip_prefix("MANIFEST-")?;
    parse_canonical_u64(digits)
}

/// Strictly parses a canonical SSTable filename (`{:06}.sst`).
pub fn parse_sst_id(name: &str) -> Option<u64> {
    let digits = name.strip_suffix(".sst")?;
    parse_canonical_u64(digits)
}

/// Strictly parses a canonical WAL segment filename (`{:06}.wal`).
pub fn parse_wal_id(name: &str) -> Option<u64> {
    let digits = name.strip_suffix(".wal")?;
    parse_canonical_u64(digits)
}

/// Parses and strictly validates the contents of the `CURRENT` pointer file.
///
/// Accepts canonical `"MANIFEST-{:06}"` with `id >= 1` and at most one trailing `'\n'`.
/// Rejects `\r\n`, double newlines, surrounding whitespace, empty input, path separators,
/// `..`, oversized payloads, wrong prefixes, non-canonical digits, `id == 0`, and `u64`
/// overflows.
pub fn parse_current_contents(raw: &str) -> Result<u64> {
    if raw.len() > MAX_CURRENT_FILE_BYTES {
        return Err(StrataError::Corruption(format!(
            "CURRENT file exceeds maximum length: {} > {MAX_CURRENT_FILE_BYTES}",
            raw.len()
        )));
    }
    let trimmed = raw.strip_suffix('\n').unwrap_or(raw);
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
    {
        return Err(StrataError::Corruption(format!(
            "invalid CURRENT file contents: {raw:?}"
        )));
    }
    let id = parse_manifest_id(trimmed).ok_or_else(|| {
        StrataError::Corruption(format!("invalid manifest pointer in CURRENT: {raw:?}"))
    })?;
    if id == 0 {
        return Err(StrataError::Corruption(
            "CURRENT must reference manifest id >= 1".to_string(),
        ));
    }
    Ok(id)
}

/// Atomic metadata mutation persisted inside a Manifest snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionEdit {
    AddFile { level: u32, meta: SstMeta },
    RemoveFile { level: u32, file_id: u64 },
    SetNextFileId(u64),
    SetNextSeq(u64),
    SetMinWalId(u64),
}

impl VersionEdit {
    /// Encodes this edit into its unframed payload bytes (`[tag][body]`).
    pub fn encode_payload(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        match self {
            Self::AddFile { level, meta } => {
                meta.validate()?;
                let min_len = u32::try_from(meta.min_user_key.len()).map_err(|_| {
                    StrataError::Internal("SSTable min_user_key exceeds u32::MAX".to_string())
                })?;
                let max_len = u32::try_from(meta.max_user_key.len()).map_err(|_| {
                    StrataError::Internal("SSTable max_user_key exceeds u32::MAX".to_string())
                })?;
                let total = ADD_FILE_MIN_PAYLOAD_LEN
                    .checked_add(meta.min_user_key.len())
                    .and_then(|n| n.checked_add(meta.max_user_key.len()))
                    .ok_or_else(|| {
                        StrataError::Internal("AddFile record length overflow".to_string())
                    })?;
                if total > MAX_MANIFEST_RECORD_SIZE {
                    return Err(StrataError::Internal(format!(
                        "AddFile record exceeds MAX_MANIFEST_RECORD_SIZE: {total} > {MAX_MANIFEST_RECORD_SIZE}"
                    )));
                }
                out.reserve(total);
                out.push(TAG_ADD_FILE);
                out.extend_from_slice(&level.to_le_bytes());
                out.extend_from_slice(&meta.file_id.to_le_bytes());
                out.extend_from_slice(&meta.file_size.to_le_bytes());
                out.extend_from_slice(&min_len.to_le_bytes());
                out.extend_from_slice(&meta.min_user_key);
                out.extend_from_slice(&max_len.to_le_bytes());
                out.extend_from_slice(&meta.max_user_key);
                out.extend_from_slice(&meta.min_seq.to_le_bytes());
                out.extend_from_slice(&meta.max_seq.to_le_bytes());
                out.extend_from_slice(&meta.entry_count.to_le_bytes());
            }
            Self::RemoveFile { level, file_id } => {
                out.reserve(REMOVE_FILE_PAYLOAD_LEN);
                out.push(TAG_REMOVE_FILE);
                out.extend_from_slice(&level.to_le_bytes());
                out.extend_from_slice(&file_id.to_le_bytes());
            }
            Self::SetNextFileId(v) => {
                out.reserve(SET_U64_PAYLOAD_LEN);
                out.push(TAG_SET_NEXT_FILE_ID);
                out.extend_from_slice(&v.to_le_bytes());
            }
            Self::SetNextSeq(v) => {
                out.reserve(SET_U64_PAYLOAD_LEN);
                out.push(TAG_SET_NEXT_SEQ);
                out.extend_from_slice(&v.to_le_bytes());
            }
            Self::SetMinWalId(v) => {
                out.reserve(SET_U64_PAYLOAD_LEN);
                out.push(TAG_SET_MIN_WAL_ID);
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
        Ok(out)
    }

    /// Appends a CRC32C-framed record (`[payload_len: u32 LE][crc32c: u32 LE][payload]`) to `out`.
    pub fn encode_frame_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let payload = self.encode_payload()?;
        let payload_len = u32::try_from(payload.len()).map_err(|_| {
            StrataError::Internal("manifest record payload exceeds u32::MAX".to_string())
        })?;
        let crc = crc32c(&payload);
        out.reserve(MANIFEST_RECORD_HEADER_SIZE + payload.len());
        out.extend_from_slice(&payload_len.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&payload);
        Ok(())
    }

    /// Strictly decodes an unframed `VersionEdit` payload (`[tag][body]`).
    pub fn decode_payload(payload: &[u8]) -> Result<Self> {
        if payload.is_empty() {
            return Err(StrataError::Corruption(
                "empty manifest VersionEdit payload".to_string(),
            ));
        }
        if payload.len() > MAX_MANIFEST_RECORD_SIZE {
            return Err(StrataError::Corruption(format!(
                "manifest VersionEdit payload exceeds bound: {} > {MAX_MANIFEST_RECORD_SIZE}",
                payload.len()
            )));
        }

        let tag = payload[0];
        let mut cursor = &payload[1..];

        let edit = match tag {
            TAG_ADD_FILE => {
                if payload.len() < ADD_FILE_MIN_PAYLOAD_LEN {
                    return Err(StrataError::Corruption(format!(
                        "truncated AddFile record: {} < {ADD_FILE_MIN_PAYLOAD_LEN}",
                        payload.len()
                    )));
                }
                let level = read_u32_le(&mut cursor, "AddFile.level")?;
                let file_id = read_u64_le(&mut cursor, "AddFile.file_id")?;
                let file_size = read_u64_le(&mut cursor, "AddFile.file_size")?;
                let min_key_len = read_u32_le(&mut cursor, "AddFile.min_key_len")? as usize;
                if min_key_len > MAX_USER_KEY_LEN {
                    return Err(StrataError::Corruption(format!(
                        "AddFile min_key_len exceeds MAX_USER_KEY_LEN: {min_key_len} > {MAX_USER_KEY_LEN}"
                    )));
                }
                let min_user_key =
                    read_bytes(&mut cursor, min_key_len, "AddFile.min_user_key")?.to_vec();
                let max_key_len = read_u32_le(&mut cursor, "AddFile.max_key_len")? as usize;
                if max_key_len > MAX_USER_KEY_LEN {
                    return Err(StrataError::Corruption(format!(
                        "AddFile max_key_len exceeds MAX_USER_KEY_LEN: {max_key_len} > {MAX_USER_KEY_LEN}"
                    )));
                }
                let max_user_key =
                    read_bytes(&mut cursor, max_key_len, "AddFile.max_user_key")?.to_vec();
                let min_seq = read_u64_le(&mut cursor, "AddFile.min_seq")?;
                let max_seq = read_u64_le(&mut cursor, "AddFile.max_seq")?;
                let entry_count = read_u64_le(&mut cursor, "AddFile.entry_count")?;
                let meta = SstMeta {
                    file_id,
                    file_size,
                    min_user_key,
                    max_user_key,
                    min_seq,
                    max_seq,
                    entry_count,
                };
                meta.validate()?;
                Self::AddFile { level, meta }
            }
            TAG_REMOVE_FILE => {
                if payload.len() != REMOVE_FILE_PAYLOAD_LEN {
                    return Err(StrataError::Corruption(format!(
                        "invalid RemoveFile payload length: expected {REMOVE_FILE_PAYLOAD_LEN}, got {}",
                        payload.len()
                    )));
                }
                let level = read_u32_le(&mut cursor, "RemoveFile.level")?;
                let file_id = read_u64_le(&mut cursor, "RemoveFile.file_id")?;
                Self::RemoveFile { level, file_id }
            }
            TAG_SET_NEXT_FILE_ID => {
                if payload.len() != SET_U64_PAYLOAD_LEN {
                    return Err(StrataError::Corruption(format!(
                        "invalid SetNextFileId payload length: expected {SET_U64_PAYLOAD_LEN}, got {}",
                        payload.len()
                    )));
                }
                Self::SetNextFileId(read_u64_le(&mut cursor, "SetNextFileId")?)
            }
            TAG_SET_NEXT_SEQ => {
                if payload.len() != SET_U64_PAYLOAD_LEN {
                    return Err(StrataError::Corruption(format!(
                        "invalid SetNextSeq payload length: expected {SET_U64_PAYLOAD_LEN}, got {}",
                        payload.len()
                    )));
                }
                Self::SetNextSeq(read_u64_le(&mut cursor, "SetNextSeq")?)
            }
            TAG_SET_MIN_WAL_ID => {
                if payload.len() != SET_U64_PAYLOAD_LEN {
                    return Err(StrataError::Corruption(format!(
                        "invalid SetMinWalId payload length: expected {SET_U64_PAYLOAD_LEN}, got {}",
                        payload.len()
                    )));
                }
                Self::SetMinWalId(read_u64_le(&mut cursor, "SetMinWalId")?)
            }
            other => {
                return Err(StrataError::Corruption(format!(
                    "unknown manifest VersionEdit tag: {other}"
                )));
            }
        };

        if !cursor.is_empty() {
            return Err(StrataError::Corruption(format!(
                "trailing {} bytes inside manifest VersionEdit tag {tag}",
                cursor.len()
            )));
        }
        Ok(edit)
    }
}

fn read_u32_le(cursor: &mut &[u8], field: &str) -> Result<u32> {
    let bytes = read_bytes(cursor, 4, field)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64_le(cursor: &mut &[u8], field: &str) -> Result<u64> {
    let bytes = read_bytes(cursor, 8, field)?;
    Ok(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn read_bytes<'a>(cursor: &mut &'a [u8], len: usize, field: &str) -> Result<&'a [u8]> {
    if cursor.len() < len {
        return Err(StrataError::Corruption(format!(
            "truncated manifest field {field}: need {len} bytes, got {}",
            cursor.len()
        )));
    }
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Ok(head)
}

/// Complete live version metadata tracked by the Manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionState {
    pub levels: Vec<Vec<SstMeta>>,
    pub next_file_id: u64,
    pub next_seq: u64,
    pub min_wal_id: u64,
}

impl VersionState {
    /// Creates an empty [`VersionState`] with `max_levels` levels (must be `>= 2`).
    pub fn new(max_levels: usize) -> Result<Self> {
        if max_levels < 2 {
            return Err(StrataError::Internal("max_levels must be >= 2".to_string()));
        }
        Ok(Self {
            levels: vec![Vec::new(); max_levels],
            next_file_id: 1,
            next_seq: 0,
            min_wal_id: 0,
        })
    }

    /// Applies and strictly validates a single [`VersionEdit`].
    pub fn apply_edit(&mut self, edit: VersionEdit) -> Result<()> {
        self.apply_edit_inner(edit, None)
    }

    fn apply_edit_inner(
        &mut self,
        edit: VersionEdit,
        file_ids: Option<&mut HashSet<u64>>,
    ) -> Result<()> {
        match edit {
            VersionEdit::AddFile { level, meta } => {
                let level_idx = level as usize;
                if level_idx >= self.levels.len() {
                    return Err(StrataError::Corruption(format!(
                        "AddFile level {level} out of bounds (max_levels = {})",
                        self.levels.len()
                    )));
                }
                meta.validate()?;

                // Reject duplicate file IDs across ALL levels (O(1) when caller passes set).
                let is_dup = match file_ids.as_deref() {
                    Some(ids) => ids.contains(&meta.file_id),
                    None => self
                        .levels
                        .iter()
                        .any(|files| files.iter().any(|f| f.file_id == meta.file_id)),
                };
                if is_dup {
                    let existing_level = self
                        .levels
                        .iter()
                        .position(|files| files.iter().any(|f| f.file_id == meta.file_id))
                        .unwrap_or(0);
                    return Err(StrataError::Corruption(format!(
                        "duplicate SSTable file_id {} (already in level {existing_level})",
                        meta.file_id
                    )));
                }

                let file_id = meta.file_id;
                if level_idx == 0 {
                    let files = &mut self.levels[0];
                    files.push(meta);
                    files.sort_by_key(|m| m.file_id);
                } else {
                    let files = &mut self.levels[level_idx];
                    for existing in files.iter() {
                        if meta.min_user_key <= existing.max_user_key
                            && existing.min_user_key <= meta.max_user_key
                        {
                            return Err(StrataError::Corruption(format!(
                                "overlapping SSTable key ranges in level {level_idx}: file {} overlaps file {}",
                                meta.file_id, existing.file_id
                            )));
                        }
                    }
                    files.push(meta);
                    files.sort_by(|a, b| {
                        a.min_user_key
                            .cmp(&b.min_user_key)
                            .then_with(|| a.file_id.cmp(&b.file_id))
                    });
                }
                if let Some(ids) = file_ids {
                    ids.insert(file_id);
                }
            }
            VersionEdit::RemoveFile { level, file_id } => {
                let level_idx = level as usize;
                if level_idx >= self.levels.len() {
                    return Err(StrataError::Corruption(format!(
                        "RemoveFile level {level} out of bounds (max_levels = {})",
                        self.levels.len()
                    )));
                }
                let files = &mut self.levels[level_idx];
                let pos = files
                    .iter()
                    .position(|f| f.file_id == file_id)
                    .ok_or_else(|| {
                        StrataError::Corruption(format!(
                            "RemoveFile references missing file_id {file_id} at level {level_idx}"
                        ))
                    })?;
                files.remove(pos);
                if let Some(ids) = file_ids {
                    ids.remove(&file_id);
                }
            }
            VersionEdit::SetNextFileId(v) => {
                if v < self.next_file_id {
                    return Err(StrataError::Corruption(format!(
                        "SetNextFileId regression: {v} < {}",
                        self.next_file_id
                    )));
                }
                self.next_file_id = v;
            }
            VersionEdit::SetNextSeq(v) => {
                if v < self.next_seq {
                    return Err(StrataError::Corruption(format!(
                        "SetNextSeq regression: {v} < {}",
                        self.next_seq
                    )));
                }
                self.next_seq = v;
            }
            VersionEdit::SetMinWalId(v) => {
                if v < self.min_wal_id {
                    return Err(StrataError::Corruption(format!(
                        "SetMinWalId regression: {v} < {}",
                        self.min_wal_id
                    )));
                }
                self.min_wal_id = v;
            }
        }
        Ok(())
    }

    /// Returns total on-disk bytes across all SSTables at `level` (saturating).
    pub fn level_bytes(&self, level: usize) -> u64 {
        self.levels
            .get(level)
            .map(|files| {
                files
                    .iter()
                    .fold(0u64, |acc, m| acc.saturating_add(m.file_size))
            })
            .unwrap_or(0)
    }

    /// Returns the set of all live SSTable file IDs across every level.
    pub fn all_file_ids(&self) -> HashSet<u64> {
        let mut ids = HashSet::new();
        for level in &self.levels {
            for meta in level {
                ids.insert(meta.file_id);
            }
        }
        ids
    }
}

/// Counts of obsolete files removed by [`cleanup_orphans`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CleanupReport {
    pub tmp_files: usize,
    pub sst_files: usize,
    pub manifest_files: usize,
    pub wal_files: usize,
}

impl CleanupReport {
    /// Total number of orphan files deleted.
    pub fn total_removed(self) -> usize {
        self.tmp_files + self.sst_files + self.manifest_files + self.wal_files
    }
}

/// Error returned by [`Manifest::commit_snapshot`], separating pre-commit
/// failures from post-commit trailing `sync_dir` failures.
#[derive(Debug)]
pub enum ManifestCommitError {
    /// Failed before `CURRENT.tmp -> CURRENT` rename; uncommitted files may be removed.
    PreCommit(StrataError),
    /// `CURRENT.tmp -> CURRENT` rename succeeded (manifest is live on disk and
    /// `candidate.next_file_id` was advanced to `next_file_id`), but trailing
    /// `sync_dir` failed. Callers MUST install the new state in memory and
    /// MUST NOT unlink newly committed SSTs, obsolete SSTs, or obsolete WALs.
    PostCommitSync {
        manifest_id: u64,
        next_file_id: u64,
        error: StrataError,
    },
}

impl ManifestCommitError {
    /// Unwraps the underlying [`StrataError`].
    pub fn into_error(self) -> StrataError {
        match self {
            Self::PreCommit(err) | Self::PostCommitSync { error: err, .. } => err,
        }
    }
}

impl From<ManifestCommitError> for StrataError {
    fn from(err: ManifestCommitError) -> Self {
        err.into_error()
    }
}

impl std::fmt::Display for ManifestCommitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PreCommit(err) => write!(f, "manifest pre-commit error: {err}"),
            Self::PostCommitSync {
                manifest_id, error, ..
            } => write!(
                f,
                "manifest {manifest_id} committed but post-commit sync_dir failed: {error}"
            ),
        }
    }
}

impl std::error::Error for ManifestCommitError {}

pub(crate) fn open_regular_file_checked(path: &Path, label: &str) -> Result<Option<File>> {
    let pre_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !pre_meta.is_file() {
        return Err(StrataError::Corruption(format!(
            "{label} is not a regular file"
        )));
    }
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !file.metadata()?.is_file() {
        return Err(StrataError::Corruption(format!(
            "{label} is not a regular file"
        )));
    }
    Ok(Some(file))
}

fn validate_version_state_snapshot(
    candidate: &VersionState,
    manifest_id: u64,
    next_file_id_after: u64,
) -> Result<()> {
    if candidate.levels.len() < 2 {
        return Err(StrataError::Internal("max_levels must be >= 2".to_string()));
    }
    if candidate.levels.len() - 1 > u32::MAX as usize {
        return Err(StrataError::Internal(
            "level index exceeds u32::MAX".to_string(),
        ));
    }
    if manifest_id == 0 || manifest_id >= next_file_id_after {
        return Err(StrataError::Internal(format!(
            "invalid manifest id {manifest_id} for next_file_id {next_file_id_after}"
        )));
    }
    if candidate.min_wal_id > next_file_id_after {
        return Err(StrataError::Internal(format!(
            "manifest min_wal_id {} exceeds next_file_id {next_file_id_after}",
            candidate.min_wal_id
        )));
    }

    let mut seen_ids = HashSet::new();
    for (level_idx, files) in candidate.levels.iter().enumerate() {
        for meta in files {
            meta.validate()?;
            if meta.file_id >= next_file_id_after || meta.file_id == manifest_id {
                return Err(StrataError::Internal(format!(
                    "live SSTable file_id {} conflicts with manifest id {manifest_id} at level {level_idx}",
                    meta.file_id
                )));
            }
            if !seen_ids.insert(meta.file_id) {
                return Err(StrataError::Internal(format!(
                    "duplicate live SSTable file_id {} at level {level_idx}",
                    meta.file_id
                )));
            }
        }
        if level_idx >= 1 && files.len() >= 2 {
            let mut sorted: Vec<&SstMeta> = files.iter().collect();
            sorted.sort_by(|a, b| {
                a.min_user_key
                    .cmp(&b.min_user_key)
                    .then_with(|| a.file_id.cmp(&b.file_id))
            });
            for pair in sorted.windows(2) {
                if pair[0].max_user_key >= pair[1].min_user_key {
                    return Err(StrataError::Internal(format!(
                        "overlapping SSTable key ranges in level {level_idx}: file {} overlaps file {}",
                        pair[0].file_id, pair[1].file_id
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Atomic snapshot-based Manifest persistence helper.
pub struct Manifest;

impl Manifest {
    /// Loads the active Manifest referenced by `CURRENT`.
    ///
    /// - Returns `Ok(None)` **only** when `CURRENT` is absent and no non-`.tmp`
    ///   canonical `MANIFEST-{:06}`, `{:06}.sst`, or `{:06}.wal` files exist in `dir`.
    /// - Returns `Err(StrataError::Corruption)` if `CURRENT` is missing alongside
    ///   existing live database files, if `CURRENT` or the active Manifest is not a
    ///   regular file (e.g., directory, FIFO, symlink, dangling symlink), or if the
    ///   active Manifest fails strict header, streaming record, footer, or invariant
    ///   validation.
    pub fn load(dir: &Path, max_levels: usize) -> Result<Option<(VersionState, u64)>> {
        if max_levels < 2 {
            return Err(StrataError::Internal("max_levels must be >= 2".to_string()));
        }

        let current_path = dir.join(CURRENT_FILE_NAME);
        let Some(current_file) = open_regular_file_checked(&current_path, CURRENT_FILE_NAME)?
        else {
            check_no_live_files_without_current(dir)?;
            return Ok(None);
        };

        let meta = current_file.metadata()?;
        if meta.len() > MAX_CURRENT_FILE_BYTES as u64 {
            return Err(StrataError::Corruption(format!(
                "CURRENT file exceeds maximum length: {} > {MAX_CURRENT_FILE_BYTES}",
                meta.len()
            )));
        }

        let mut raw_bytes = Vec::new();
        current_file
            .take((MAX_CURRENT_FILE_BYTES + 1) as u64)
            .read_to_end(&mut raw_bytes)?;
        if raw_bytes.len() > MAX_CURRENT_FILE_BYTES {
            return Err(StrataError::Corruption(format!(
                "CURRENT file exceeds maximum length: {} > {MAX_CURRENT_FILE_BYTES}",
                raw_bytes.len()
            )));
        }
        let raw_str = std::str::from_utf8(&raw_bytes)
            .map_err(|_| StrataError::Corruption("CURRENT file is not valid UTF-8".to_string()))?;
        let active_manifest_id = parse_current_contents(raw_str)?;

        let manifest_name = manifest_file_name(active_manifest_id);
        let manifest_path = dir.join(&manifest_name);
        let Some(manifest_file) = open_regular_file_checked(&manifest_path, &manifest_name)? else {
            return Err(StrataError::Corruption(format!(
                "CURRENT points to missing manifest file {manifest_name}"
            )));
        };

        let manifest_len = manifest_file.metadata()?.len();
        let state =
            decode_manifest_reader(manifest_file, manifest_len, max_levels, active_manifest_id)?;
        Ok(Some((state, active_manifest_id)))
    }

    /// Atomically writes a complete Manifest snapshot and updates `CURRENT`.
    ///
    /// Allocates `new_id = max(candidate.next_file_id, active_manifest_id + 1)`,
    /// validates the full `VersionState`, writes `MANIFEST-{new_id:06}.tmp` ->
    /// `sync_all` -> `rename` -> `sync_dir`, then writes `CURRENT.tmp` -> `sync_all`
    /// -> `rename` -> `sync_dir` (commit point). Best-effort cleans up staging files
    /// on pre-commit error and superseded regular `MANIFEST-{old:06}` files after a
    /// successful post-commit `sync_dir`.
    pub fn commit_snapshot(
        dir: &Path,
        candidate: &mut VersionState,
        active_manifest_id: Option<u64>,
    ) -> std::result::Result<u64, ManifestCommitError> {
        Self::commit_snapshot_with_sync(dir, candidate, active_manifest_id, &sync_dir)
    }

    /// Same as [`Self::commit_snapshot`], injecting `post_commit_sync` strictly at
    /// the trailing `sync_dir(dir)` call immediately after `CURRENT.tmp -> CURRENT`.
    pub(crate) fn commit_snapshot_with_sync(
        dir: &Path,
        candidate: &mut VersionState,
        active_manifest_id: Option<u64>,
        post_commit_sync: &dyn Fn(&Path) -> Result<()>,
    ) -> std::result::Result<u64, ManifestCommitError> {
        let min_manifest_id = match active_manifest_id {
            Some(id) => id.checked_add(1).ok_or_else(|| {
                ManifestCommitError::PreCommit(StrataError::Internal(
                    "manifest file ID space exhausted".to_string(),
                ))
            })?,
            None => 1,
        };
        let new_id = candidate.next_file_id.max(min_manifest_id);
        let next_file_id_after = new_id.checked_add(1).ok_or_else(|| {
            ManifestCommitError::PreCommit(StrataError::Internal(
                "file ID space exhausted".to_string(),
            ))
        })?;

        // Validate full candidate invariants before touching disk.
        validate_version_state_snapshot(candidate, new_id, next_file_id_after)
            .map_err(ManifestCommitError::PreCommit)?;

        let buf = encode_manifest_snapshot(candidate, next_file_id_after)
            .map_err(ManifestCommitError::PreCommit)?;

        let manifest_tmp = dir.join(manifest_tmp_file_name(new_id));
        let manifest_final = dir.join(manifest_file_name(new_id));
        let current_tmp = dir.join(CURRENT_TMP_FILE_NAME);
        let current_final = dir.join(CURRENT_FILE_NAME);

        // Pre-commit phase: any failure rolls back staging/unreferenced new manifest files.
        let mut renamed_manifest = false;
        let pre_commit: Result<()> = (|| {
            write_and_sync_file(&manifest_tmp, &buf)?;
            fs::rename(&manifest_tmp, &manifest_final)?;
            renamed_manifest = true;
            sync_dir(dir)?;

            let current_content = format!("{}\n", manifest_file_name(new_id));
            write_and_sync_file(&current_tmp, current_content.as_bytes())?;
            Ok(())
        })();

        if let Err(err) = pre_commit {
            let _ = fs::remove_file(&manifest_tmp);
            let _ = fs::remove_file(&current_tmp);
            if renamed_manifest {
                let _ = fs::remove_file(&manifest_final);
                let _ = sync_dir(dir);
            }
            return Err(ManifestCommitError::PreCommit(err));
        }

        // Commit point: atomic rename of CURRENT.tmp -> CURRENT.
        if let Err(err) = fs::rename(&current_tmp, &current_final) {
            let _ = fs::remove_file(&current_tmp);
            let _ = fs::remove_file(&manifest_final);
            let _ = sync_dir(dir);
            return Err(ManifestCommitError::PreCommit(err.into()));
        }

        // Commit has succeeded: advance in-memory watermark before trailing fsync.
        candidate.next_file_id = next_file_id_after;

        // Ensure CURRENT rename is durable; skip superseded manifest cleanup on error
        // in case power loss reverts CURRENT to the previous manifest.
        if let Err(error) = post_commit_sync(dir) {
            return Err(ManifestCommitError::PostCommitSync {
                manifest_id: new_id,
                next_file_id: next_file_id_after,
                error,
            });
        }

        // Post-commit best-effort cleanup of superseded regular MANIFEST-* files.
        if let Ok(entries) = fs::read_dir(dir) {
            let mut removed_any = false;
            for entry in entries.flatten() {
                let os_name = entry.file_name();
                let Some(name) = os_name.to_str() else {
                    continue;
                };
                let Ok(file_type) = entry.file_type() else {
                    continue;
                };
                if !file_type.is_file() {
                    continue;
                }
                if let Some(id) = parse_manifest_id(name) {
                    if id != new_id && fs::remove_file(entry.path()).is_ok() {
                        removed_any = true;
                    }
                }
            }
            if removed_any {
                let _ = sync_dir(dir);
            }
        }

        Ok(new_id)
    }
}

fn check_no_live_files_without_current(dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            continue;
        };
        if name.ends_with(".tmp") {
            continue;
        }
        if parse_manifest_id(name).is_some()
            || parse_sst_id(name).is_some()
            || parse_wal_id(name).is_some()
        {
            return Err(StrataError::Corruption(format!(
                "missing CURRENT with existing database file: {name}"
            )));
        }
    }
    Ok(())
}

fn write_and_sync_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn encode_manifest_snapshot(state: &VersionState, next_file_id: u64) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(MANIFEST_HEADER_SIZE + 64 + MANIFEST_FOOTER_SIZE);
    out.extend_from_slice(&MANIFEST_MAGIC.to_le_bytes());
    out.extend_from_slice(&MANIFEST_FORMAT_VERSION.to_le_bytes());

    let mut record_count = 0u64;
    VersionEdit::SetNextFileId(next_file_id).encode_frame_into(&mut out)?;
    record_count += 1;
    VersionEdit::SetNextSeq(state.next_seq).encode_frame_into(&mut out)?;
    record_count += 1;
    VersionEdit::SetMinWalId(state.min_wal_id).encode_frame_into(&mut out)?;
    record_count += 1;

    for (level_idx, files) in state.levels.iter().enumerate() {
        let level = u32::try_from(level_idx)
            .map_err(|_| StrataError::Internal("level index exceeds u32::MAX".to_string()))?;
        for meta in files {
            VersionEdit::AddFile {
                level,
                meta: meta.clone(),
            }
            .encode_frame_into(&mut out)?;
            record_count = record_count.checked_add(1).ok_or_else(|| {
                StrataError::Internal("manifest record_count overflow".to_string())
            })?;
        }
    }

    out.extend_from_slice(&record_count.to_le_bytes());
    out.extend_from_slice(&MANIFEST_FOOTER_MAGIC.to_le_bytes());
    let snapshot_crc = crc32c(&out);
    out.extend_from_slice(&snapshot_crc.to_le_bytes());

    Ok(out)
}

fn parse_manifest_footer(bytes: &[u8; MANIFEST_FOOTER_SIZE]) -> (u64, u64, u32) {
    let record_count = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let magic = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    let snapshot_crc = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    (record_count, magic, snapshot_crc)
}

fn read_exact_or_corruption<R: Read>(reader: &mut R, buf: &mut [u8], label: &str) -> Result<()> {
    reader.read_exact(buf).map_err(|e| match e.kind() {
        ErrorKind::UnexpectedEof => StrataError::Corruption(format!("truncated manifest {label}")),
        _ => StrataError::from(e),
    })
}

fn decode_manifest_reader<R: Read + Seek>(
    mut raw_reader: R,
    file_len: u64,
    max_levels: usize,
    active_manifest_id: u64,
) -> Result<VersionState> {
    if active_manifest_id == 0 {
        return Err(StrataError::Corruption(
            "active manifest id must be >= 1".to_string(),
        ));
    }
    if file_len < MIN_MANIFEST_FILE_SIZE {
        return Err(StrataError::Corruption(format!(
            "truncated manifest file: {file_len} < {MIN_MANIFEST_FILE_SIZE}"
        )));
    }

    raw_reader.seek(SeekFrom::Start(0))?;
    let mut header = [0u8; MANIFEST_HEADER_SIZE];
    read_exact_or_corruption(&mut raw_reader, &mut header, "header")?;

    let magic = u64::from_le_bytes([
        header[0], header[1], header[2], header[3], header[4], header[5], header[6], header[7],
    ]);
    let version = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
    if magic != MANIFEST_MAGIC {
        return Err(StrataError::Corruption(format!(
            "invalid manifest magic: {magic:#018x}"
        )));
    }
    if version != MANIFEST_FORMAT_VERSION {
        return Err(StrataError::Corruption(format!(
            "unsupported manifest format version: {version}"
        )));
    }

    // Pre-validate the EOF footer before creating BufReader or allocating any record payload.
    let body_end = file_len - MANIFEST_FOOTER_SIZE as u64;
    raw_reader.seek(SeekFrom::Start(body_end))?;
    let mut pre_footer = [0u8; MANIFEST_FOOTER_SIZE];
    read_exact_or_corruption(&mut raw_reader, &mut pre_footer, "footer")?;
    let (footer_record_count, footer_magic, footer_crc) = parse_manifest_footer(&pre_footer);
    if footer_magic != MANIFEST_FOOTER_MAGIC {
        return Err(StrataError::Corruption(format!(
            "invalid manifest footer magic: {footer_magic:#018x}"
        )));
    }
    let max_possible_records =
        (body_end - MANIFEST_HEADER_SIZE as u64) / MIN_MANIFEST_RECORD_FRAME_SIZE;
    if footer_record_count < MIN_MANDATORY_SNAPSHOT_RECORDS
        || footer_record_count > max_possible_records
    {
        return Err(StrataError::Corruption(format!(
            "invalid manifest footer record_count: {footer_record_count} (max possible {max_possible_records})"
        )));
    }

    raw_reader.seek(SeekFrom::Start(MANIFEST_HEADER_SIZE as u64))?;
    let mut reader = BufReader::new(raw_reader);
    let mut running_crc = crc32c_update(0, &header);

    let mut state = VersionState::new(max_levels)?;
    let mut seen_file_ids = HashSet::new();
    let mut seen_next_file_id = false;
    let mut seen_next_seq = false;
    let mut seen_min_wal_id = false;
    let mut record_count = 0u64;
    let mut offset = MANIFEST_HEADER_SIZE as u64;

    while offset < body_end {
        let remaining = body_end - offset;
        if remaining < MANIFEST_RECORD_HEADER_SIZE as u64 {
            return Err(StrataError::Corruption(format!(
                "truncated manifest record header at offset {offset}: {remaining} bytes left"
            )));
        }

        let mut rec_hdr = [0u8; MANIFEST_RECORD_HEADER_SIZE];
        read_exact_or_corruption(&mut reader, &mut rec_hdr, "record header")?;
        let payload_len =
            u32::from_le_bytes([rec_hdr[0], rec_hdr[1], rec_hdr[2], rec_hdr[3]]) as usize;
        let stored_crc = u32::from_le_bytes([rec_hdr[4], rec_hdr[5], rec_hdr[6], rec_hdr[7]]);

        // Pre-allocation bounds check per ADR 0002 §1.6.
        if !(1..=MAX_MANIFEST_RECORD_SIZE).contains(&payload_len) {
            return Err(StrataError::Corruption(format!(
                "manifest record payload_len out of bounds at offset {offset}: {payload_len}"
            )));
        }
        let body_remaining = remaining - MANIFEST_RECORD_HEADER_SIZE as u64;
        if (payload_len as u64) > body_remaining {
            return Err(StrataError::Corruption(format!(
                "truncated manifest record payload at offset {offset}: need {payload_len}, have {body_remaining}"
            )));
        }

        let mut payload = vec![0u8; payload_len];
        read_exact_or_corruption(&mut reader, &mut payload, "record payload")?;

        let actual_crc = crc32c(&payload);
        if actual_crc != stored_crc {
            return Err(StrataError::Corruption(format!(
                "manifest record CRC32C mismatch at offset {offset}: stored {stored_crc:#010x}, actual {actual_crc:#010x}"
            )));
        }

        running_crc = crc32c_update(running_crc, &rec_hdr);
        running_crc = crc32c_update(running_crc, &payload);

        let edit = VersionEdit::decode_payload(&payload)?;
        match edit {
            VersionEdit::SetNextFileId(_) => {
                if seen_next_file_id {
                    return Err(StrataError::Corruption(
                        "duplicate SetNextFileId in manifest snapshot".to_string(),
                    ));
                }
                seen_next_file_id = true;
            }
            VersionEdit::SetNextSeq(_) => {
                if seen_next_seq {
                    return Err(StrataError::Corruption(
                        "duplicate SetNextSeq in manifest snapshot".to_string(),
                    ));
                }
                seen_next_seq = true;
            }
            VersionEdit::SetMinWalId(_) => {
                if seen_min_wal_id {
                    return Err(StrataError::Corruption(
                        "duplicate SetMinWalId in manifest snapshot".to_string(),
                    ));
                }
                seen_min_wal_id = true;
            }
            _ => {}
        }

        state.apply_edit_inner(edit, Some(&mut seen_file_ids))?;
        record_count = record_count
            .checked_add(1)
            .ok_or_else(|| StrataError::Corruption("manifest record_count overflow".to_string()))?;
        if record_count > footer_record_count {
            return Err(StrataError::Corruption(format!(
                "manifest record_count exceeds footer: {record_count} > {footer_record_count}"
            )));
        }
        offset += MANIFEST_RECORD_HEADER_SIZE as u64 + payload_len as u64;
    }

    let mut footer = [0u8; MANIFEST_FOOTER_SIZE];
    read_exact_or_corruption(&mut reader, &mut footer, "footer")?;
    if footer != pre_footer {
        return Err(StrataError::Corruption(
            "manifest footer changed during read".to_string(),
        ));
    }

    // Confirm exact EOF (guards against concurrent growth or trailing bytes).
    let mut extra = [0u8; 1];
    loop {
        match reader.read(&mut extra) {
            Ok(0) => break,
            Ok(_) => {
                return Err(StrataError::Corruption(
                    "unexpected trailing bytes after manifest footer".to_string(),
                ));
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }

    if record_count != footer_record_count {
        return Err(StrataError::Corruption(format!(
            "manifest record_count mismatch: decoded {record_count}, footer {footer_record_count}"
        )));
    }
    let actual_snapshot_crc = crc32c_update(running_crc, &footer[..16]);
    if actual_snapshot_crc != footer_crc {
        return Err(StrataError::Corruption(format!(
            "manifest snapshot CRC32C mismatch: stored {footer_crc:#010x}, actual {actual_snapshot_crc:#010x}"
        )));
    }
    if !seen_next_file_id || !seen_next_seq || !seen_min_wal_id {
        return Err(StrataError::Corruption(
            "manifest snapshot missing required metadata edit(s)".to_string(),
        ));
    }

    if active_manifest_id >= state.next_file_id {
        return Err(StrataError::Corruption(format!(
            "active manifest id {active_manifest_id} >= next_file_id {}",
            state.next_file_id
        )));
    }
    if state.min_wal_id > state.next_file_id {
        return Err(StrataError::Corruption(format!(
            "manifest min_wal_id {} > next_file_id {}",
            state.min_wal_id, state.next_file_id
        )));
    }
    for (level_idx, files) in state.levels.iter().enumerate() {
        for meta in files {
            if meta.file_id >= state.next_file_id {
                return Err(StrataError::Corruption(format!(
                    "live SSTable file_id {} at level {level_idx} >= next_file_id {}",
                    meta.file_id, state.next_file_id
                )));
            }
            if meta.file_id == active_manifest_id {
                return Err(StrataError::Corruption(format!(
                    "live SSTable file_id {} at level {level_idx} equals active manifest id {active_manifest_id}",
                    meta.file_id
                )));
            }
        }
    }

    Ok(state)
}

/// Removes orphan staging files, unreferenced SSTables, superseded Manifests,
/// and flushed WAL segments (`wal_id < state.min_wal_id`).
///
/// Matches canonical `{:06}` filenames only: non-canonical filenames (such as
/// `2.wal`, `12.sst`, `MANIFEST-15`, or `MANIFEST-0000001`) are ignored as
/// unrelated non-DB files. Also ignores non-UTF-8 filenames, unrelated files,
/// non-regular files (subdirectories, symlinks), and `NotFound` races. Calls
/// `sync_dir(dir)` iff at least one file was deleted.
pub fn cleanup_orphans(
    dir: &Path,
    state: &VersionState,
    active_manifest_id: u64,
) -> Result<CleanupReport> {
    let live_sst_ids = state.all_file_ids();
    let mut report = CleanupReport::default();

    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            continue;
        };
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }

        let remove_kind = if name.ends_with(".tmp") {
            Some(&mut report.tmp_files)
        } else if let Some(id) = parse_sst_id(name) {
            if !live_sst_ids.contains(&id) {
                Some(&mut report.sst_files)
            } else {
                None
            }
        } else if let Some(id) = parse_manifest_id(name) {
            if id != active_manifest_id {
                Some(&mut report.manifest_files)
            } else {
                None
            }
        } else if let Some(id) = parse_wal_id(name) {
            if id < state.min_wal_id {
                Some(&mut report.wal_files)
            } else {
                None
            }
        } else {
            None
        };

        if let Some(counter) = remove_kind {
            match fs::remove_file(&path) {
                Ok(()) => *counter += 1,
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    if report.total_removed() > 0 {
        sync_dir(dir)?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::sstable::{sst_file_name, SST_FOOTER_SIZE};
    use crate::wal::wal_file_name;

    static NEXT_TEST_DIR_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "stratadb-manifest-test-{label}-{}-{id}",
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

    fn sample_meta(file_id: u64, min_k: &[u8], max_k: &[u8], min_s: u64, max_s: u64) -> SstMeta {
        SstMeta {
            file_id,
            file_size: 256,
            min_user_key: min_k.to_vec(),
            max_user_key: max_k.to_vec(),
            min_seq: min_s,
            max_seq: max_s,
            entry_count: 10,
        }
    }

    #[test]
    fn constants_and_worst_case_add_file_bound() {
        assert_eq!(MANIFEST_MAGIC, u64::from_le_bytes(*b"STRATAMF"));
        let worst_case_add_file = 2 * MAX_USER_KEY_LEN + ADD_FILE_MIN_PAYLOAD_LEN;
        assert_eq!(worst_case_add_file, 33_554_485);
        assert!(worst_case_add_file <= MAX_MANIFEST_RECORD_SIZE);
        assert_eq!(MAX_MANIFEST_RECORD_SIZE, 33 * 1024 * 1024);
    }

    #[test]
    fn filename_and_current_parsers_are_strict() -> Result<()> {
        assert_eq!(manifest_file_name(1), "MANIFEST-000001");
        assert_eq!(manifest_file_name(1_234_567), "MANIFEST-1234567");
        assert_eq!(manifest_tmp_file_name(7), "MANIFEST-000007.tmp");

        assert_eq!(parse_manifest_id("MANIFEST-000001"), Some(1));
        assert_eq!(parse_manifest_id("MANIFEST-1234567"), Some(1_234_567));
        assert_eq!(parse_manifest_id("MANIFEST-000001.tmp"), None);
        assert_eq!(parse_manifest_id("MANIFEST-"), None);
        assert_eq!(parse_manifest_id("MANIFEST-+1"), None);
        assert_eq!(parse_manifest_id("MANIFEST--1"), None);
        assert_eq!(parse_manifest_id("MANIFEST-abc"), None);
        assert_eq!(
            parse_manifest_id("MANIFEST-99999999999999999999999999"),
            None
        );

        assert_eq!(parse_sst_id("000042.sst"), Some(42));
        assert_eq!(parse_sst_id("000042.sst.tmp"), None);
        assert_eq!(parse_sst_id(".sst"), None);
        assert_eq!(parse_sst_id("12a.sst"), None);

        assert_eq!(parse_wal_id("000009.wal"), Some(9));
        assert_eq!(parse_wal_id("000009.wal.tmp"), None);
        assert_eq!(parse_wal_id(".wal"), None);
        assert_eq!(parse_wal_id(" 9.wal"), None);

        assert_eq!(parse_current_contents("MANIFEST-000001")?, 1);
        assert_eq!(parse_current_contents("MANIFEST-000005\n")?, 5);

        for bad in [
            "",
            "\n",
            "MANIFEST-000001\r\n",
            "MANIFEST-000001\n\n",
            " MANIFEST-000001\n",
            "MANIFEST-000001 \n",
            "../MANIFEST-000001\n",
            "./MANIFEST-000001\n",
            "sub/MANIFEST-000001\n",
            "sub\\MANIFEST-000001\n",
            "MANIFEST-..1\n",
            "WRONG-000001\n",
            "MANIFEST-\n",
            "MANIFEST-12x\n",
            "MANIFEST-999999999999999999999999999\n",
        ] {
            assert!(
                matches!(parse_current_contents(bad), Err(StrataError::Corruption(_))),
                "expected corruption for CURRENT={bad:?}"
            );
        }

        let too_long = format!("MANIFEST-{}", "0".repeat(MAX_CURRENT_FILE_BYTES));
        assert!(matches!(
            parse_current_contents(&too_long),
            Err(StrataError::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn version_edit_roundtrip_all_variants() -> Result<()> {
        let edits = vec![
            VersionEdit::AddFile {
                level: 0,
                meta: sample_meta(1, b"", b"\x00\xff", 0, u64::MAX),
            },
            VersionEdit::RemoveFile {
                level: 2,
                file_id: 99,
            },
            VersionEdit::SetNextFileId(123),
            VersionEdit::SetNextSeq(456),
            VersionEdit::SetMinWalId(7),
        ];

        for edit in edits {
            let payload = edit.encode_payload()?;
            let decoded = VersionEdit::decode_payload(&payload)?;
            assert_eq!(decoded, edit);
        }
        Ok(())
    }

    #[test]
    fn version_edit_rejects_corrupt_payloads() -> Result<()> {
        // Empty payload.
        assert!(matches!(
            VersionEdit::decode_payload(&[]),
            Err(StrataError::Corruption(_))
        ));
        // Unknown tag.
        assert!(matches!(
            VersionEdit::decode_payload(&[99, 0, 0]),
            Err(StrataError::Corruption(_))
        ));

        // Trailing byte inside each variant.
        let edits = vec![
            VersionEdit::AddFile {
                level: 0,
                meta: sample_meta(1, b"a", b"b", 1, 2),
            },
            VersionEdit::RemoveFile {
                level: 1,
                file_id: 2,
            },
            VersionEdit::SetNextFileId(3),
            VersionEdit::SetNextSeq(4),
            VersionEdit::SetMinWalId(5),
        ];
        for edit in edits {
            let mut p = edit.encode_payload()?;
            p.push(0xAA);
            assert!(matches!(
                VersionEdit::decode_payload(&p),
                Err(StrataError::Corruption(_))
            ));
            p.pop();
            p.pop();
            assert!(matches!(
                VersionEdit::decode_payload(&p),
                Err(StrataError::Corruption(_))
            ));
        }

        // Invalid AddFile metadata (min_key > max_key, min_seq > max_seq, file_size < footer).
        let mut bad = sample_meta(1, b"z", b"a", 1, 2);
        assert!(matches!(
            VersionEdit::AddFile {
                level: 0,
                meta: bad.clone()
            }
            .encode_payload(),
            Err(StrataError::Corruption(_))
        ));
        bad = sample_meta(1, b"a", b"z", 5, 2);
        assert!(matches!(
            VersionEdit::AddFile {
                level: 0,
                meta: bad.clone()
            }
            .encode_payload(),
            Err(StrataError::Corruption(_))
        ));
        bad = sample_meta(1, b"a", b"z", 1, 2);
        bad.file_size = SST_FOOTER_SIZE as u64 - 1;
        assert!(matches!(
            VersionEdit::AddFile {
                level: 0,
                meta: bad
            }
            .encode_payload(),
            Err(StrataError::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn version_state_enforces_uniqueness_ordering_overlap_and_monotonicity() -> Result<()> {
        assert!(matches!(
            VersionState::new(1),
            Err(StrataError::Internal(_))
        ));
        let mut vs = VersionState::new(3)?;

        // L0 allows overlaps and sorts by file_id ASC.
        vs.apply_edit(VersionEdit::AddFile {
            level: 0,
            meta: sample_meta(5, b"a", b"z", 10, 20),
        })?;
        vs.apply_edit(VersionEdit::AddFile {
            level: 0,
            meta: sample_meta(2, b"m", b"n", 1, 5),
        })?;
        assert_eq!(
            vs.levels[0].iter().map(|m| m.file_id).collect::<Vec<_>>(),
            vec![2, 5]
        );

        // Duplicate file_id across levels rejected.
        assert!(matches!(
            vs.apply_edit(VersionEdit::AddFile {
                level: 1,
                meta: sample_meta(2, b"a", b"b", 1, 2),
            }),
            Err(StrataError::Corruption(_))
        ));

        // L1 sorts by (min_user_key ASC, file_id ASC) and rejects touching/overlapping closed ranges.
        vs.apply_edit(VersionEdit::AddFile {
            level: 1,
            meta: sample_meta(10, b"m", b"z", 1, 2),
        })?;
        vs.apply_edit(VersionEdit::AddFile {
            level: 1,
            meta: sample_meta(11, b"a", b"c", 1, 2),
        })?;
        assert_eq!(
            vs.levels[1].iter().map(|m| m.file_id).collect::<Vec<_>>(),
            vec![11, 10]
        );
        // Touching endpoint "c" overlaps closed range [a, c].
        assert!(matches!(
            vs.apply_edit(VersionEdit::AddFile {
                level: 1,
                meta: sample_meta(12, b"c", b"d", 1, 2),
            }),
            Err(StrataError::Corruption(_))
        ));

        // Removing non-existent file rejected.
        assert!(matches!(
            vs.apply_edit(VersionEdit::RemoveFile {
                level: 1,
                file_id: 999
            }),
            Err(StrataError::Corruption(_))
        ));
        vs.apply_edit(VersionEdit::RemoveFile {
            level: 1,
            file_id: 11,
        })?;

        // Watermark regressions rejected.
        vs.apply_edit(VersionEdit::SetNextFileId(50))?;
        assert!(matches!(
            vs.apply_edit(VersionEdit::SetNextFileId(49)),
            Err(StrataError::Corruption(_))
        ));
        vs.apply_edit(VersionEdit::SetNextSeq(100))?;
        assert!(matches!(
            vs.apply_edit(VersionEdit::SetNextSeq(99)),
            Err(StrataError::Corruption(_))
        ));
        vs.apply_edit(VersionEdit::SetMinWalId(10))?;
        assert!(matches!(
            vs.apply_edit(VersionEdit::SetMinWalId(9)),
            Err(StrataError::Corruption(_))
        ));
        assert_eq!(vs.level_bytes(0), 512);
        assert_eq!(vs.level_bytes(1), 256);
        assert_eq!(vs.all_file_ids(), HashSet::from([2, 5, 10]));
        Ok(())
    }

    #[test]
    fn manifest_commit_load_and_corruption_detection() -> Result<()> {
        let dir = TempDir::new("commit_load");

        // Empty directory returns Ok(None).
        assert!(Manifest::load(dir.path(), 4)?.is_none());

        // Only .tmp files with missing CURRENT still returns Ok(None).
        fs::write(dir.path().join("MANIFEST-000001.tmp"), b"aborted")?;
        assert!(Manifest::load(dir.path(), 4)?.is_none());

        // Commit snapshot 1.
        let mut state = VersionState::new(4)?;
        state.next_file_id = 10;
        state.next_seq = 50;
        state.min_wal_id = 3;
        state.apply_edit(VersionEdit::AddFile {
            level: 0,
            meta: sample_meta(4, b"a", b"m", 1, 20),
        })?;
        state.apply_edit(VersionEdit::AddFile {
            level: 1,
            meta: sample_meta(6, b"a", b"d", 1, 10),
        })?;
        let id1 = Manifest::commit_snapshot(dir.path(), &mut state, None)?;
        assert_eq!(id1, 10);
        assert_eq!(state.next_file_id, 11);

        let (loaded, loaded_id) = Manifest::load(dir.path(), 4)?.expect("manifest exists");
        assert_eq!(loaded_id, id1);
        assert_eq!(loaded, state);

        // Commit snapshot 2; superseded MANIFEST-000010 should be cleaned up.
        state.next_seq = 80;
        state.min_wal_id = 5;
        let id2 = Manifest::commit_snapshot(dir.path(), &mut state, Some(id1))?;
        assert_eq!(id2, 11);
        assert!(!dir.path().join(manifest_file_name(id1)).exists());
        assert!(dir.path().join(manifest_file_name(id2)).exists());

        // Corrupt active manifest: bit flip, truncation, bad magic, bad version, bad length.
        let mpath = dir.path().join(manifest_file_name(id2));
        let valid = fs::read(&mpath)?;

        let mut flipped = valid.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        fs::write(&mpath, &flipped)?;
        assert!(matches!(
            Manifest::load(dir.path(), 4),
            Err(StrataError::Corruption(_))
        ));

        let truncated = valid[..valid.len() - 3].to_vec();
        fs::write(&mpath, &truncated)?;
        assert!(matches!(
            Manifest::load(dir.path(), 4),
            Err(StrataError::Corruption(_))
        ));

        let mut bad_magic = valid.clone();
        bad_magic[0] ^= 0xFF;
        fs::write(&mpath, &bad_magic)?;
        assert!(matches!(
            Manifest::load(dir.path(), 4),
            Err(StrataError::Corruption(_))
        ));

        let mut bad_ver = valid.clone();
        bad_ver[8] = 99;
        fs::write(&mpath, &bad_ver)?;
        assert!(matches!(
            Manifest::load(dir.path(), 4),
            Err(StrataError::Corruption(_))
        ));

        let mut bad_len = valid[..MANIFEST_HEADER_SIZE].to_vec();
        bad_len.extend_from_slice(&(u32::MAX).to_le_bytes());
        bad_len.extend_from_slice(&0u32.to_le_bytes());
        fs::write(&mpath, &bad_len)?;
        assert!(matches!(
            Manifest::load(dir.path(), 4),
            Err(StrataError::Corruption(_))
        ));

        // Restore valid manifest, then remove CURRENT -> must return Corruption.
        fs::write(&mpath, &valid)?;
        fs::remove_file(dir.path().join(CURRENT_FILE_NAME))?;
        assert!(matches!(
            Manifest::load(dir.path(), 4),
            Err(StrataError::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn missing_current_detects_sst_and_wal_files() -> Result<()> {
        for filename in [sst_file_name(1), wal_file_name(1)] {
            let dir = TempDir::new("missing_cur");
            fs::write(dir.path().join(filename), b"data")?;
            assert!(matches!(
                Manifest::load(dir.path(), 4),
                Err(StrataError::Corruption(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn cleanup_orphans_removes_only_obsolete_files() -> Result<()> {
        let dir = TempDir::new("cleanup");
        let mut state = VersionState::new(4)?;
        state.next_file_id = 20;
        state.min_wal_id = 5;
        state.apply_edit(VersionEdit::AddFile {
            level: 0,
            meta: sample_meta(10, b"a", b"z", 1, 5),
        })?;
        let active_id = 15;

        // Files that must be deleted.
        fs::write(dir.path().join("000099.sst.tmp"), b"tmp")?;
        fs::write(dir.path().join("CURRENT.tmp"), b"tmp")?;
        fs::write(dir.path().join(sst_file_name(11)), b"orphan-sst")?;
        fs::write(dir.path().join(manifest_file_name(14)), b"old-manifest")?;
        fs::write(dir.path().join(wal_file_name(4)), b"old-wal")?;

        // Files that must be preserved.
        fs::write(dir.path().join(sst_file_name(10)), b"live-sst")?;
        fs::write(dir.path().join(manifest_file_name(active_id)), b"active")?;
        fs::write(dir.path().join(CURRENT_FILE_NAME), b"MANIFEST-000015\n")?;
        fs::write(dir.path().join(wal_file_name(5)), b"keep-wal")?;
        fs::write(dir.path().join("README.txt"), b"unrelated")?;

        let report = cleanup_orphans(dir.path(), &state, active_id)?;
        assert_eq!(report.tmp_files, 2);
        assert_eq!(report.sst_files, 1);
        assert_eq!(report.manifest_files, 1);
        assert_eq!(report.wal_files, 1);
        assert_eq!(report.total_removed(), 5);

        assert!(dir.path().join(sst_file_name(10)).exists());
        assert!(dir.path().join(manifest_file_name(active_id)).exists());
        assert!(dir.path().join(CURRENT_FILE_NAME).exists());
        assert!(dir.path().join(wal_file_name(5)).exists());
        assert!(dir.path().join("README.txt").exists());
        Ok(())
    }

    fn build_raw_manifest(framed_records: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&MANIFEST_MAGIC.to_le_bytes());
        out.extend_from_slice(&MANIFEST_FORMAT_VERSION.to_le_bytes());
        for rec in framed_records {
            out.extend_from_slice(rec);
        }
        let count = framed_records.len() as u64;
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&MANIFEST_FOOTER_MAGIC.to_le_bytes());
        let snap_crc = crc32c(&out);
        out.extend_from_slice(&snap_crc.to_le_bytes());
        out
    }

    fn frame_raw_payload(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(MANIFEST_RECORD_HEADER_SIZE + payload.len());
        let len = u32::try_from(payload.len()).expect("payload fits in u32");
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&crc32c(payload).to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn sample_two_sst_state() -> Result<VersionState> {
        let mut state = VersionState::new(4)?;
        state.next_file_id = 10;
        state.next_seq = 50;
        state.min_wal_id = 3;
        state.apply_edit(VersionEdit::AddFile {
            level: 0,
            meta: sample_meta(4, b"a", b"m", 1, 20),
        })?;
        state.apply_edit(VersionEdit::AddFile {
            level: 1,
            meta: sample_meta(6, b"a", b"d", 1, 10),
        })?;
        Ok(state)
    }

    #[test]
    fn every_byte_truncation_and_trailing_bytes_rejected() -> Result<()> {
        assert_eq!(MANIFEST_FOOTER_MAGIC, u64::from_le_bytes(*b"STRATMFE"));
        assert_eq!(MANIFEST_FOOTER_SIZE, 20);

        // Empty DB snapshot: 12 B header + 3 * (8 + 9) B mandatory edits + 20 B footer = 83 B.
        let empty = VersionState::new(4)?;
        let empty_bytes = encode_manifest_snapshot(&empty, 2)?;
        assert_eq!(empty_bytes.len(), 83);
        let decoded_empty = decode_manifest_reader(
            std::io::Cursor::new(&empty_bytes),
            empty_bytes.len() as u64,
            4,
            1,
        )?;
        assert_eq!(decoded_empty.next_file_id, 2);
        for cut in 0..empty_bytes.len() {
            let slice = &empty_bytes[..cut];
            assert!(
                matches!(
                    decode_manifest_reader(std::io::Cursor::new(slice), slice.len() as u64, 4, 1),
                    Err(StrataError::Corruption(_))
                ),
                "empty manifest truncation at offset {cut} should fail"
            );
        }

        // 2-SST snapshot: every byte offset 0..valid.len() and trailing +1/+16 bytes must fail.
        let dir = TempDir::new("trunc_all");
        let mut state = sample_two_sst_state()?;
        let active_id = Manifest::commit_snapshot(dir.path(), &mut state, None)?;
        let mpath = dir.path().join(manifest_file_name(active_id));
        let valid = fs::read(&mpath)?;

        for cut in 0..valid.len() {
            let slice = &valid[..cut];
            assert!(
                matches!(
                    decode_manifest_reader(
                        std::io::Cursor::new(slice),
                        slice.len() as u64,
                        4,
                        active_id
                    ),
                    Err(StrataError::Corruption(_))
                ),
                "truncation at byte {cut}/{} should return Corruption",
                valid.len()
            );
        }
        // Spot-check on disk via Manifest::load after each record boundary offset.
        let mut pos = MANIFEST_HEADER_SIZE;
        while pos < valid.len() - MANIFEST_FOOTER_SIZE {
            let rec_len =
                u32::from_le_bytes([valid[pos], valid[pos + 1], valid[pos + 2], valid[pos + 3]])
                    as usize;
            pos += MANIFEST_RECORD_HEADER_SIZE + rec_len;
            fs::write(&mpath, &valid[..pos])?;
            assert!(
                matches!(
                    Manifest::load(dir.path(), 4),
                    Err(StrataError::Corruption(_))
                ),
                "disk record-boundary truncation at offset {pos} should fail"
            );
        }
        for extra_len in [1usize, 16usize] {
            let mut extended = valid.clone();
            extended.resize(valid.len() + extra_len, 0xAB);
            fs::write(&mpath, &extended)?;
            assert!(matches!(
                Manifest::load(dir.path(), 4),
                Err(StrataError::Corruption(_))
            ));
        }
        // Restore valid manifest and verify it loads cleanly.
        fs::write(&mpath, &valid)?;
        assert_eq!(Manifest::load(dir.path(), 4)?.unwrap().0, state);
        Ok(())
    }

    #[test]
    fn every_bit_flip_in_manifest_rejected() -> Result<()> {
        let state = sample_two_sst_state()?;
        let valid = encode_manifest_snapshot(&state, 11)?;
        for byte_idx in 0..valid.len() {
            for bit in 0..8u8 {
                let mut mutated = valid.clone();
                mutated[byte_idx] ^= 1 << bit;
                assert!(
                    matches!(
                        decode_manifest_reader(
                            std::io::Cursor::new(&mutated),
                            mutated.len() as u64,
                            4,
                            10
                        ),
                        Err(StrataError::Corruption(_))
                    ),
                    "bit flip at byte {byte_idx} bit {bit} should return Corruption"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn unknown_tags_with_valid_record_and_footer_crc_rejected() -> Result<()> {
        let base = vec![
            frame_raw_payload(&VersionEdit::SetNextFileId(5).encode_payload()?),
            frame_raw_payload(&VersionEdit::SetNextSeq(10).encode_payload()?),
            frame_raw_payload(&VersionEdit::SetMinWalId(1).encode_payload()?),
        ];
        for bad_tag in [0u8, 6u8, 0xFFu8] {
            let mut records = base.clone();
            records.push(frame_raw_payload(&[bad_tag, 0, 0, 0, 0]));
            let raw = build_raw_manifest(&records);
            assert!(
                matches!(
                    decode_manifest_reader(std::io::Cursor::new(&raw), raw.len() as u64, 4, 1),
                    Err(StrataError::Corruption(_))
                ),
                "tag {bad_tag} must be rejected even with valid record and footer CRC"
            );
        }
        Ok(())
    }

    #[test]
    fn missing_and_duplicate_mandatory_edits_rejected() -> Result<()> {
        let r_next_id = frame_raw_payload(&VersionEdit::SetNextFileId(5).encode_payload()?);
        let r_next_seq = frame_raw_payload(&VersionEdit::SetNextSeq(10).encode_payload()?);
        let r_min_wal = frame_raw_payload(&VersionEdit::SetMinWalId(1).encode_payload()?);
        let r_add = frame_raw_payload(
            &VersionEdit::AddFile {
                level: 0,
                meta: sample_meta(2, b"a", b"b", 1, 2),
            }
            .encode_payload()?,
        );

        let cases = vec![
            // Missing each mandatory edit (padded with AddFile so count >= 3).
            vec![r_next_seq.clone(), r_min_wal.clone(), r_add.clone()],
            vec![r_next_id.clone(), r_min_wal.clone(), r_add.clone()],
            vec![r_next_id.clone(), r_next_seq.clone(), r_add],
            // Duplicate each mandatory edit.
            vec![
                r_next_id.clone(),
                r_next_id.clone(),
                r_next_seq.clone(),
                r_min_wal.clone(),
            ],
            vec![
                r_next_id.clone(),
                r_next_seq.clone(),
                r_next_seq.clone(),
                r_min_wal.clone(),
            ],
            vec![r_next_id, r_next_seq, r_min_wal.clone(), r_min_wal],
        ];
        for (idx, records) in cases.into_iter().enumerate() {
            let raw = build_raw_manifest(&records);
            assert!(
                matches!(
                    decode_manifest_reader(std::io::Cursor::new(&raw), raw.len() as u64, 4, 1),
                    Err(StrataError::Corruption(_))
                ),
                "mandatory edit case {idx} should return Corruption"
            );
        }
        Ok(())
    }

    #[test]
    fn cross_field_invariants_enforced() -> Result<()> {
        // active_manifest_id == 0 rejected even with valid snapshot.
        let valid_empty = encode_manifest_snapshot(&VersionState::new(4)?, 2)?;
        assert!(matches!(
            decode_manifest_reader(
                std::io::Cursor::new(&valid_empty),
                valid_empty.len() as u64,
                4,
                0
            ),
            Err(StrataError::Corruption(_))
        ));

        // meta.file_id == active_manifest_id rejected.
        let mut bad_sst = VersionState::new(4)?;
        bad_sst.apply_edit(VersionEdit::AddFile {
            level: 0,
            meta: sample_meta(5, b"a", b"b", 1, 2),
        })?;
        let raw_bad_sst = encode_manifest_snapshot(&bad_sst, 10)?;
        assert!(matches!(
            decode_manifest_reader(
                std::io::Cursor::new(&raw_bad_sst),
                raw_bad_sst.len() as u64,
                4,
                5
            ),
            Err(StrataError::Corruption(_))
        ));

        // min_wal_id > next_file_id rejected.
        let mut bad_wal = VersionState::new(4)?;
        bad_wal.min_wal_id = 11;
        let raw_bad_wal = encode_manifest_snapshot(&bad_wal, 10)?;
        assert!(matches!(
            decode_manifest_reader(
                std::io::Cursor::new(&raw_bad_wal),
                raw_bad_wal.len() as u64,
                4,
                5
            ),
            Err(StrataError::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn sparse_64mib_manifest_rejected_without_large_allocation() -> Result<()> {
        let dir = TempDir::new("sparse_64m");
        let sparse_len = 64 * 1024 * 1024u64;
        let mpath = dir.path().join(manifest_file_name(1));
        fs::write(dir.path().join(CURRENT_FILE_NAME), b"MANIFEST-000001\n")?;

        // Case 1: valid header + zero-filled sparse 64 MiB (invalid footer magic).
        {
            let f = File::create(&mpath)?;
            f.set_len(sparse_len)?;
            let mut f = OpenOptions::new().write(true).open(&mpath)?;
            f.write_all(&MANIFEST_MAGIC.to_le_bytes())?;
            f.write_all(&MANIFEST_FORMAT_VERSION.to_le_bytes())?;
        }
        assert!(matches!(
            Manifest::load(dir.path(), 4),
            Err(StrataError::Corruption(_))
        ));

        // Case 2: valid header + crafted footer + oversized record payload_len = MAX + 1.
        {
            let mut f = OpenOptions::new().write(true).open(&mpath)?;
            f.seek(SeekFrom::Start(MANIFEST_HEADER_SIZE as u64))?;
            let bad_payload_len = (MAX_MANIFEST_RECORD_SIZE + 1) as u32;
            f.write_all(&bad_payload_len.to_le_bytes())?;
            f.write_all(&0u32.to_le_bytes())?;
            f.seek(SeekFrom::Start(sparse_len - MANIFEST_FOOTER_SIZE as u64))?;
            f.write_all(&3u64.to_le_bytes())?;
            f.write_all(&MANIFEST_FOOTER_MAGIC.to_le_bytes())?;
            f.write_all(&0u32.to_le_bytes())?;
        }
        assert!(matches!(
            Manifest::load(dir.path(), 4),
            Err(StrataError::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn post_commit_sync_error_preserves_superseded_manifest_and_advances_watermark() -> Result<()> {
        let dir = TempDir::new("post_commit_sync");
        let mut state = sample_two_sst_state()?;
        let id1 = Manifest::commit_snapshot(dir.path(), &mut state, None)?;

        state.next_seq = 90;
        state.min_wal_id = 4;
        let err = Manifest::commit_snapshot_with_sync(dir.path(), &mut state, Some(id1), &|_| {
            Err(StrataError::Io("injected post-commit sync_dir".to_string()))
        });
        match err {
            Err(ManifestCommitError::PostCommitSync {
                manifest_id,
                next_file_id,
                ..
            }) => {
                assert_eq!(manifest_id, id1 + 1);
                assert_eq!(next_file_id, id1 + 2);
                assert_eq!(state.next_file_id, next_file_id);
                // Superseded MANIFEST must still exist when post-commit sync fails.
                assert!(dir.path().join(manifest_file_name(id1)).exists());
                assert!(dir.path().join(manifest_file_name(manifest_id)).exists());
                let (loaded, loaded_id) = Manifest::load(dir.path(), 4)?.expect("manifest exists");
                assert_eq!(loaded_id, manifest_id);
                assert_eq!(loaded, state);
            }
            other => panic!("expected PostCommitSync, got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn commit_snapshot_validates_full_version_state_before_writing() {
        let dir = TempDir::new("precommit_validate");

        // Duplicate file_id across levels.
        let mut dup = VersionState::new(4).unwrap();
        dup.next_file_id = 10;
        dup.levels[0].push(sample_meta(2, b"a", b"b", 1, 2));
        dup.levels[1].push(sample_meta(2, b"c", b"d", 1, 2));
        assert!(matches!(
            Manifest::commit_snapshot(dir.path(), &mut dup, None),
            Err(ManifestCommitError::PreCommit(_))
        ));

        // L1+ overlapping ranges.
        let mut overlap = VersionState::new(4).unwrap();
        overlap.next_file_id = 10;
        overlap.levels[1].push(sample_meta(2, b"a", b"f", 1, 2));
        overlap.levels[1].push(sample_meta(3, b"e", b"z", 1, 2));
        assert!(matches!(
            Manifest::commit_snapshot(dir.path(), &mut overlap, None),
            Err(ManifestCommitError::PreCommit(_))
        ));

        // L1+ touching endpoints.
        let mut touching = VersionState::new(4).unwrap();
        touching.next_file_id = 10;
        touching.levels[1].push(sample_meta(2, b"a", b"m", 1, 2));
        touching.levels[1].push(sample_meta(3, b"m", b"z", 1, 2));
        assert!(matches!(
            Manifest::commit_snapshot(dir.path(), &mut touching, None),
            Err(ManifestCommitError::PreCommit(_))
        ));

        // min_wal_id > next_file_id_after.
        let mut bad_wal = VersionState::new(4).unwrap();
        bad_wal.next_file_id = 10;
        bad_wal.min_wal_id = 12;
        assert!(matches!(
            Manifest::commit_snapshot(dir.path(), &mut bad_wal, None),
            Err(ManifestCommitError::PreCommit(_))
        ));

        // levels.len() < 2.
        let mut too_few = VersionState {
            levels: vec![Vec::new()],
            next_file_id: 2,
            next_seq: 0,
            min_wal_id: 0,
        };
        assert!(matches!(
            Manifest::commit_snapshot(dir.path(), &mut too_few, None),
            Err(ManifestCommitError::PreCommit(_))
        ));

        // Nothing may have been written to disk.
        assert!(!dir.path().join(CURRENT_FILE_NAME).exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn canonical_filename_parsing_and_orphan_cleanup() -> Result<()> {
        // Non-canonical aliases rejected.
        for bad in ["MANIFEST-1", "MANIFEST-0000001", "MANIFEST-00001"] {
            assert_eq!(parse_manifest_id(bad), None, "should reject {bad}");
        }
        for bad in ["12.sst", "0000012.sst", "00012.sst"] {
            assert_eq!(parse_sst_id(bad), None, "should reject {bad}");
        }
        for bad in ["2.wal", "0000002.wal", "00002.wal"] {
            assert_eq!(parse_wal_id(bad), None, "should reject {bad}");
        }
        for bad in [
            "MANIFEST-1\n",
            "MANIFEST-0000001\n",
            "MANIFEST-000000\n",
            "MANIFEST-000000",
        ] {
            assert!(
                matches!(parse_current_contents(bad), Err(StrataError::Corruption(_))),
                "CURRENT={bad:?} should be rejected"
            );
        }

        // Canonical ID 0 remains parseable so orphans like MANIFEST-000000 are cleaned up.
        assert_eq!(parse_manifest_id("MANIFEST-000000"), Some(0));
        assert_eq!(parse_sst_id("000000.sst"), Some(0));
        assert_eq!(parse_wal_id("000000.wal"), Some(0));

        let dir = TempDir::new("canonical_cleanup");
        let mut state = VersionState::new(4)?;
        state.next_file_id = 10;
        state.min_wal_id = 3;
        fs::write(dir.path().join("MANIFEST-000000"), b"orphan-zero")?;
        fs::write(dir.path().join("MANIFEST-000005"), b"active")?;
        fs::write(dir.path().join("MANIFEST-15"), b"non-canonical")?;
        fs::write(dir.path().join("12.sst"), b"non-canonical")?;
        fs::write(dir.path().join("2.wal"), b"non-canonical")?;

        let report = cleanup_orphans(dir.path(), &state, 5)?;
        assert_eq!(report.manifest_files, 1);
        assert_eq!(report.total_removed(), 1);
        assert!(!dir.path().join("MANIFEST-000000").exists());
        assert!(dir.path().join("MANIFEST-000005").exists());
        assert!(dir.path().join("MANIFEST-15").exists());
        assert!(dir.path().join("12.sst").exists());
        assert!(dir.path().join("2.wal").exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn non_regular_files_rejected_cleanly() -> Result<()> {
        use std::os::unix::fs::symlink;

        // CURRENT is a directory.
        let dir1 = TempDir::new("cur_dir");
        fs::create_dir(dir1.path().join(CURRENT_FILE_NAME))?;
        assert!(matches!(
            Manifest::load(dir1.path(), 4),
            Err(StrataError::Corruption(_))
        ));

        // CURRENT is a dangling symlink.
        let dir2 = TempDir::new("cur_dangling");
        symlink(
            dir2.path().join("does-not-exist"),
            dir2.path().join(CURRENT_FILE_NAME),
        )?;
        assert!(matches!(
            Manifest::load(dir2.path(), 4),
            Err(StrataError::Corruption(_))
        ));

        // CURRENT is a symlink to a valid file.
        let dir3 = TempDir::new("cur_sym");
        fs::write(dir3.path().join("real_cur"), b"MANIFEST-000001\n")?;
        symlink(
            dir3.path().join("real_cur"),
            dir3.path().join(CURRENT_FILE_NAME),
        )?;
        assert!(matches!(
            Manifest::load(dir3.path(), 4),
            Err(StrataError::Corruption(_))
        ));

        // MANIFEST-000001 is a directory.
        let dir4 = TempDir::new("man_dir");
        fs::write(dir4.path().join(CURRENT_FILE_NAME), b"MANIFEST-000001\n")?;
        fs::create_dir(dir4.path().join(manifest_file_name(1)))?;
        assert!(matches!(
            Manifest::load(dir4.path(), 4),
            Err(StrataError::Corruption(_))
        ));

        // MANIFEST-000001 is a symlink to a valid manifest.
        let dir5 = TempDir::new("man_sym");
        let empty = encode_manifest_snapshot(&VersionState::new(4)?, 2)?;
        fs::write(dir5.path().join("real_man"), &empty)?;
        fs::write(dir5.path().join(CURRENT_FILE_NAME), b"MANIFEST-000001\n")?;
        symlink(
            dir5.path().join("real_man"),
            dir5.path().join(manifest_file_name(1)),
        )?;
        assert!(matches!(
            Manifest::load(dir5.path(), 4),
            Err(StrataError::Corruption(_))
        ));
        Ok(())
    }
}
