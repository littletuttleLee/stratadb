use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use strata_common::{Result, StrataError};

use crate::checksum::crc32c;
use crate::key::{KeyKind, SequenceNumber, MAX_USER_KEY_LEN};
use crate::manifest::open_regular_file_checked;

/// Fixed WAL frame header size: `payload_len (4) + crc32c (4)`.
pub const WAL_HEADER_SIZE: usize = 8;

/// Minimum WAL payload size: `kind (1) + seq (8) + key_len (4) + val_len (4)`.
pub const WAL_RECORD_OVERHEAD: usize = 1 + 8 + 4 + 4; // 17

/// Maximum value byte length across WAL and SSTable Data blocks (48 MiB).
pub const MAX_VALUE_LEN: usize = 48 * 1024 * 1024;

/// Maximum valid WAL payload size (64 MiB + 17 B, ADR 0002 §1.1).
pub const MAX_WAL_RECORD_SIZE: usize = MAX_USER_KEY_LEN + MAX_VALUE_LEN + WAL_RECORD_OVERHEAD;

/// Returns the canonical WAL segment filename (`{:06}.wal`, ADR 0002 §1.2).
pub fn wal_file_name(wal_id: u64) -> String {
    format!("{wal_id:06}.wal")
}

/// Fsyncs a directory entry update (rename/create/remove) for crash durability.
#[cfg(unix)]
pub fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// No-op directory fsync on non-Unix platforms.
#[cfg(not(unix))]
pub fn sync_dir(_dir: &Path) -> Result<()> {
    Ok(())
}

/// Returns the parent directory of `path`, mapping an empty parent to `"."`.
pub(crate) fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Single logical mutation persisted in a WAL segment.
///
/// Wire format (all multi-byte integers LE):
/// `[payload_len: u32][crc32c: u32][kind: u8][seq: u64][key_len: u32][key][val_len: u32][val]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalRecord {
    pub seq: SequenceNumber,
    pub kind: KeyKind,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

impl WalRecord {
    /// Constructs a `Put` WAL record.
    pub fn put(seq: SequenceNumber, key: Vec<u8>, value: Vec<u8>) -> Self {
        Self {
            seq,
            kind: KeyKind::Put,
            key,
            value,
        }
    }

    /// Constructs a `Delete` tombstone WAL record with an empty value.
    pub fn delete(seq: SequenceNumber, key: Vec<u8>) -> Self {
        Self {
            seq,
            kind: KeyKind::Delete,
            key,
            value: Vec::new(),
        }
    }

    /// Validates writer-side invariants (`key.len() <= MAX_USER_KEY_LEN`,
    /// `value.len() <= MAX_VALUE_LEN`, `Delete => value.is_empty()`).
    pub fn validate(&self) -> Result<()> {
        if self.key.len() > MAX_USER_KEY_LEN {
            return Err(StrataError::Internal(format!(
                "WAL key exceeds MAX_USER_KEY_LEN: {} > {MAX_USER_KEY_LEN}",
                self.key.len()
            )));
        }
        if self.value.len() > MAX_VALUE_LEN {
            return Err(StrataError::Internal(format!(
                "WAL value exceeds MAX_VALUE_LEN: {} > {MAX_VALUE_LEN}",
                self.value.len()
            )));
        }
        if self.kind == KeyKind::Delete && !self.value.is_empty() {
            return Err(StrataError::Internal(
                "WAL delete tombstone must have an empty value".to_string(),
            ));
        }
        Ok(())
    }

    /// Exact payload length (`17 + key.len() + value.len()`), checked for overflow.
    pub fn encoded_payload_len(&self) -> Result<usize> {
        let len = WAL_RECORD_OVERHEAD
            .checked_add(self.key.len())
            .and_then(|n| n.checked_add(self.value.len()))
            .ok_or_else(|| StrataError::Internal("WAL record length overflow".to_string()))?;
        if len > MAX_WAL_RECORD_SIZE {
            return Err(StrataError::Internal(format!(
                "WAL record payload exceeds MAX_WAL_RECORD_SIZE: {len} > {MAX_WAL_RECORD_SIZE}"
            )));
        }
        Ok(len)
    }

    /// Encodes header + payload into a newly allocated frame buffer.
    pub fn encode_frame(&self) -> Result<Vec<u8>> {
        let payload_len = self.encoded_payload_len()?;
        let mut out = Vec::with_capacity(WAL_HEADER_SIZE + payload_len);
        self.encode_frame_into(&mut out)?;
        Ok(out)
    }

    /// Appends header + payload to `out` (calls [`Self::validate`] first).
    pub fn encode_frame_into(&self, out: &mut Vec<u8>) -> Result<()> {
        self.validate()?;
        let payload_len = self.encoded_payload_len()?;
        let payload_len_u32 = u32::try_from(payload_len).map_err(|_| {
            StrataError::Internal("WAL payload length exceeds u32::MAX".to_string())
        })?;
        let key_len_u32 = u32::try_from(self.key.len())
            .map_err(|_| StrataError::Internal("WAL key length exceeds u32::MAX".to_string()))?;
        let val_len_u32 = u32::try_from(self.value.len())
            .map_err(|_| StrataError::Internal("WAL value length exceeds u32::MAX".to_string()))?;

        let frame_start = out.len();
        out.reserve(WAL_HEADER_SIZE + payload_len);
        out.extend_from_slice(&payload_len_u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // CRC placeholder
        let payload_start = out.len();
        out.push(self.kind.as_u8());
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&key_len_u32.to_le_bytes());
        out.extend_from_slice(&self.key);
        out.extend_from_slice(&val_len_u32.to_le_bytes());
        out.extend_from_slice(&self.value);

        let crc = crc32c(&out[payload_start..]);
        out[frame_start + 4..frame_start + 8].copy_from_slice(&crc.to_le_bytes());
        Ok(())
    }

    /// Decodes a CRC-verified WAL payload slice; returns [`StrataError::Corruption`] on any violation.
    pub fn decode_payload(payload: &[u8]) -> Result<Self> {
        if payload.len() < WAL_RECORD_OVERHEAD {
            return Err(StrataError::Corruption(format!(
                "WAL payload too short: {} < {WAL_RECORD_OVERHEAD}",
                payload.len()
            )));
        }
        let kind = KeyKind::from_u8(payload[0])?;
        let seq = u64::from_le_bytes([
            payload[1], payload[2], payload[3], payload[4], payload[5], payload[6], payload[7],
            payload[8],
        ]);
        let key_len =
            u32::from_le_bytes([payload[9], payload[10], payload[11], payload[12]]) as usize;
        if key_len > MAX_USER_KEY_LEN {
            return Err(StrataError::Corruption(format!(
                "WAL key length exceeds MAX_USER_KEY_LEN: {key_len} > {MAX_USER_KEY_LEN}"
            )));
        }
        let val_len_off = 13usize
            .checked_add(key_len)
            .ok_or_else(|| StrataError::Corruption("WAL key length offset overflow".to_string()))?;
        let val_start = val_len_off
            .checked_add(4)
            .ok_or_else(|| StrataError::Corruption("WAL value offset overflow".to_string()))?;
        if payload.len() < val_start {
            return Err(StrataError::Corruption(format!(
                "truncated WAL payload before value length: need {val_start}, got {}",
                payload.len()
            )));
        }
        let val_len = u32::from_le_bytes([
            payload[val_len_off],
            payload[val_len_off + 1],
            payload[val_len_off + 2],
            payload[val_len_off + 3],
        ]) as usize;
        if val_len > MAX_VALUE_LEN {
            return Err(StrataError::Corruption(format!(
                "WAL value length exceeds MAX_VALUE_LEN: {val_len} > {MAX_VALUE_LEN}"
            )));
        }
        let expected = WAL_RECORD_OVERHEAD
            .checked_add(key_len)
            .and_then(|n| n.checked_add(val_len));
        if expected != Some(payload.len()) {
            return Err(StrataError::Corruption(format!(
                "WAL payload length mismatch: expected {expected:?}, got {}",
                payload.len()
            )));
        }
        if kind == KeyKind::Delete && val_len != 0 {
            return Err(StrataError::Corruption(format!(
                "WAL delete tombstone has non-zero value length: {val_len}"
            )));
        }
        Ok(Self {
            seq,
            kind,
            key: payload[13..val_len_off].to_vec(),
            value: payload[val_start..].to_vec(),
        })
    }
}

/// Explicit sequence-number cutoff controlling which valid WAL records are replayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayFilter {
    /// Replay every valid record, including `seq == 0`.
    All,
    /// Skip records with `seq <= max_flushed_seq` (inclusive cutoff from flushed SSTables).
    AfterInclusive(SequenceNumber),
    /// Skip records with `seq < min_seq` (exclusive cutoff from Manifest `SetNextSeq`).
    FromInclusive(SequenceNumber),
}

impl ReplayFilter {
    /// Returns `true` if a record with `seq` should be returned in [`WalReplayResult::records`].
    #[inline]
    pub const fn should_replay(self, seq: SequenceNumber) -> bool {
        match self {
            Self::All => true,
            Self::AfterInclusive(max_flushed) => seq > max_flushed,
            Self::FromInclusive(min_seq) => seq >= min_seq,
        }
    }
}

/// Outcome of scanning (and optionally truncating) a WAL segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalReplayResult {
    /// Valid records passing `filter`, in log order.
    pub records: Vec<WalRecord>,
    /// Byte offset immediately after the last valid CRC-verified record.
    pub valid_end: u64,
    /// Number of torn EOF tail bytes detected (`file_len - valid_end`).
    pub truncated_bytes: u64,
    /// Total valid records parsed (including those skipped by `filter`).
    pub total_records: u64,
    /// Valid records skipped because `filter.should_replay(rec.seq) == false`.
    pub skipped_records: u64,
    /// Maximum `seq` observed across **all** valid records in the segment (`None` if 0 records).
    pub max_seq: Option<SequenceNumber>,
}

impl WalReplayResult {
    /// Advances `base_next_seq` past `self.max_seq`, checking for `u64::MAX` overflow.
    pub fn checked_next_seq(&self, base_next_seq: SequenceNumber) -> Result<SequenceNumber> {
        match self.max_seq {
            Some(max_s) => {
                let candidate = max_s.checked_add(1).ok_or_else(|| {
                    StrataError::Internal("WAL sequence number overflow".to_string())
                })?;
                Ok(base_next_seq.max(candidate))
            }
            None => Ok(base_next_seq),
        }
    }

    /// Saturating variant for callers that only need a non-panicking lower bound.
    pub fn saturating_next_seq(&self, base_next_seq: SequenceNumber) -> SequenceNumber {
        match self.max_seq {
            Some(max_s) => base_next_seq.max(max_s.saturating_add(1)),
            None => base_next_seq,
        }
    }
}

/// Sequential, read-only WAL segment reader.
pub struct WalReader {
    reader: BufReader<File>,
    file_len: u64,
    offset: u64,
    finished: bool,
}

impl WalReader {
    /// Opens a WAL segment read-only from offset `0`.
    pub fn open(path: &Path) -> Result<Self> {
        let label = format!("WAL file {}", path.display());
        let file = open_regular_file_checked(path, &label)?.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("WAL file not found: {}", path.display()),
            )
        })?;
        let file_len = file.metadata()?.len();
        Ok(Self {
            reader: BufReader::new(file),
            file_len,
            offset: 0,
            finished: false,
        })
    }

    /// Returns the total byte length of the segment captured at `open()`.
    pub fn file_len(&self) -> u64 {
        self.file_len
    }

    /// Returns the byte offset immediately after the last valid record read.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// Reads and strictly validates the next WAL record.
    ///
    /// - Returns `Ok(None)` on clean EOF OR torn EOF tail (`offset < file_len`).
    /// - Returns `Err(StrataError::Corruption)` on bad `payload_len`, CRC mismatch
    ///   (even at EOF), invalid `kind`, `Delete` with non-zero value, or trailing payload bytes.
    /// - Fused: once any `Ok(None)` or `Err(_)` is returned, all subsequent calls
    ///   return `Ok(None)` without reading from the underlying stream.
    pub fn next_record(&mut self) -> Result<Option<WalRecord>> {
        if self.finished {
            return Ok(None);
        }
        let result = self.read_next_record_inner();
        if !matches!(result, Ok(Some(_))) {
            self.finished = true;
        }
        result
    }

    fn read_next_record_inner(&mut self) -> Result<Option<WalRecord>> {
        let remaining = self.file_len.saturating_sub(self.offset);
        if remaining == 0 {
            return Ok(None);
        }
        if remaining < WAL_HEADER_SIZE as u64 {
            // Incomplete frame header at EOF (torn tail).
            return Ok(None);
        }

        let mut header = [0u8; WAL_HEADER_SIZE];
        self.reader.read_exact(&mut header)?;
        let payload_len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let stored_crc = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);

        if !(WAL_RECORD_OVERHEAD..=MAX_WAL_RECORD_SIZE).contains(&payload_len) {
            return Err(StrataError::Corruption(format!(
                "WAL payload_len out of bounds at offset {}: {payload_len}",
                self.offset
            )));
        }
        let frame_len = (WAL_HEADER_SIZE as u64) + (payload_len as u64);
        if remaining < frame_len {
            // Valid header length truncated mid-payload at EOF (torn tail).
            return Ok(None);
        }

        let mut payload = vec![0u8; payload_len];
        self.reader.read_exact(&mut payload)?;

        let actual_crc = crc32c(&payload);
        if actual_crc != stored_crc {
            return Err(StrataError::Corruption(format!(
                "WAL CRC32C mismatch at offset {}: stored {stored_crc:#010x}, actual {actual_crc:#010x}",
                self.offset
            )));
        }

        let record = WalRecord::decode_payload(&payload)?;
        self.offset += frame_len;
        Ok(Some(record))
    }
}

/// Scans `path`, validates every record (including filtered ones), and optionally
/// truncates a torn EOF tail back to `valid_end` followed by `sync_all()`.
pub fn wal_replay(path: &Path, filter: ReplayFilter, truncate: bool) -> Result<WalReplayResult> {
    let mut reader = WalReader::open(path)?;
    let file_len = reader.file_len();
    let mut records = Vec::new();
    let mut total_records = 0u64;
    let mut skipped_records = 0u64;
    let mut max_seq: Option<SequenceNumber> = None;

    while let Some(rec) = reader.next_record()? {
        total_records += 1;
        max_seq = Some(max_seq.map_or(rec.seq, |m| m.max(rec.seq)));
        if filter.should_replay(rec.seq) {
            records.push(rec);
        } else {
            skipped_records += 1;
        }
    }

    let valid_end = reader.offset();
    let truncated_bytes = file_len.saturating_sub(valid_end);
    drop(reader);

    if truncate && valid_end < file_len {
        let file = OpenOptions::new().write(true).open(path)?;
        file.set_len(valid_end)?;
        file.sync_all()?;
    }

    Ok(WalReplayResult {
        records,
        valid_end,
        truncated_bytes,
        total_records,
        skipped_records,
        max_seq,
    })
}

/// Append-only WAL segment writer.
pub struct WalWriter {
    file: File,
    path: PathBuf,
    wal_id: u64,
    file_size: u64,
    sync_on_write: bool,
    dirty: bool,
}

impl WalWriter {
    /// Creates a brand-new WAL segment using `create_new(true)` (prevents accidental
    /// clobbering of an existing segment) and fsyncs the parent directory.
    pub fn create(path: impl AsRef<Path>, wal_id: u64, sync_on_write: bool) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        sync_dir(parent_dir(&path))?;
        Ok(Self {
            file,
            path,
            wal_id,
            file_size: 0,
            sync_on_write,
            dirty: false,
        })
    }

    /// Opens an existing (or creates new) WAL segment positioned at EOF, recording exact
    /// `file_size = file.seek(SeekFrom::End(0))?`.
    ///
    /// **Caller invariant**: run [`wal_replay`] with `truncate = true` first so new frames
    /// are never appended after a torn EOF tail.
    pub fn open_append(path: impl AsRef<Path>, wal_id: u64, sync_on_write: bool) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.is_file() {
                    return Err(StrataError::Corruption(format!(
                        "WAL file {} is not a regular file",
                        path.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .read(false)
            .open(&path)?;
        if !file.metadata()?.is_file() {
            return Err(StrataError::Corruption(format!(
                "WAL file {} is not a regular file",
                path.display()
            )));
        }
        let file_size = file.seek(SeekFrom::End(0))?;
        Ok(Self {
            file,
            path,
            wal_id,
            file_size,
            sync_on_write,
            dirty: true,
        })
    }

    /// Validates, encodes, and writes a record via `write_all`.
    ///
    /// Updates `file_size` strictly after `write_all` succeeds. Calls `sync_all()`
    /// if `self.sync_on_write` is `true`.
    pub fn append(&mut self, record: &WalRecord) -> Result<()> {
        let frame = record.encode_frame()?;
        let new_size = self
            .file_size
            .checked_add(frame.len() as u64)
            .ok_or_else(|| StrataError::Internal("WAL file size overflow".to_string()))?;
        self.file.write_all(&frame)?;
        self.file_size = new_size;
        self.dirty = true;
        if self.sync_on_write {
            self.file.sync_all()?;
            self.dirty = false;
        }
        Ok(())
    }

    /// Flushes and fsyncs the underlying WAL file if there are unsynced writes.
    pub fn sync(&mut self) -> Result<()> {
        if !self.dirty {
            return Ok(());
        }
        self.file.sync_all()?;
        self.dirty = false;
        Ok(())
    }

    /// Returns the total bytes written to this WAL segment.
    pub fn file_size(&self) -> u64 {
        self.file_size
    }

    /// Returns the logical WAL segment ID.
    pub fn wal_id(&self) -> u64 {
        self.wal_id
    }

    /// Returns the filesystem path of this WAL segment.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns whether every [`Self::append`] calls `sync_all()`.
    pub fn sync_on_write(&self) -> bool {
        self.sync_on_write
    }

    /// Returns `true` if there may be unsynced bytes in this WAL segment.
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static NEXT_TEST_DIR_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "stratadb-wal-test-{label}-{}-{id}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn build_raw_frame(payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(WAL_HEADER_SIZE + payload.len());
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(&crc32c(payload).to_le_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn wal_file_name_padding() {
        assert_eq!(wal_file_name(0), "000000.wal");
        assert_eq!(wal_file_name(7), "000007.wal");
        assert_eq!(wal_file_name(999_999), "999999.wal");
        assert_eq!(wal_file_name(1_000_000), "1000000.wal");
    }

    #[test]
    fn empty_file_and_empty_key_value_round_trip() -> Result<()> {
        let dir = TempDir::new("empty");
        let path = dir.path().join(wal_file_name(1));
        let mut writer = WalWriter::create(&path, 1, false)?;
        assert_eq!(writer.wal_id(), 1);
        assert_eq!(writer.path(), path.as_path());
        assert!(!writer.sync_on_write());
        assert_eq!(writer.file_size(), 0);

        let empty_replay = wal_replay(&path, ReplayFilter::All, true)?;
        assert!(empty_replay.records.is_empty());
        assert_eq!(empty_replay.valid_end, 0);
        assert_eq!(empty_replay.truncated_bytes, 0);
        assert_eq!(empty_replay.total_records, 0);
        assert_eq!(empty_replay.skipped_records, 0);
        assert_eq!(empty_replay.max_seq, None);
        assert_eq!(empty_replay.checked_next_seq(0)?, 0);
        assert_eq!(empty_replay.saturating_next_seq(5), 5);

        let put_empty = WalRecord::put(0, Vec::new(), Vec::new());
        let del_empty = WalRecord::delete(1, Vec::new());
        let put_max = WalRecord::put(u64::MAX, b"k\x00".to_vec(), b"v\xff".to_vec());

        writer.append(&put_empty)?;
        assert_eq!(writer.file_size(), 25); // 8 header + 17 payload
        writer.append(&del_empty)?;
        assert_eq!(writer.file_size(), 50);
        writer.append(&put_max)?;
        writer.sync()?;
        drop(writer);

        // create_new(true) must reject overwriting an existing WAL file.
        assert!(WalWriter::create(&path, 1, false).is_err());

        let replay = wal_replay(&path, ReplayFilter::All, false)?;
        assert_eq!(replay.records, vec![put_empty, del_empty, put_max]);
        assert_eq!(replay.total_records, 3);
        assert_eq!(replay.skipped_records, 0);
        assert_eq!(replay.truncated_bytes, 0);
        assert_eq!(replay.max_seq, Some(u64::MAX));
        assert!(matches!(
            replay.checked_next_seq(0),
            Err(StrataError::Internal(_))
        ));
        assert_eq!(replay.saturating_next_seq(0), u64::MAX);
        Ok(())
    }

    #[test]
    fn replay_filters_distinguish_all_inclusive_and_exclusive() -> Result<()> {
        let dir = TempDir::new("filters");
        let path = dir.path().join(wal_file_name(2));
        let mut writer = WalWriter::create(&path, 2, true)?;
        assert!(writer.sync_on_write());
        for seq in 0..=4u64 {
            writer.append(&WalRecord::put(
                seq,
                format!("k{seq}").into_bytes(),
                b"v".to_vec(),
            ))?;
        }
        drop(writer);

        let all = wal_replay(&path, ReplayFilter::All, false)?;
        assert_eq!(all.records.len(), 5);
        assert_eq!(all.skipped_records, 0);
        assert_eq!(all.max_seq, Some(4));
        assert_eq!(all.checked_next_seq(0)?, 5);

        let after_inc = wal_replay(&path, ReplayFilter::AfterInclusive(2), false)?;
        assert_eq!(
            after_inc.records.iter().map(|r| r.seq).collect::<Vec<_>>(),
            vec![3, 4]
        );
        assert_eq!(after_inc.total_records, 5);
        assert_eq!(after_inc.skipped_records, 3);
        assert_eq!(after_inc.max_seq, Some(4));

        let from_inc = wal_replay(&path, ReplayFilter::FromInclusive(2), false)?;
        assert_eq!(
            from_inc.records.iter().map(|r| r.seq).collect::<Vec<_>>(),
            vec![2, 3, 4]
        );
        assert_eq!(from_inc.total_records, 5);
        assert_eq!(from_inc.skipped_records, 2);
        assert_eq!(from_inc.max_seq, Some(4));

        let none_left = wal_replay(&path, ReplayFilter::AfterInclusive(4), false)?;
        assert!(none_left.records.is_empty());
        assert_eq!(none_left.total_records, 5);
        assert_eq!(none_left.skipped_records, 5);
        assert_eq!(none_left.max_seq, Some(4));
        Ok(())
    }

    #[test]
    fn torn_eof_tails_truncate_cleanly_and_allow_open_append() -> Result<()> {
        let dir = TempDir::new("torn");
        let path = dir.path().join(wal_file_name(3));
        let mut writer = WalWriter::create(&path, 3, false)?;
        let r1 = WalRecord::put(10, b"alpha".to_vec(), b"one".to_vec());
        let r2 = WalRecord::put(11, b"beta".to_vec(), b"two-bytes".to_vec());
        writer.append(&r1)?;
        let valid_end = writer.file_size();
        writer.append(&r2)?;
        let full_len = writer.file_size();
        drop(writer);

        let full_bytes = std::fs::read(&path)?;
        // Test every torn length from 1 byte into header up to 1 byte short of full frame.
        for cut in (valid_end + 1)..full_len {
            let mut truncated = full_bytes[..cut as usize].to_vec();
            // Even with bogus CRC bytes inside an incomplete payload tail, a valid
            // payload_len that exceeds remaining bytes is treated as a torn write.
            if cut >= valid_end + WAL_HEADER_SIZE as u64 {
                truncated[valid_end as usize + 4] ^= 0xFF;
            }
            std::fs::write(&path, &truncated)?;

            // Non-truncating scan leaves file untouched.
            let scan_only = wal_replay(&path, ReplayFilter::All, false)?;
            assert_eq!(scan_only.records, vec![r1.clone()]);
            assert_eq!(scan_only.valid_end, valid_end);
            assert_eq!(scan_only.truncated_bytes, cut - valid_end);
            assert_eq!(std::fs::metadata(&path)?.len(), cut);

            // Truncating scan trims torn tail back to valid_end.
            let trimmed = wal_replay(&path, ReplayFilter::All, true)?;
            assert_eq!(trimmed.records, vec![r1.clone()]);
            assert_eq!(trimmed.valid_end, valid_end);
            assert_eq!(trimmed.truncated_bytes, cut - valid_end);
            assert_eq!(std::fs::metadata(&path)?.len(), valid_end);
        }

        // open_append continues cleanly from valid_end.
        let mut appender = WalWriter::open_append(&path, 3, false)?;
        assert_eq!(appender.file_size(), valid_end);
        let r3 = WalRecord::delete(12, b"alpha".to_vec());
        appender.append(&r3)?;
        assert_eq!(
            appender.file_size(),
            valid_end + r3.encode_frame()?.len() as u64
        );
        drop(appender);

        let replay = wal_replay(&path, ReplayFilter::All, false)?;
        assert_eq!(replay.records, vec![r1, r3]);
        assert_eq!(replay.truncated_bytes, 0);
        Ok(())
    }

    #[test]
    fn corruption_rejected_for_bit_flips_bad_lengths_and_invalid_fields() -> Result<()> {
        let dir = TempDir::new("corrupt");
        let path = dir.path().join(wal_file_name(4));

        // 1. Out-of-range payload_len values at EOF must fail without allocation.
        for bad_len in [0u32, 16u32, (MAX_WAL_RECORD_SIZE + 1) as u32, u32::MAX] {
            let mut bytes = Vec::with_capacity(WAL_HEADER_SIZE);
            bytes.extend_from_slice(&bad_len.to_le_bytes());
            bytes.extend_from_slice(&0u32.to_le_bytes());
            std::fs::write(&path, &bytes)?;
            assert!(
                matches!(
                    wal_replay(&path, ReplayFilter::All, true),
                    Err(StrataError::Corruption(_))
                ),
                "bad_len={bad_len} must be rejected"
            );
        }

        // 2. Full frame at EOF with 1-bit flip in CRC or payload must return Corruption (never truncated).
        let r1 = WalRecord::put(1, b"first".to_vec(), b"value1".to_vec());
        let r2 = WalRecord::put(2, b"second".to_vec(), b"value2".to_vec());
        let f1 = r1.encode_frame()?;
        let f2 = r2.encode_frame()?;
        let mut combined = f1.clone();
        combined.extend_from_slice(&f2);

        // Flip bit in final record's stored CRC.
        let mut bad_eof_crc = combined.clone();
        bad_eof_crc[f1.len() + 4] ^= 0x01;
        std::fs::write(&path, &bad_eof_crc)?;
        assert!(matches!(
            wal_replay(&path, ReplayFilter::All, true),
            Err(StrataError::Corruption(_))
        ));
        assert_eq!(std::fs::metadata(&path)?.len(), bad_eof_crc.len() as u64);

        // Flip bit in final record's payload.
        let mut bad_eof_payload = combined.clone();
        let last = bad_eof_payload.len() - 1;
        bad_eof_payload[last] ^= 0x80;
        std::fs::write(&path, &bad_eof_payload)?;
        assert!(matches!(
            wal_replay(&path, ReplayFilter::All, true),
            Err(StrataError::Corruption(_))
        ));

        // Flip bit in mid-log record.
        let mut bad_mid = combined.clone();
        bad_mid[f1.len() - 1] ^= 0x04;
        std::fs::write(&path, &bad_mid)?;
        assert!(matches!(
            wal_replay(&path, ReplayFilter::All, true),
            Err(StrataError::Corruption(_))
        ));

        // 3. Valid CRC wrapping invalid kind byte.
        let mut bad_kind_payload = vec![2u8]; // invalid kind
        bad_kind_payload.extend_from_slice(&1u64.to_le_bytes());
        bad_kind_payload.extend_from_slice(&0u32.to_le_bytes());
        bad_kind_payload.extend_from_slice(&0u32.to_le_bytes());
        std::fs::write(&path, build_raw_frame(&bad_kind_payload))?;
        assert!(matches!(
            wal_replay(&path, ReplayFilter::All, true),
            Err(StrataError::Corruption(_))
        ));

        // 4. Valid CRC wrapping Delete with non-zero value length.
        let mut bad_del_payload = vec![KeyKind::Delete.as_u8()];
        bad_del_payload.extend_from_slice(&1u64.to_le_bytes());
        bad_del_payload.extend_from_slice(&1u32.to_le_bytes());
        bad_del_payload.push(b'k');
        bad_del_payload.extend_from_slice(&1u32.to_le_bytes());
        bad_del_payload.push(b'v');
        std::fs::write(&path, build_raw_frame(&bad_del_payload))?;
        assert!(matches!(
            wal_replay(&path, ReplayFilter::All, true),
            Err(StrataError::Corruption(_))
        ));

        // 5. Valid CRC wrapping extra trailing byte inside payload.
        let mut trailing_payload = vec![KeyKind::Put.as_u8()];
        trailing_payload.extend_from_slice(&1u64.to_le_bytes());
        trailing_payload.extend_from_slice(&0u32.to_le_bytes());
        trailing_payload.extend_from_slice(&0u32.to_le_bytes());
        trailing_payload.push(0xAA);
        std::fs::write(&path, build_raw_frame(&trailing_payload))?;
        assert!(matches!(
            wal_replay(&path, ReplayFilter::All, true),
            Err(StrataError::Corruption(_))
        ));

        // 6. Writer rejects Delete with non-empty value.
        let invalid_rec = WalRecord {
            seq: 1,
            kind: KeyKind::Delete,
            key: b"k".to_vec(),
            value: b"nope".to_vec(),
        };
        assert!(matches!(
            invalid_rec.encode_frame(),
            Err(StrataError::Internal(_))
        ));

        // 7. Corrupt payload with key_len > MAX_USER_KEY_LEN rejected before slicing.
        let mut huge_key_payload = vec![KeyKind::Put.as_u8()];
        huge_key_payload.extend_from_slice(&1u64.to_le_bytes());
        huge_key_payload.extend_from_slice(&((MAX_USER_KEY_LEN as u32) + 1).to_le_bytes());
        huge_key_payload.extend_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            WalRecord::decode_payload(&huge_key_payload),
            Err(StrataError::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn wal_reader_fuses_after_torn_tails_and_errors() -> Result<()> {
        let dir = TempDir::new("fused_reader");
        let path = dir.path().join(wal_file_name(5));

        let r1 = WalRecord::put(1, b"alpha".to_vec(), b"one".to_vec());
        let r2 = WalRecord::put(2, b"beta".to_vec(), b"two-bytes".to_vec());
        let f1 = r1.encode_frame()?;
        let f2 = r2.encode_frame()?;
        let valid_end = f1.len() as u64;

        // (a) Torn mid-payload tail (consumes 8 header bytes before returning Ok(None)).
        let mut mid_payload = f1.clone();
        mid_payload.extend_from_slice(&f2[..WAL_HEADER_SIZE + 5]);
        std::fs::write(&path, &mid_payload)?;
        let mut reader = WalReader::open(&path)?;
        assert_eq!(reader.next_record()?, Some(r1.clone()));
        assert_eq!(reader.offset(), valid_end);
        assert_eq!(reader.next_record()?, None);
        assert_eq!(reader.next_record()?, None);
        assert_eq!(reader.next_record()?, None);
        assert_eq!(reader.offset(), valid_end);

        // (b) Incomplete header tail (0 < remaining < WAL_HEADER_SIZE).
        let mut short_header = f1.clone();
        short_header.extend_from_slice(&f2[..WAL_HEADER_SIZE - 1]);
        std::fs::write(&path, &short_header)?;
        let mut reader = WalReader::open(&path)?;
        assert_eq!(reader.next_record()?, Some(r1.clone()));
        assert_eq!(reader.next_record()?, None);
        assert_eq!(reader.next_record()?, None);
        assert_eq!(reader.offset(), valid_end);

        // (c) CRC mismatch: yields Err(Corruption) once, then stays fused at Ok(None).
        let mut bad_crc = f1.clone();
        let mut f2_corrupt = f2.clone();
        f2_corrupt[4] ^= 0x01;
        bad_crc.extend_from_slice(&f2_corrupt);
        std::fs::write(&path, &bad_crc)?;
        let mut reader = WalReader::open(&path)?;
        assert_eq!(reader.next_record()?, Some(r1.clone()));
        assert!(matches!(
            reader.next_record(),
            Err(StrataError::Corruption(_))
        ));
        assert_eq!(reader.next_record()?, None);
        assert_eq!(reader.next_record()?, None);
        assert_eq!(reader.offset(), valid_end);

        // (d) Out-of-bounds payload_len: yields Err(Corruption) once, then stays fused at Ok(None).
        let mut bad_len = f1.clone();
        bad_len.extend_from_slice(&0u32.to_le_bytes());
        bad_len.extend_from_slice(&0u32.to_le_bytes());
        std::fs::write(&path, &bad_len)?;
        let mut reader = WalReader::open(&path)?;
        assert_eq!(reader.next_record()?, Some(r1.clone()));
        assert!(matches!(
            reader.next_record(),
            Err(StrataError::Corruption(_))
        ));
        assert_eq!(reader.next_record()?, None);
        assert_eq!(reader.next_record()?, None);
        assert_eq!(reader.offset(), valid_end);

        // (e) Valid CRC with decode_payload failure: yields Err(Corruption) once, then fused.
        let mut bad_kind_payload = vec![9u8];
        bad_kind_payload.extend_from_slice(&3u64.to_le_bytes());
        bad_kind_payload.extend_from_slice(&0u32.to_le_bytes());
        bad_kind_payload.extend_from_slice(&0u32.to_le_bytes());
        let mut bad_decode = f1.clone();
        bad_decode.extend_from_slice(&build_raw_frame(&bad_kind_payload));
        std::fs::write(&path, &bad_decode)?;
        let mut reader = WalReader::open(&path)?;
        assert_eq!(reader.next_record()?, Some(r1.clone()));
        assert!(matches!(
            reader.next_record(),
            Err(StrataError::Corruption(_))
        ));
        assert_eq!(reader.next_record()?, None);
        assert_eq!(reader.next_record()?, None);
        assert_eq!(reader.offset(), valid_end);

        // (f) Clean EOF stays fused.
        std::fs::write(&path, &f1)?;
        let mut reader = WalReader::open(&path)?;
        assert_eq!(reader.next_record()?, Some(r1));
        assert_eq!(reader.next_record()?, None);
        assert_eq!(reader.next_record()?, None);
        Ok(())
    }

    #[test]
    fn wal_writer_dirty_flag_transitions_and_clean_sync() -> Result<()> {
        let dir = TempDir::new("dirty_flag");
        let path = dir.path().join(wal_file_name(10));

        // Freshly created writer starts clean; sync on clean writer succeeds.
        let mut w = WalWriter::create(&path, 10, false)?;
        assert!(!w.is_dirty());
        w.sync()?;
        assert!(!w.is_dirty());

        // Unsynced append marks dirty; explicit sync clears dirty.
        w.append(&WalRecord::put(1, b"k1".to_vec(), b"v1".to_vec()))?;
        assert!(w.is_dirty());
        w.sync()?;
        assert!(!w.is_dirty());
        drop(w);

        // sync_on_write=true keeps dirty cleared after append succeeds.
        let path_sync = dir.path().join(wal_file_name(11));
        let mut ws = WalWriter::create(&path_sync, 11, true)?;
        assert!(!ws.is_dirty());
        ws.append(&WalRecord::put(2, b"k2".to_vec(), b"v2".to_vec()))?;
        assert!(!ws.is_dirty());
        drop(ws);

        // open_append conservatively starts dirty until synced.
        let mut wa = WalWriter::open_append(&path, 10, false)?;
        assert!(wa.is_dirty());
        wa.sync()?;
        assert!(!wa.is_dirty());
        drop(wa);

        let r1 = wal_replay(&path, ReplayFilter::All, false)?;
        assert_eq!(r1.records.len(), 1);
        let r2 = wal_replay(&path_sync, ReplayFilter::All, false)?;
        assert_eq!(r2.records.len(), 1);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn wal_reader_and_writer_reject_fifo_without_blocking() -> Result<()> {
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = TempDir::new("fifo");
        let fifo = dir.path().join(wal_file_name(99));
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("invoke mkfifo");
        assert!(status.success(), "mkfifo failed");

        let fifo_r = fifo.clone();
        let (tx_r, rx_r) = mpsc::channel();
        let h_r = std::thread::spawn(move || {
            let res = WalReader::open(&fifo_r);
            let _ = tx_r.send(res.err());
        });
        let err_r = rx_r
            .recv_timeout(Duration::from_secs(2))
            .expect("WalReader::open blocked on FIFO");
        h_r.join().expect("reader thread panicked");
        assert!(matches!(err_r, Some(StrataError::Corruption(_))));

        let fifo_w = fifo.clone();
        let (tx_w, rx_w) = mpsc::channel();
        let h_w = std::thread::spawn(move || {
            let res = WalWriter::open_append(&fifo_w, 99, false);
            let _ = tx_w.send(res.err());
        });
        let err_w = rx_w
            .recv_timeout(Duration::from_secs(2))
            .expect("WalWriter::open_append blocked on FIFO");
        h_w.join().expect("writer thread panicked");
        assert!(matches!(err_w, Some(StrataError::Corruption(_))));

        // Symlink to a regular WAL file must also be rejected.
        let target = dir.path().join("real.wal");
        std::fs::write(&target, b"")?;
        let link = dir.path().join(wal_file_name(100));
        std::os::unix::fs::symlink(&target, &link)?;
        assert!(matches!(
            WalReader::open(&link),
            Err(StrataError::Corruption(_))
        ));
        assert!(matches!(
            WalWriter::open_append(&link, 100, false),
            Err(StrataError::Corruption(_))
        ));

        Ok(())
    }
}
