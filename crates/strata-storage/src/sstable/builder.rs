use std::cmp::Ordering;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use strata_common::{Result, StrataError};

use crate::bloom::BloomFilter;
use crate::key::{InternalKey, InternalKeyRef, KeyKind, SequenceNumber, MAX_USER_KEY_LEN};
use crate::sstable::block::{append_block_trailer, BlockBuilder};
use crate::sstable::format::{
    sst_file_name, sst_tmp_file_name, BlockHandle, Footer, SstMeta, SST_FOOTER_SIZE,
};
use crate::wal::{parent_dir, sync_dir, MAX_VALUE_LEN};

/// Builds an immutable, CRC32C-protected SSTable file atomically via `{id:06}.sst.tmp`.
///
/// If dropped before [`Self::finish`] succeeds in renaming the staging file, the
/// temporary `.sst.tmp` file is automatically removed.
pub struct SstBuilder {
    writer: Option<BufWriter<File>>,
    tmp_path: PathBuf,
    final_path: PathBuf,
    file_id: u64,
    block_size_bytes: usize,
    bloom_bits_per_key: usize,
    offset: u64,
    data_builder: BlockBuilder,
    index_builder: BlockBuilder,
    last_key: Option<InternalKey>,
    min_user_key: Option<Vec<u8>>,
    min_seq: Option<SequenceNumber>,
    max_seq: Option<SequenceNumber>,
    entry_count: u64,
    /// Distinct user keys recorded only when `bloom_bits_per_key > 0`.
    user_keys: Vec<Vec<u8>>,
    finished: bool,
}

impl SstBuilder {
    /// Creates a new staging SSTable file `{dir}/{file_id:06}.sst.tmp`.
    pub fn create(
        dir: &Path,
        file_id: u64,
        block_size_bytes: usize,
        bloom_bits_per_key: usize,
    ) -> Result<Self> {
        if block_size_bytes == 0 {
            return Err(StrataError::Internal(
                "SSTable block_size_bytes must be greater than zero".to_string(),
            ));
        }
        let tmp_path = dir.join(sst_tmp_file_name(file_id));
        let final_path = dir.join(sst_file_name(file_id));
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)?;
        Ok(Self {
            writer: Some(BufWriter::new(file)),
            tmp_path,
            final_path,
            file_id,
            block_size_bytes,
            bloom_bits_per_key,
            offset: 0,
            data_builder: BlockBuilder::new(),
            index_builder: BlockBuilder::new(),
            last_key: None,
            min_user_key: None,
            min_seq: None,
            max_seq: None,
            entry_count: 0,
            user_keys: Vec::new(),
            finished: false,
        })
    }

    /// Appends one entry in strictly ascending [`InternalKeyRef`] order.
    pub fn add(&mut self, key: InternalKeyRef<'_>, value: &[u8]) -> Result<()> {
        if key.user_key.len() > MAX_USER_KEY_LEN {
            return Err(StrataError::Internal(format!(
                "SSTable user key exceeds MAX_USER_KEY_LEN: {} > {MAX_USER_KEY_LEN}",
                key.user_key.len()
            )));
        }
        if value.len() > MAX_VALUE_LEN {
            return Err(StrataError::Internal(format!(
                "SSTable value exceeds MAX_VALUE_LEN: {} > {MAX_VALUE_LEN}",
                value.len()
            )));
        }
        if key.kind == KeyKind::Delete && !value.is_empty() {
            return Err(StrataError::Internal(
                "SSTable delete tombstone must have an empty value".to_string(),
            ));
        }
        if let Some(prev) = &self.last_key {
            if prev.as_ref().cmp(&key) != Ordering::Less {
                return Err(StrataError::Internal(
                    "SSTable entries must be added in strictly ascending InternalKey order"
                        .to_string(),
                ));
            }
        }

        // Single-entry oversized block rule: flush only if the current block is non-empty.
        let entry_len = key
            .encoded_len()
            .checked_add(4)
            .and_then(|n| n.checked_add(value.len()))
            .ok_or_else(|| StrataError::Internal("SSTable entry length overflow".to_string()))?;
        let projected = self
            .data_builder
            .estimated_size()
            .saturating_add(entry_len)
            .saturating_add(4); // new offset_i slot
        if !self.data_builder.is_empty() && projected > self.block_size_bytes {
            self.flush_data_block()?;
        }

        self.data_builder.add_data_entry(key, value)?;

        if self.bloom_bits_per_key > 0
            && self.user_keys.last().map(Vec::as_slice) != Some(key.user_key)
        {
            self.user_keys.push(key.user_key.to_vec());
        }
        if self.min_user_key.is_none() {
            self.min_user_key = Some(key.user_key.to_vec());
        }
        self.min_seq = Some(self.min_seq.map_or(key.seq, |m| m.min(key.seq)));
        self.max_seq = Some(self.max_seq.map_or(key.seq, |m| m.max(key.seq)));
        self.last_key = Some(key.to_owned_key());
        self.entry_count = self
            .entry_count
            .checked_add(1)
            .ok_or_else(|| StrataError::Internal("SSTable entry count overflow".to_string()))?;
        Ok(())
    }

    /// Convenience wrapper around [`Self::add`] for owned keys.
    pub fn add_owned(&mut self, key: &InternalKey, value: &[u8]) -> Result<()> {
        self.add(key.as_ref(), value)
    }

    /// Flushes the final Data Block, optional Bloom Filter Block, Index Block, and Footer,
    /// then performs atomic `flush -> sync_all -> rename -> sync_dir`.
    ///
    /// Rejects empty (0-entry) SSTables with [`StrataError::Internal`] and cleans up `.sst.tmp`.
    pub fn finish(mut self) -> Result<SstMeta> {
        if self.entry_count == 0 {
            return Err(StrataError::Internal(
                "cannot finish empty SSTable".to_string(),
            ));
        }

        // 1. Flush trailing Data Block.
        self.flush_data_block()?;

        // 2. Write optional Bloom Filter Block.
        let filter_handle = if self.bloom_bits_per_key > 0 {
            let refs: Vec<&[u8]> = self.user_keys.iter().map(Vec::as_slice).collect();
            let filter = BloomFilter::build(&refs, self.bloom_bits_per_key);
            let mut block = filter.encode();
            append_block_trailer(&mut block);
            self.write_block(&block)?
        } else {
            BlockHandle::empty()
        };

        // 3. Finalize & write Index Block.
        let index_bytes = std::mem::take(&mut self.index_builder).finish()?;
        let index_handle = self.write_block(&index_bytes)?;

        // 4. Write fixed 48-byte Footer.
        let footer = Footer::new(index_handle, filter_handle);
        let footer_bytes = footer.encode();
        self.write_bytes(&footer_bytes)?;
        debug_assert_eq!(SST_FOOTER_SIZE, footer_bytes.len());

        // 5. Flush, fsync, close, rename, mark finished, and fsync parent directory.
        let mut writer = self
            .writer
            .take()
            .ok_or_else(|| StrataError::Internal("SSTable writer already closed".to_string()))?;
        writer.flush()?;
        let file = writer
            .into_inner()
            .map_err(|e| StrataError::Io(e.error().to_string()))?;
        file.sync_all()?;
        drop(file);

        std::fs::rename(&self.tmp_path, &self.final_path)?;
        self.finished = true;
        sync_dir(parent_dir(&self.final_path))?;

        let min_user_key = self.min_user_key.take().unwrap_or_default();
        let max_user_key = self.last_key.take().map(|k| k.user_key).unwrap_or_default();
        let min_seq = self.min_seq.unwrap_or(0);
        let max_seq = self.max_seq.unwrap_or(0);

        Ok(SstMeta {
            file_id: self.file_id,
            file_size: self.offset,
            min_user_key,
            max_user_key,
            min_seq,
            max_seq,
            entry_count: self.entry_count,
        })
    }

    fn flush_data_block(&mut self) -> Result<()> {
        if self.data_builder.is_empty() {
            return Ok(());
        }
        let block = std::mem::take(&mut self.data_builder).finish()?;
        let handle = self.write_block(&block)?;
        let last_key = self.last_key.as_ref().ok_or_else(|| {
            StrataError::Internal("non-empty data block missing last_key".to_string())
        })?;
        self.index_builder
            .add_index_entry(last_key.as_ref(), handle)?;
        Ok(())
    }

    fn write_block(&mut self, bytes: &[u8]) -> Result<BlockHandle> {
        let offset = self.offset;
        self.write_bytes(bytes)?;
        Ok(BlockHandle {
            offset,
            size: bytes.len() as u64,
        })
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        let new_offset = self
            .offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| StrataError::Internal("SSTable file size overflow".to_string()))?;
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| StrataError::Internal("SSTable writer unavailable".to_string()))?;
        writer.write_all(bytes)?;
        self.offset = new_offset;
        Ok(())
    }
}

impl Drop for SstBuilder {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.writer.take();
            let _ = std::fs::remove_file(&self.tmp_path);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::sstable::block::Block;
    use crate::sstable::format::sst_file_name;

    static NEXT_TEST_DIR_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "stratadb-sst-builder-test-{label}-{}-{id}",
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

    #[test]
    fn empty_sst_rejected_and_tmp_cleaned_up() -> Result<()> {
        let dir = TempDir::new("empty");
        let builder = SstBuilder::create(dir.path(), 1, 4096, 10)?;
        let tmp_path = dir.path().join(sst_tmp_file_name(1));
        assert!(tmp_path.exists());
        assert!(matches!(builder.finish(), Err(StrataError::Internal(_))));
        assert!(!tmp_path.exists());
        assert!(!dir.path().join(sst_file_name(1)).exists());
        Ok(())
    }

    #[test]
    fn dropped_builder_cleans_up_tmp_file() -> Result<()> {
        let dir = TempDir::new("drop");
        let tmp_path = dir.path().join(sst_tmp_file_name(9));
        {
            let mut builder = SstBuilder::create(dir.path(), 9, 4096, 10)?;
            builder.add(InternalKeyRef::new(b"k", 1, KeyKind::Put), b"v")?;
            assert!(tmp_path.exists());
        }
        assert!(!tmp_path.exists());
        assert!(!dir.path().join(sst_file_name(9)).exists());
        Ok(())
    }

    #[test]
    fn minimal_sst_size_and_disabled_bloom() -> Result<()> {
        let dir = TempDir::new("minimal");
        let mut builder = SstBuilder::create(dir.path(), 2, 4096, 0)?;
        builder.add(InternalKeyRef::new(b"", 0, KeyKind::Put), b"")?;
        let meta = builder.finish()?;
        // 30 (data block) + 42 (index block) + 48 (footer) = 120 bytes
        assert_eq!(meta.file_size, 120);
        assert_eq!(meta.file_id, 2);
        assert_eq!(meta.min_user_key, b"");
        assert_eq!(meta.max_user_key, b"");
        assert_eq!(meta.min_seq, 0);
        assert_eq!(meta.max_seq, 0);
        assert_eq!(meta.entry_count, 1);
        meta.validate()?;

        let bytes = std::fs::read(dir.path().join(sst_file_name(2)))?;
        assert_eq!(bytes.len() as u64, meta.file_size);
        let footer = Footer::decode(&bytes[bytes.len() - SST_FOOTER_SIZE..], meta.file_size)?;
        assert_eq!(footer.filter_handle, BlockHandle::empty());
        assert!(!dir.path().join(sst_tmp_file_name(2)).exists());
        Ok(())
    }

    #[test]
    fn rejects_non_ascending_keys_bad_delete_and_zero_block_size() -> Result<()> {
        let dir = TempDir::new("ordering");
        assert!(matches!(
            SstBuilder::create(dir.path(), 3, 0, 10),
            Err(StrataError::Internal(_))
        ));

        let mut builder = SstBuilder::create(dir.path(), 3, 4096, 10)?;
        builder.add(InternalKeyRef::new(b"b", 5, KeyKind::Put), b"v1")?;

        // Duplicate exact InternalKey rejected.
        assert!(matches!(
            builder.add(InternalKeyRef::new(b"b", 5, KeyKind::Put), b"dup"),
            Err(StrataError::Internal(_))
        ));
        // Higher seq for same user_key sorts BEFORE seq 5 -> rejected.
        assert!(matches!(
            builder.add(InternalKeyRef::new(b"b", 6, KeyKind::Put), b"bad"),
            Err(StrataError::Internal(_))
        ));
        // Smaller user_key rejected.
        assert!(matches!(
            builder.add(InternalKeyRef::new(b"a", 1, KeyKind::Put), b"bad"),
            Err(StrataError::Internal(_))
        ));
        // Delete with non-empty value rejected.
        assert!(matches!(
            builder.add(InternalKeyRef::new(b"c", 1, KeyKind::Delete), b"bad"),
            Err(StrataError::Internal(_))
        ));

        // Same user_key, same seq, Delete sorts AFTER Put -> accepted.
        builder.add(InternalKeyRef::new(b"b", 5, KeyKind::Delete), b"")?;
        let meta = builder.finish()?;
        assert_eq!(meta.entry_count, 2);
        assert_eq!(meta.min_user_key, b"b");
        assert_eq!(meta.max_user_key, b"b");
        Ok(())
    }

    #[test]
    fn oversized_single_entry_and_bloom_dedup() -> Result<()> {
        let dir = TempDir::new("oversized");
        // Small target block size forces splits and an oversized single-entry block.
        let mut builder = SstBuilder::create(dir.path(), 4, 64, 10)?;
        let big_val = vec![b'X'; 512];
        builder.add(InternalKeyRef::new(b"a", 10, KeyKind::Put), &big_val)?;
        builder.add(InternalKeyRef::new(b"a", 9, KeyKind::Put), b"small")?;
        builder.add(InternalKeyRef::new(b"a", 8, KeyKind::Delete), b"")?;
        builder.add(InternalKeyRef::new(b"b", 1, KeyKind::Put), b"end")?;
        assert_eq!(builder.user_keys, vec![b"a".to_vec(), b"b".to_vec()]);
        let meta = builder.finish()?;
        meta.validate()?;

        let bytes = std::fs::read(dir.path().join(sst_file_name(4)))?;
        let footer = Footer::decode(&bytes[bytes.len() - SST_FOOTER_SIZE..], meta.file_size)?;
        assert!(!footer.filter_handle.is_empty());

        let idx_start = footer.index_handle.offset as usize;
        let idx_end = footer.index_handle.end()? as usize;
        let index_block = Block::decode_verified(bytes[idx_start..idx_end].to_vec())?;
        assert!(index_block.num_entries() >= 2);
        Ok(())
    }
}
