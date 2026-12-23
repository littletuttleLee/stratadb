use std::cmp::Ordering;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use strata_common::{Result, StrataError, Value};

use crate::bloom::{BloomFilter, BLOOM_HEADER_SIZE, BLOOM_MAX_BYTES};
use crate::cache::BlockCache;
use crate::key::{
    compare_internal_key, InternalKey, InternalKeyRef, KeyKind, SequenceNumber, MAX_USER_KEY_LEN,
};
use crate::manifest::open_regular_file_checked;
use crate::sstable::block::{verify_block_trailer, Block};
use crate::sstable::format::{
    BlockHandle, Footer, SST_BLOCK_TRAILER_SIZE, SST_FOOTER_SIZE, SST_MIN_DATA_OR_INDEX_BLOCK_SIZE,
};
use crate::wal::MAX_VALUE_LEN;

const MAX_FILTER_BLOCK_SIZE: u64 =
    (BLOOM_MAX_BYTES + BLOOM_HEADER_SIZE + SST_BLOCK_TRAILER_SIZE) as u64;
const MAX_INDEX_BLOCK_SIZE: u64 = 64 * 1024 * 1024;
const MAX_DATA_BLOCK_SIZE: u64 = (MAX_USER_KEY_LEN + MAX_VALUE_LEN + 1024 * 1024) as u64;

/// Zero-`unsafe` cross-platform positional file reader (`Send + Sync`).
#[cfg(unix)]
#[derive(Debug)]
struct FileReader(File);

#[cfg(unix)]
impl FileReader {
    fn new(file: File) -> Self {
        Self(file)
    }

    fn read_exact_at(&self, offset: u64, mut buf: &mut [u8]) -> Result<()> {
        use std::os::unix::fs::FileExt;

        let mut cur = offset;
        while !buf.is_empty() {
            match self.0.read_at(buf, cur) {
                Ok(0) => {
                    return Err(StrataError::Corruption(format!(
                        "unexpected EOF reading SSTable at offset {cur} ({} bytes remaining)",
                        buf.len()
                    )));
                }
                Ok(n) => {
                    cur = cur.checked_add(n as u64).ok_or_else(|| {
                        StrataError::Corruption("SSTable read offset overflow".to_string())
                    })?;
                    buf = &mut buf[n..];
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
}

#[cfg(not(unix))]
#[derive(Debug)]
struct FileReader(std::sync::Mutex<File>);

#[cfg(not(unix))]
impl FileReader {
    fn new(file: File) -> Self {
        Self(std::sync::Mutex::new(file))
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        use std::io::{ErrorKind, Read, Seek, SeekFrom};

        let mut file = self
            .0
            .lock()
            .map_err(|_| StrataError::Internal("sstable file lock poisoned".to_string()))?;
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(buf).map_err(|e| {
            if e.kind() == ErrorKind::UnexpectedEof {
                StrataError::Corruption(format!(
                    "unexpected EOF reading SSTable at offset {offset} ({} bytes requested)",
                    buf.len()
                ))
            } else {
                e.into()
            }
        })
    }
}

fn read_block_raw(file: &FileReader, handle: BlockHandle) -> Result<Vec<u8>> {
    let size = usize::try_from(handle.size).map_err(|_| {
        StrataError::Corruption(format!(
            "SSTable block size overflows usize: {}",
            handle.size
        ))
    })?;
    let mut buf = vec![0u8; size];
    file.read_exact_at(handle.offset, &mut buf)?;
    Ok(buf)
}

fn verify_data_block_last_key(
    block: &Block,
    block_idx: usize,
    expected_last_key: InternalKeyRef<'_>,
) -> Result<()> {
    if block.is_empty() {
        return Err(StrataError::Corruption(format!(
            "SSTable data block {block_idx} is empty"
        )));
    }
    let (actual_last_key, _) = block.get_data_entry(block.num_entries() - 1)?;
    if actual_last_key != expected_last_key {
        return Err(StrataError::Corruption(format!(
            "SSTable data block {block_idx} last key does not match index entry"
        )));
    }
    Ok(())
}

#[derive(Debug)]
struct IndexEntry {
    last_key: InternalKey,
    handle: BlockHandle,
}

/// Immutable, thread-safe reader for a single validated SSTable file.
#[derive(Debug)]
pub struct SstReader {
    sst_id: u64,
    level: u32,
    path: PathBuf,
    file_size: u64,
    file: FileReader,
    index: Vec<IndexEntry>,
    bloom: BloomFilter,
    cache: Option<Arc<BlockCache>>,
    min_key: Vec<u8>,
    max_key: Vec<u8>,
}

impl SstReader {
    /// Opens and strictly validates an SSTable file without polluting `cache`.
    pub fn open(
        path: impl AsRef<Path>,
        sst_id: u64,
        level: u32,
        cache: Option<Arc<BlockCache>>,
    ) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let label = format!("SSTable file {}", path.display());
        let file = open_regular_file_checked(&path, &label)?.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("SSTable file not found: {}", path.display()),
            )
        })?;
        let file_size = file.metadata()?.len();
        if file_size < SST_FOOTER_SIZE as u64 {
            return Err(StrataError::Corruption(format!(
                "SSTable file shorter than footer: {file_size} < {SST_FOOTER_SIZE}"
            )));
        }
        let file = FileReader::new(file);

        // 1. Read & validate Footer.
        let footer_offset = file_size - SST_FOOTER_SIZE as u64;
        let mut footer_buf = [0u8; SST_FOOTER_SIZE];
        file.read_exact_at(footer_offset, &mut footer_buf)?;
        let footer = Footer::decode(&footer_buf, file_size)?;

        let data_region_end = if footer.filter_handle.size > 0 {
            footer.filter_handle.offset
        } else {
            footer.index_handle.offset
        };

        // 2. Load & validate non-empty Index Block (bypassing cache).
        if footer.index_handle.size > MAX_INDEX_BLOCK_SIZE {
            return Err(StrataError::Corruption(format!(
                "SSTable index block exceeds maximum size: {} > {MAX_INDEX_BLOCK_SIZE}",
                footer.index_handle.size
            )));
        }
        let index_raw = read_block_raw(&file, footer.index_handle)?;
        let index_block = Block::decode_verified(index_raw)?;
        if index_block.is_empty() {
            return Err(StrataError::Corruption(
                "SSTable index block must contain at least one entry".to_string(),
            ));
        }

        let mut index: Vec<IndexEntry> = Vec::with_capacity(index_block.num_entries());
        let mut prev_block_end = 0u64;
        for i in 0..index_block.num_entries() {
            let (last_key_ref, handle) = index_block.get_index_entry(i)?;
            let last_key = last_key_ref.to_owned_key();
            if let Some(prev) = index.last() {
                if compare_internal_key(
                    &prev.last_key.user_key,
                    prev.last_key.seq,
                    prev.last_key.kind,
                    &last_key.user_key,
                    last_key.seq,
                    last_key.kind,
                ) != Ordering::Less
                {
                    return Err(StrataError::Corruption(
                        "SSTable index entries not strictly ascending".to_string(),
                    ));
                }
            }
            if handle.size < SST_MIN_DATA_OR_INDEX_BLOCK_SIZE as u64 {
                return Err(StrataError::Corruption(format!(
                    "SSTable data block {i} too small: {} < {SST_MIN_DATA_OR_INDEX_BLOCK_SIZE}",
                    handle.size
                )));
            }
            if handle.size > MAX_DATA_BLOCK_SIZE {
                return Err(StrataError::Corruption(format!(
                    "SSTable data block {i} exceeds maximum size: {} > {MAX_DATA_BLOCK_SIZE}",
                    handle.size
                )));
            }
            if handle.offset != prev_block_end {
                return Err(StrataError::Corruption(format!(
                    "SSTable data block {i} offset {} does not match expected contiguous offset {prev_block_end}",
                    handle.offset
                )));
            }
            let block_end = handle.end()?;
            if block_end > data_region_end {
                return Err(StrataError::Corruption(format!(
                    "SSTable data block {i} end {block_end} exceeds data region end {data_region_end}"
                )));
            }
            prev_block_end = block_end;
            index.push(IndexEntry { last_key, handle });
        }
        if prev_block_end != data_region_end {
            return Err(StrataError::Corruption(format!(
                "SSTable data blocks end at {prev_block_end}, expected data region end {data_region_end}"
            )));
        }

        // 3. Load & validate optional Bloom Filter Block (bypassing cache).
        let bloom = if footer.filter_handle.size == 0 {
            BloomFilter::empty()
        } else {
            if footer.filter_handle.size > MAX_FILTER_BLOCK_SIZE {
                return Err(StrataError::Corruption(format!(
                    "SSTable filter block exceeds maximum size: {} > {MAX_FILTER_BLOCK_SIZE}",
                    footer.filter_handle.size
                )));
            }
            let filter_raw = read_block_raw(&file, footer.filter_handle)?;
            let payload = verify_block_trailer(&filter_raw)?;
            BloomFilter::decode(payload)?
        };

        // 4. Read Data Block 0 directly (bypassing cache) to reconstruct `min_key`.
        let block0_raw = read_block_raw(&file, index[0].handle)?;
        let block0 = Block::decode_verified(block0_raw)?;
        verify_data_block_last_key(&block0, 0, index[0].last_key.as_ref())?;
        let (first_key, _) = block0.get_data_entry(0)?;
        if compare_internal_key(
            first_key.user_key,
            first_key.seq,
            first_key.kind,
            &index[0].last_key.user_key,
            index[0].last_key.seq,
            index[0].last_key.kind,
        ) == Ordering::Greater
        {
            return Err(StrataError::Corruption(
                "SSTable data block 0 first key exceeds index last key".to_string(),
            ));
        }
        let min_key = first_key.user_key.to_vec();
        let max_key = index
            .last()
            .expect("index verified non-empty")
            .last_key
            .user_key
            .clone();

        Ok(Self {
            sst_id,
            level,
            path,
            file_size,
            file,
            index,
            bloom,
            cache,
            min_key,
            max_key,
        })
    }

    /// Returns the logical SSTable file ID.
    pub fn sst_id(&self) -> u64 {
        self.sst_id
    }

    /// Returns the LSM level owning this SSTable.
    pub fn level(&self) -> u32 {
        self.level
    }

    /// Returns the filesystem path of this SSTable.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the on-disk file size in bytes.
    pub fn file_size(&self) -> u64 {
        self.file_size
    }

    /// Returns the smallest `user_key` stored in this SSTable.
    pub fn min_key(&self) -> &[u8] {
        &self.min_key
    }

    /// Returns the largest `user_key` stored in this SSTable.
    pub fn max_key(&self) -> &[u8] {
        &self.max_key
    }

    /// Returns the number of Data Blocks in this SSTable.
    pub fn block_count(&self) -> usize {
        self.index.len()
    }

    /// Returns `true` if this SSTable carries an active Bloom filter.
    pub fn has_bloom(&self) -> bool {
        !self.bloom.is_empty()
    }

    /// Looks up the newest visible entry for `user_key` with `seq <= read_seq`.
    ///
    /// Returns `Ok(Some((KeyKind::Delete, vec![])))` on a visible tombstone so callers
    /// stop searching older layers.
    pub fn get(
        &self,
        user_key: &[u8],
        read_seq: SequenceNumber,
    ) -> Result<Option<(KeyKind, Value)>> {
        if user_key < self.min_key.as_slice() || user_key > self.max_key.as_slice() {
            return Ok(None);
        }
        if !self.bloom.may_contain(user_key) {
            return Ok(None);
        }

        let target = InternalKeyRef::lookup(user_key, read_seq);
        let block_idx = self
            .index
            .partition_point(|entry| entry.last_key.as_ref() < target);
        if block_idx == self.index.len() {
            return Ok(None);
        }

        let block = self.load_data_block(block_idx)?;
        let entry_idx = block.find_data_entry(target)?.ok_or_else(|| {
            StrataError::Corruption(
                "SSTable data block last key precedes index last key".to_string(),
            )
        })?;
        let (key, value) = block.get_data_entry(entry_idx)?;
        if key.user_key == user_key && key.seq <= read_seq {
            Ok(Some((key.kind, value.to_vec())))
        } else {
            Ok(None)
        }
    }

    /// Returns a lazy forward iterator over all entries in canonical `InternalKey` order.
    pub fn iter(self: &Arc<Self>) -> SstIterator {
        SstIterator::new(Arc::clone(self))
    }

    fn load_data_block(&self, block_idx: usize) -> Result<Block> {
        let entry = &self.index[block_idx];
        let key = (self.sst_id, entry.handle.offset);
        if let Some(cache) = &self.cache {
            if let Some(payload) = cache.get(key) {
                return Block::from_cached_payload(payload);
            }
        }
        let raw = read_block_raw(&self.file, entry.handle)?;
        let block = Block::decode_verified(raw)?;
        verify_data_block_last_key(&block, block_idx, entry.last_key.as_ref())?;
        if let Some(cache) = &self.cache {
            cache.insert(key, Arc::clone(block.payload()));
        }
        Ok(block)
    }
}

/// Lazy, seekable forward iterator over an [`SstReader`] (`Send + 'static`).
///
/// On any I/O or corruption error, the iterator poisons itself, yields
/// `Some(Err(e))` once, and returns `None` on all subsequent `next()` calls.
pub struct SstIterator {
    reader: Arc<SstReader>,
    block_idx: usize,
    entry_idx: usize,
    current_block: Option<Block>,
    finished: bool,
}

impl SstIterator {
    /// Creates an iterator positioned before the first entry (zero I/O until first access).
    pub fn new(reader: Arc<SstReader>) -> Self {
        Self {
            reader,
            block_idx: 0,
            entry_idx: 0,
            current_block: None,
            finished: false,
        }
    }

    /// Positions the iterator at entry 0 of Data Block 0.
    pub fn seek_to_first(&mut self) -> Result<()> {
        if self.reader.index.is_empty() {
            self.poison();
            return Ok(());
        }
        if self.block_idx != 0 || self.current_block.is_none() {
            match self.reader.load_data_block(0) {
                Ok(block) => self.current_block = Some(block),
                Err(e) => {
                    self.poison();
                    return Err(e);
                }
            }
        }
        self.block_idx = 0;
        self.entry_idx = 0;
        self.finished = false;
        Ok(())
    }

    /// Positions at the first entry `>= target` in canonical `InternalKey` order.
    pub fn seek(&mut self, target: InternalKeyRef<'_>) -> Result<()> {
        let block_idx = self
            .reader
            .index
            .partition_point(|entry| entry.last_key.as_ref() < target);
        if block_idx >= self.reader.index.len() {
            self.finished = true;
            self.current_block = None;
            return Ok(());
        }

        let block = if self.block_idx == block_idx {
            if let Some(existing) = self.current_block.take() {
                existing
            } else {
                match self.reader.load_data_block(block_idx) {
                    Ok(b) => b,
                    Err(e) => {
                        self.poison();
                        return Err(e);
                    }
                }
            }
        } else {
            match self.reader.load_data_block(block_idx) {
                Ok(b) => b,
                Err(e) => {
                    self.poison();
                    return Err(e);
                }
            }
        };

        let entry_idx = match block.find_data_entry(target) {
            Ok(Some(idx)) => idx,
            Ok(None) => {
                self.poison();
                return Err(StrataError::Corruption(
                    "SSTable data block last key precedes index last key".to_string(),
                ));
            }
            Err(e) => {
                self.poison();
                return Err(e);
            }
        };

        self.block_idx = block_idx;
        self.entry_idx = entry_idx;
        self.current_block = Some(block);
        self.finished = false;
        Ok(())
    }

    /// Positions at the first entry whose `user_key >= user_key` (including `u64::MAX` tombstones).
    pub fn seek_user_key(&mut self, user_key: &[u8]) -> Result<()> {
        self.seek(InternalKeyRef::lookup(user_key, SequenceNumber::MAX))
    }

    fn poison(&mut self) {
        self.finished = true;
        self.current_block = None;
    }
}

impl Iterator for SstIterator {
    type Item = Result<(InternalKey, Value)>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        loop {
            if self.current_block.is_none() {
                if self.block_idx >= self.reader.index.len() {
                    self.finished = true;
                    return None;
                }
                match self.reader.load_data_block(self.block_idx) {
                    Ok(block) => {
                        self.current_block = Some(block);
                        self.entry_idx = 0;
                    }
                    Err(e) => {
                        self.poison();
                        return Some(Err(e));
                    }
                }
            }

            let block = self.current_block.as_ref().expect("block loaded");
            if self.entry_idx >= block.num_entries() {
                self.current_block = None;
                self.block_idx += 1;
                self.entry_idx = 0;
                continue;
            }

            let decoded = block
                .get_data_entry(self.entry_idx)
                .map(|(k, v)| (k.to_owned_key(), v.to_vec()));
            match decoded {
                Ok(item) => {
                    self.entry_idx += 1;
                    return Some(Ok(item));
                }
                Err(e) => {
                    self.poison();
                    return Some(Err(e));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::sstable::block::{append_block_trailer, BlockBuilder};
    use crate::sstable::builder::SstBuilder;
    use crate::sstable::format::sst_file_name;

    static NEXT_TEST_DIR_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "stratadb-sst-reader-test-{label}-{}-{id}",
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

    fn assert_send_sync<T: Send + Sync>() {}
    fn assert_send_static<T: Send + 'static>() {}

    #[test]
    fn thread_safety_static_assertions() {
        assert_send_sync::<SstReader>();
        assert_send_static::<SstIterator>();
    }

    #[test]
    fn open_get_and_metadata_with_and_without_bloom() -> Result<()> {
        let dir = TempDir::new("basic");
        let entries = vec![
            (InternalKey::put(b"".to_vec(), 0), b"empty-k".to_vec()),
            (InternalKey::put(b"a".to_vec(), 5), b"a5".to_vec()),
            (InternalKey::delete(b"a".to_vec(), 10), Vec::new()),
            (
                InternalKey::put(b"a\x00".to_vec(), u64::MAX),
                b"nul".to_vec(),
            ),
            (InternalKey::put(b"b".to_vec(), 1), Vec::new()), // Put(b, b"")
            (InternalKey::put(b"z".to_vec(), 3), b"z3".to_vec()),
        ];
        let mut sorted = entries.clone();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));

        for (id, bpk) in [(1u64, 10usize), (2u64, 0usize)] {
            let mut builder = SstBuilder::create(dir.path(), id, 128, bpk)?;
            for (k, v) in &sorted {
                builder.add_owned(k, v)?;
            }
            let meta = builder.finish()?;
            let cache = Arc::new(BlockCache::new(64 * 1024));
            let reader = Arc::new(SstReader::open(
                dir.path().join(sst_file_name(id)),
                id,
                2,
                Some(Arc::clone(&cache)),
            )?);

            // open() must bypass BlockCache completely.
            assert_eq!(cache.hits(), 0);
            assert_eq!(cache.misses(), 0);
            assert_eq!(cache.len(), 0);

            assert_eq!(reader.sst_id(), id);
            assert_eq!(reader.level(), 2);
            assert_eq!(reader.file_size(), meta.file_size);
            assert_eq!(reader.min_key(), b"");
            assert_eq!(reader.max_key(), b"z");
            assert!(reader.block_count() >= 1);
            assert_eq!(reader.has_bloom(), bpk > 0);
            assert_eq!(reader.path(), dir.path().join(sst_file_name(id)).as_path());

            // Key checks.
            assert_eq!(
                reader.get(b"", 0)?,
                Some((KeyKind::Put, b"empty-k".to_vec()))
            );
            assert_eq!(reader.get(b"a", 15)?, Some((KeyKind::Delete, Vec::new())));
            assert_eq!(reader.get(b"a", 10)?, Some((KeyKind::Delete, Vec::new())));
            assert_eq!(reader.get(b"a", 9)?, Some((KeyKind::Put, b"a5".to_vec())));
            assert_eq!(reader.get(b"a", 4)?, None);
            assert_eq!(
                reader.get(b"a\x00", u64::MAX)?,
                Some((KeyKind::Put, b"nul".to_vec()))
            );
            assert_eq!(reader.get(b"b", 1)?, Some((KeyKind::Put, Vec::new())));
            assert_eq!(reader.get(b"b", 0)?, None);
            assert_eq!(reader.get(b"missing", 100)?, None);
            assert_eq!(reader.get(b"zz", 100)?, None); // outside max_key

            // Full iteration matches exact sorted entries.
            let got: Result<Vec<_>> = reader.iter().collect();
            assert_eq!(got?, sorted);
        }
        Ok(())
    }

    #[test]
    fn block_boundary_get_handles_same_key_and_same_seq() -> Result<()> {
        let dir = TempDir::new("boundary");
        // Tiny block_size_bytes = 1 forces exactly one entry per Data Block!
        let mut builder = SstBuilder::create(dir.path(), 10, 1, 10)?;
        let entries = vec![
            (InternalKey::put(b"k".to_vec(), 11), b"v11".to_vec()),
            (InternalKey::put(b"k".to_vec(), 10), b"v10".to_vec()),
            (InternalKey::delete(b"k".to_vec(), 10), Vec::new()),
            (InternalKey::put(b"k".to_vec(), 9), b"v9".to_vec()),
            (InternalKey::delete(b"m".to_vec(), 5), Vec::new()),
            (InternalKey::put(b"z".to_vec(), 1), b"vz".to_vec()),
        ];
        for (k, v) in &entries {
            builder.add_owned(k, v)?;
        }
        builder.finish()?;

        let reader = Arc::new(SstReader::open(
            dir.path().join(sst_file_name(10)),
            10,
            0,
            None,
        )?);
        assert_eq!(reader.block_count(), entries.len());

        // Block 1 ends with (k, 10, Put), Block 2 starts with (k, 10, Delete).
        assert_eq!(reader.get(b"k", 10)?, Some((KeyKind::Put, b"v10".to_vec())));
        // Block 0 ends with (k, 11, Put), Block 1 starts with (k, 10, Put).
        assert_eq!(reader.get(b"k", 11)?, Some((KeyKind::Put, b"v11".to_vec())));
        // Block 2 ends with (k, 10, Delete), Block 3 starts with (k, 9, Put).
        assert_eq!(reader.get(b"k", 9)?, Some((KeyKind::Put, b"v9".to_vec())));
        assert_eq!(reader.get(b"k", 8)?, None);
        // Block 4 ends with (m, 5, Delete), Block 5 starts with (z, 1, Put).
        assert_eq!(reader.get(b"m", 4)?, None);
        assert_eq!(reader.get(b"m", 5)?, Some((KeyKind::Delete, Vec::new())));

        // Verify seek and seek_user_key across block boundaries.
        let mut iter = reader.iter();
        iter.seek_user_key(b"k")?;
        assert_eq!(iter.next().transpose()?, Some(entries[0].clone()));
        iter.seek(InternalKeyRef::lookup(b"k", 10))?;
        assert_eq!(iter.next().transpose()?, Some(entries[1].clone()));
        iter.seek(InternalKeyRef::new(b"k", 10, KeyKind::Delete))?;
        assert_eq!(iter.next().transpose()?, Some(entries[2].clone()));
        iter.seek_user_key(b"zz")?;
        assert!(iter.next().is_none());
        iter.seek_to_first()?;
        assert_eq!(iter.next().transpose()?, Some(entries[0].clone()));
        Ok(())
    }

    #[test]
    fn block_cache_hit_skips_disk_and_crc_and_zero_cap_disables() -> Result<()> {
        let dir = TempDir::new("cache");
        let path = dir.path().join(sst_file_name(20));
        let mut builder = SstBuilder::create(dir.path(), 20, 1, 10)?;
        builder.add(InternalKeyRef::new(b"a", 1, KeyKind::Put), b"alpha")?;
        builder.add(InternalKeyRef::new(b"b", 1, KeyKind::Put), b"beta")?;
        builder.finish()?;

        // Zero-capacity cache never populates.
        let zero_cache = Arc::new(BlockCache::new(0));
        let r0 = SstReader::open(&path, 20, 0, Some(Arc::clone(&zero_cache)))?;
        assert_eq!(r0.get(b"a", 1)?, Some((KeyKind::Put, b"alpha".to_vec())));
        assert_eq!(zero_cache.len(), 0);
        assert_eq!(zero_cache.hits(), 0);
        assert_eq!(zero_cache.misses(), 1);

        // Positive cache populates on first read and skips disk/CRC on hit.
        let cache = Arc::new(BlockCache::new(4096));
        let reader = Arc::new(SstReader::open(&path, 20, 0, Some(Arc::clone(&cache)))?);
        assert_eq!(reader.get(b"z_out_of_range", 1)?, None);
        assert_eq!(cache.misses(), 0);
        assert_eq!(reader.get(b"a_absent", 1)?, None); // Bloom reject
        assert_eq!(cache.misses(), 0);

        assert_eq!(
            reader.get(b"a", 1)?,
            Some((KeyKind::Put, b"alpha".to_vec()))
        );
        assert_eq!(cache.misses(), 1);
        assert_eq!(cache.hits(), 0);
        assert_eq!(cache.len(), 1);
        assert!(cache.bytes_used() >= 4);

        // Corrupt byte 0 of Data Block 0 on disk!
        let mut bytes = std::fs::read(&path)?;
        bytes[0] ^= 0xFF;
        std::fs::write(&path, &bytes)?;

        // Cached block 0 STILL hits without reading disk or recomputing CRC.
        assert_eq!(
            reader.get(b"a", 1)?,
            Some((KeyKind::Put, b"alpha".to_vec()))
        );
        assert_eq!(cache.hits(), 1);

        // Iterator poisons on corrupted uncached block 1 (yields Err once, then None).
        let mut iter = reader.iter();
        assert_eq!(
            iter.next().transpose()?,
            Some((InternalKey::put(b"a".to_vec(), 1), b"alpha".to_vec()))
        );
        // Corrupt Data Block 1 directly by overwriting with garbage.
        let b1_off = reader.index[1].handle.offset as usize;
        bytes[b1_off] ^= 0xFF;
        std::fs::write(&path, &bytes)?;

        assert!(matches!(iter.next(), Some(Err(StrataError::Corruption(_)))));
        assert!(iter.next().is_none());
        assert!(iter.next().is_none());
        Ok(())
    }

    #[test]
    fn open_rejects_corrupt_sstable_variants() -> Result<()> {
        let dir = TempDir::new("corrupt_open");
        let path = dir.path().join(sst_file_name(30));

        // 1. Shorter than footer.
        std::fs::write(&path, vec![0u8; SST_FOOTER_SIZE - 1])?;
        assert!(matches!(
            SstReader::open(&path, 30, 0, None),
            Err(StrataError::Corruption(_))
        ));

        // Build a baseline valid SSTable to mutate.
        let valid_path = dir.path().join(sst_file_name(31));
        let mut builder = SstBuilder::create(dir.path(), 31, 1, 10)?;
        builder.add(InternalKeyRef::new(b"a", 2, KeyKind::Put), b"v1")?;
        builder.add(InternalKeyRef::new(b"b", 1, KeyKind::Put), b"v2")?;
        builder.finish()?;
        let valid_bytes = std::fs::read(&valid_path)?;
        let file_len = valid_bytes.len() as u64;

        // 2. Corrupted Data Block 0 byte.
        let mut bad_b0 = valid_bytes.clone();
        bad_b0[0] ^= 0x01;
        std::fs::write(&path, &bad_b0)?;
        assert!(matches!(
            SstReader::open(&path, 30, 0, None),
            Err(StrataError::Corruption(_))
        ));

        // 3. Corrupted Footer byte.
        let mut bad_footer = valid_bytes.clone();
        let last = bad_footer.len() - 1;
        bad_footer[last] ^= 0x01;
        std::fs::write(&path, &bad_footer)?;
        assert!(matches!(
            SstReader::open(&path, 30, 0, None),
            Err(StrataError::Corruption(_))
        ));

        // 4. Empty Index Block (0 entries) with valid Footer.
        let mut empty_idx = BlockBuilder::new().finish()?;
        let footer = Footer::new(
            BlockHandle {
                offset: 0,
                size: empty_idx.len() as u64,
            },
            BlockHandle::empty(),
        );
        empty_idx.extend_from_slice(&footer.encode());
        std::fs::write(&path, &empty_idx)?;
        assert!(matches!(
            SstReader::open(&path, 30, 0, None),
            Err(StrataError::Corruption(_))
        ));

        // 5. Corrupt Bloom Filter block payload.
        let orig_footer = Footer::decode(
            &valid_bytes[valid_bytes.len() - SST_FOOTER_SIZE..],
            file_len,
        )?;
        let mut bad_bloom = valid_bytes.clone();
        let bloom_off = orig_footer.filter_handle.offset as usize;
        bad_bloom[bloom_off] ^= 0x01;
        std::fs::write(&path, &bad_bloom)?;
        assert!(matches!(
            SstReader::open(&path, 30, 0, None),
            Err(StrataError::Corruption(_))
        ));

        // 6. Unsorted Index Block entries.
        let mut d0 = BlockBuilder::new();
        d0.add_data_entry(InternalKeyRef::new(b"b", 1, KeyKind::Put), b"1")?;
        let d0_bytes = d0.finish()?;
        let mut d1 = BlockBuilder::new();
        d1.add_data_entry(InternalKeyRef::new(b"a", 1, KeyKind::Put), b"2")?;
        let d1_bytes = d1.finish()?;
        let mut bad_idx = BlockBuilder::new();
        bad_idx.add_index_entry(
            InternalKeyRef::new(b"b", 1, KeyKind::Put),
            BlockHandle {
                offset: 0,
                size: d0_bytes.len() as u64,
            },
        )?;
        bad_idx.add_index_entry(
            InternalKeyRef::new(b"a", 1, KeyKind::Put),
            BlockHandle {
                offset: d0_bytes.len() as u64,
                size: d1_bytes.len() as u64,
            },
        )?;
        let bad_idx_bytes = bad_idx.finish()?;
        let mut file_bytes = Vec::new();
        file_bytes.extend_from_slice(&d0_bytes);
        file_bytes.extend_from_slice(&d1_bytes);
        let idx_off = file_bytes.len() as u64;
        file_bytes.extend_from_slice(&bad_idx_bytes);
        let f = Footer::new(
            BlockHandle {
                offset: idx_off,
                size: bad_idx_bytes.len() as u64,
            },
            BlockHandle::empty(),
        );
        file_bytes.extend_from_slice(&f.encode());
        std::fs::write(&path, &file_bytes)?;
        assert!(matches!(
            SstReader::open(&path, 30, 0, None),
            Err(StrataError::Corruption(_))
        ));

        // 7. Overlapping Data Block handles.
        let mut ov_idx = BlockBuilder::new();
        ov_idx.add_index_entry(
            InternalKeyRef::new(b"a", 1, KeyKind::Put),
            BlockHandle {
                offset: 0,
                size: d0_bytes.len() as u64,
            },
        )?;
        ov_idx.add_index_entry(
            InternalKeyRef::new(b"b", 1, KeyKind::Put),
            BlockHandle {
                offset: d0_bytes.len() as u64 - 1,
                size: d1_bytes.len() as u64,
            },
        )?;
        let ov_idx_bytes = ov_idx.finish()?;
        let mut ov_file = Vec::new();
        ov_file.extend_from_slice(&d0_bytes);
        ov_file.extend_from_slice(&d1_bytes);
        let ov_idx_off = ov_file.len() as u64;
        ov_file.extend_from_slice(&ov_idx_bytes);
        ov_file.extend_from_slice(
            &Footer::new(
                BlockHandle {
                    offset: ov_idx_off,
                    size: ov_idx_bytes.len() as u64,
                },
                BlockHandle::empty(),
            )
            .encode(),
        );
        std::fs::write(&path, &ov_file)?;
        assert!(matches!(
            SstReader::open(&path, 30, 0, None),
            Err(StrataError::Corruption(_))
        ));

        // 8. Valid CRC Bloom block with corrupt Bloom header.
        let mut bad_bloom_payload = vec![99u8, 0, 0, 0, 0, 0]; // bad version
        append_block_trailer(&mut bad_bloom_payload);
        let mut bf_file = Vec::new();
        bf_file.extend_from_slice(&d0_bytes);
        let filter_off = bf_file.len() as u64;
        bf_file.extend_from_slice(&bad_bloom_payload);
        let mut idx1 = BlockBuilder::new();
        idx1.add_index_entry(
            InternalKeyRef::new(b"b", 1, KeyKind::Put),
            BlockHandle {
                offset: 0,
                size: d0_bytes.len() as u64,
            },
        )?;
        let idx1_bytes = idx1.finish()?;
        let idx1_off = bf_file.len() as u64;
        bf_file.extend_from_slice(&idx1_bytes);
        bf_file.extend_from_slice(
            &Footer::new(
                BlockHandle {
                    offset: idx1_off,
                    size: idx1_bytes.len() as u64,
                },
                BlockHandle {
                    offset: filter_off,
                    size: bad_bloom_payload.len() as u64,
                },
            )
            .encode(),
        );
        std::fs::write(&path, &bf_file)?;
        assert!(matches!(
            SstReader::open(&path, 30, 0, None),
            Err(StrataError::Corruption(_))
        ));
        Ok(())
    }

    fn write_raw_sstable(
        path: &Path,
        data_region: &[u8],
        filter_block: Option<&[u8]>,
        index_entries: &[(InternalKeyRef<'_>, BlockHandle)],
    ) -> Result<()> {
        let mut out = Vec::from(data_region);
        let filter_handle = match filter_block {
            Some(bytes) => {
                let offset = out.len() as u64;
                out.extend_from_slice(bytes);
                BlockHandle {
                    offset,
                    size: bytes.len() as u64,
                }
            }
            None => BlockHandle::empty(),
        };
        let mut idx_builder = BlockBuilder::new();
        for &(key, handle) in index_entries {
            idx_builder.add_index_entry(key, handle)?;
        }
        let idx_bytes = idx_builder.finish()?;
        let idx_offset = out.len() as u64;
        out.extend_from_slice(&idx_bytes);
        out.extend_from_slice(
            &Footer::new(
                BlockHandle {
                    offset: idx_offset,
                    size: idx_bytes.len() as u64,
                },
                filter_handle,
            )
            .encode(),
        );
        std::fs::write(path, &out)?;
        Ok(())
    }

    #[test]
    fn open_rejects_data_block_gaps() -> Result<()> {
        let dir = TempDir::new("gaps");
        let path = dir.path().join(sst_file_name(40));

        let mut d0 = BlockBuilder::new();
        d0.add_data_entry(InternalKeyRef::new(b"a", 5, KeyKind::Put), b"v1")?;
        let d0_bytes = d0.finish()?;
        let mut d1 = BlockBuilder::new();
        d1.add_data_entry(InternalKeyRef::new(b"b", 5, KeyKind::Put), b"v2")?;
        let d1_bytes = d1.finish()?;

        // 1. Leading gap (block 0 starts at offset > 0).
        let mut leading = vec![0u8; 16];
        leading.extend_from_slice(&d0_bytes);
        write_raw_sstable(
            &path,
            &leading,
            None,
            &[(
                InternalKeyRef::new(b"a", 5, KeyKind::Put),
                BlockHandle {
                    offset: 16,
                    size: d0_bytes.len() as u64,
                },
            )],
        )?;
        assert!(matches!(
            SstReader::open(&path, 40, 0, None),
            Err(StrataError::Corruption(_))
        ));

        // 2. Inter-block gap (block 1 offset > block 0 end).
        let mut inter = d0_bytes.clone();
        inter.extend_from_slice(&[0u8; 64]);
        let d1_off = inter.len() as u64;
        inter.extend_from_slice(&d1_bytes);
        write_raw_sstable(
            &path,
            &inter,
            None,
            &[
                (
                    InternalKeyRef::new(b"a", 5, KeyKind::Put),
                    BlockHandle {
                        offset: 0,
                        size: d0_bytes.len() as u64,
                    },
                ),
                (
                    InternalKeyRef::new(b"b", 5, KeyKind::Put),
                    BlockHandle {
                        offset: d1_off,
                        size: d1_bytes.len() as u64,
                    },
                ),
            ],
        )?;
        assert!(matches!(
            SstReader::open(&path, 40, 0, None),
            Err(StrataError::Corruption(_))
        ));

        // 3. Trailing gap before Index Block (no Bloom).
        let mut trailing = d0_bytes.clone();
        trailing.extend_from_slice(&[0u8; 16]);
        write_raw_sstable(
            &path,
            &trailing,
            None,
            &[(
                InternalKeyRef::new(b"a", 5, KeyKind::Put),
                BlockHandle {
                    offset: 0,
                    size: d0_bytes.len() as u64,
                },
            )],
        )?;
        assert!(matches!(
            SstReader::open(&path, 40, 0, None),
            Err(StrataError::Corruption(_))
        ));

        // 4. Trailing gap before Bloom Filter Block.
        let bloom = BloomFilter::build(&[b"a"], 10);
        let mut bloom_block = bloom.encode();
        append_block_trailer(&mut bloom_block);
        write_raw_sstable(
            &path,
            &trailing,
            Some(&bloom_block),
            &[(
                InternalKeyRef::new(b"a", 5, KeyKind::Put),
                BlockHandle {
                    offset: 0,
                    size: d0_bytes.len() as u64,
                },
            )],
        )?;
        assert!(matches!(
            SstReader::open(&path, 40, 0, None),
            Err(StrataError::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn enforces_index_data_last_key_equality() -> Result<()> {
        let dir = TempDir::new("last_key");
        let path = dir.path().join(sst_file_name(50));

        // Case 1: index[0].last_key ("z", 5) > Data0.last_key ("a", 5), both without and with Bloom.
        let mut d_a = BlockBuilder::new();
        d_a.add_data_entry(InternalKeyRef::new(b"a", 5, KeyKind::Put), b"va")?;
        let d_a_bytes = d_a.finish()?;
        let bloom = BloomFilter::build(&[b"a"], 10);
        let mut bloom_block = bloom.encode();
        append_block_trailer(&mut bloom_block);
        for filter in [None, Some(bloom_block.as_slice())] {
            write_raw_sstable(
                &path,
                &d_a_bytes,
                filter,
                &[(
                    InternalKeyRef::new(b"z", 5, KeyKind::Put),
                    BlockHandle {
                        offset: 0,
                        size: d_a_bytes.len() as u64,
                    },
                )],
            )?;
            assert!(matches!(
                SstReader::open(&path, 50, 0, None),
                Err(StrataError::Corruption(_))
            ));
        }

        // Case 2: index[0].last_key ("a", 5) < Data0.last_key ("b", 5).
        let mut d_ab = BlockBuilder::new();
        d_ab.add_data_entry(InternalKeyRef::new(b"a", 5, KeyKind::Put), b"va")?;
        d_ab.add_data_entry(InternalKeyRef::new(b"b", 5, KeyKind::Put), b"vb")?;
        let d_ab_bytes = d_ab.finish()?;
        write_raw_sstable(
            &path,
            &d_ab_bytes,
            None,
            &[(
                InternalKeyRef::new(b"a", 5, KeyKind::Put),
                BlockHandle {
                    offset: 0,
                    size: d_ab_bytes.len() as u64,
                },
            )],
        )?;
        assert!(matches!(
            SstReader::open(&path, 50, 0, None),
            Err(StrataError::Corruption(_))
        ));

        // Case 3: Seq-DESC trap — Data0 has [("a", 10, Put), ("a", 5, Put)], index claims ("a", 10, Put).
        let mut d_seq = BlockBuilder::new();
        d_seq.add_data_entry(InternalKeyRef::new(b"a", 10, KeyKind::Put), b"v10")?;
        d_seq.add_data_entry(InternalKeyRef::new(b"a", 5, KeyKind::Put), b"v5")?;
        let d_seq_bytes = d_seq.finish()?;
        write_raw_sstable(
            &path,
            &d_seq_bytes,
            None,
            &[(
                InternalKeyRef::new(b"a", 10, KeyKind::Put),
                BlockHandle {
                    offset: 0,
                    size: d_seq_bytes.len() as u64,
                },
            )],
        )?;
        assert!(matches!(
            SstReader::open(&path, 50, 0, None),
            Err(StrataError::Corruption(_))
        ));

        // Case 4: Multi-block mismatch where Data1's last key differs from index[1].last_key.
        // open() validates block0 and succeeds lazily; loading block1 must fail and skip cache insert.
        let mut d_cd = BlockBuilder::new();
        d_cd.add_data_entry(InternalKeyRef::new(b"c", 5, KeyKind::Put), b"vc")?;
        d_cd.add_data_entry(InternalKeyRef::new(b"d", 5, KeyKind::Put), b"vd")?;
        let d_cd_bytes = d_cd.finish()?;
        let mut mb_data = d_a_bytes.clone();
        let d1_off = mb_data.len() as u64;
        mb_data.extend_from_slice(&d_cd_bytes);
        write_raw_sstable(
            &path,
            &mb_data,
            None,
            &[
                (
                    InternalKeyRef::new(b"a", 5, KeyKind::Put),
                    BlockHandle {
                        offset: 0,
                        size: d_a_bytes.len() as u64,
                    },
                ),
                (
                    InternalKeyRef::new(b"c", 5, KeyKind::Put),
                    BlockHandle {
                        offset: d1_off,
                        size: d_cd_bytes.len() as u64,
                    },
                ),
            ],
        )?;
        let cache = Arc::new(BlockCache::new(4096));
        let reader = Arc::new(SstReader::open(&path, 50, 0, Some(Arc::clone(&cache)))?);
        assert_eq!(cache.len(), 0);
        assert_eq!(reader.get(b"a", 5)?, Some((KeyKind::Put, b"va".to_vec())));
        assert_eq!(cache.len(), 1);
        assert!(matches!(
            reader.get(b"c", 5),
            Err(StrataError::Corruption(_))
        ));
        assert_eq!(cache.len(), 1);
        assert!(cache.get((50, d1_off)).is_none());

        let mut iter = reader.iter();
        assert_eq!(
            iter.next().transpose()?,
            Some((InternalKey::put(b"a".to_vec(), 5), b"va".to_vec()))
        );
        assert!(matches!(iter.next(), Some(Err(StrataError::Corruption(_)))));
        assert!(iter.next().is_none());
        assert_eq!(cache.len(), 1);
        assert!(cache.get((50, d1_off)).is_none());
        Ok(())
    }

    #[test]
    fn open_rejects_oversized_bloom_filter_before_allocating() -> Result<()> {
        use std::io::{Seek, SeekFrom, Write};

        let dir = TempDir::new("huge_bloom");
        let path = dir.path().join(sst_file_name(60));

        let mut d0 = BlockBuilder::new();
        d0.add_data_entry(InternalKeyRef::new(b"a", 1, KeyKind::Put), b"v")?;
        let d0_bytes = d0.finish()?;
        let filter_off = d0_bytes.len() as u64;
        let filter_size = MAX_FILTER_BLOCK_SIZE + 1;
        let idx_off = filter_off + filter_size;

        let mut idx = BlockBuilder::new();
        idx.add_index_entry(
            InternalKeyRef::new(b"a", 1, KeyKind::Put),
            BlockHandle {
                offset: 0,
                size: d0_bytes.len() as u64,
            },
        )?;
        let idx_bytes = idx.finish()?;
        let footer = Footer::new(
            BlockHandle {
                offset: idx_off,
                size: idx_bytes.len() as u64,
            },
            BlockHandle {
                offset: filter_off,
                size: filter_size,
            },
        )
        .encode();

        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&path)?;
        file.write_all(&d0_bytes)?;
        // Sparse seek past the oversized filter block so the test uses minimal disk.
        file.seek(SeekFrom::Start(idx_off))?;
        file.write_all(&idx_bytes)?;
        file.write_all(&footer)?;
        file.flush()?;
        drop(file);

        assert!(matches!(
            SstReader::open(&path, 60, 0, None),
            Err(StrataError::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn open_rejects_oversized_index_block_before_allocating() -> Result<()> {
        use std::io::{Seek, SeekFrom, Write};

        let dir = TempDir::new("huge_index");
        let path = dir.path().join(sst_file_name(61));
        let idx_size = MAX_INDEX_BLOCK_SIZE + 1;
        let footer = Footer::new(
            BlockHandle {
                offset: 0,
                size: idx_size,
            },
            BlockHandle { offset: 0, size: 0 },
        )
        .encode();

        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&path)?;
        file.seek(SeekFrom::Start(idx_size))?;
        file.write_all(&footer)?;
        file.flush()?;
        drop(file);

        assert!(matches!(
            SstReader::open(&path, 61, 0, None),
            Err(StrataError::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn open_rejects_oversized_data_block_before_allocating() -> Result<()> {
        use std::io::{Seek, SeekFrom, Write};

        let dir = TempDir::new("huge_data");
        let path = dir.path().join(sst_file_name(62));
        let data_size = MAX_DATA_BLOCK_SIZE + 1;

        let mut idx = BlockBuilder::new();
        idx.add_index_entry(
            InternalKeyRef::new(b"a", 1, KeyKind::Put),
            BlockHandle {
                offset: 0,
                size: data_size,
            },
        )?;
        let idx_bytes = idx.finish()?;
        let footer = Footer::new(
            BlockHandle {
                offset: data_size,
                size: idx_bytes.len() as u64,
            },
            BlockHandle { offset: 0, size: 0 },
        )
        .encode();

        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&path)?;
        file.seek(SeekFrom::Start(data_size))?;
        file.write_all(&idx_bytes)?;
        file.write_all(&footer)?;
        file.flush()?;
        drop(file);

        assert!(matches!(
            SstReader::open(&path, 62, 0, None),
            Err(StrataError::Corruption(_))
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn open_rejects_fifo_and_symlink_without_blocking() -> Result<()> {
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = TempDir::new("sst_fifo");
        let fifo = dir.path().join(sst_file_name(63));
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("invoke mkfifo");
        assert!(status.success(), "mkfifo failed");

        let fifo_c = fifo.clone();
        let (tx, rx) = mpsc::channel();
        let h = std::thread::spawn(move || {
            let res = SstReader::open(&fifo_c, 63, 0, None);
            let _ = tx.send(res.err());
        });
        let err = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("SstReader::open blocked on FIFO");
        h.join().expect("thread panicked");
        assert!(matches!(err, Some(StrataError::Corruption(_))));

        let real = dir.path().join("real.sst");
        std::fs::write(&real, b"")?;
        let link = dir.path().join(sst_file_name(64));
        std::os::unix::fs::symlink(&real, &link)?;
        assert!(matches!(
            SstReader::open(&link, 64, 0, None),
            Err(StrataError::Corruption(_))
        ));

        Ok(())
    }
}
