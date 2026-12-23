use strata_common::{Result, StrataError};

use crate::bloom::BLOOM_HEADER_SIZE;
use crate::checksum::crc32c;
use crate::key::{SequenceNumber, MAX_USER_KEY_LEN};

/// Uncompressed SSTable block codec tag.
pub const COMPRESSION_NONE: u8 = 0;

/// SSTable Footer format version.
pub const SST_FORMAT_VERSION: u32 = 1;

/// `u64::from_le_bytes(*b"STRATSST")`
pub const SST_MAGIC: u64 = 0x5453_5354_4152_5453;

/// Fixed SSTable Footer byte size at EOF.
pub const SST_FOOTER_SIZE: usize = 48;

/// Shared SSTable block trailer size: `compression_type (1) + crc32c (4)`.
pub const SST_BLOCK_TRAILER_SIZE: usize = 5;

/// Fixed encoded size of a [`BlockHandle`]: `offset (8) + size (8)`.
pub const BLOCK_HANDLE_SIZE: usize = 16;

/// Minimum Data/Index block size on disk: `num_entries (4) + trailer (5)`.
pub const SST_MIN_DATA_OR_INDEX_BLOCK_SIZE: usize = 4 + SST_BLOCK_TRAILER_SIZE; // 9

/// Minimum Bloom filter block size on disk: `BLOOM_HEADER_SIZE (6) + trailer (5)`.
pub const SST_MIN_FILTER_BLOCK_SIZE: usize = BLOOM_HEADER_SIZE + SST_BLOCK_TRAILER_SIZE; // 11

/// Returns the canonical SSTable filename (`{:06}.sst`, ADR 0002 §1.2).
pub fn sst_file_name(id: u64) -> String {
    format!("{id:06}.sst")
}

/// Returns the staging temporary SSTable filename (`{:06}.sst.tmp`).
pub fn sst_tmp_file_name(id: u64) -> String {
    format!("{id:06}.sst.tmp")
}

/// Byte span of an SSTable block on disk.
///
/// `size` is the total on-disk block size **including** the 5-byte trailer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BlockHandle {
    pub offset: u64,
    pub size: u64,
}

impl BlockHandle {
    /// Returns the sentinel empty handle `{ offset: 0, size: 0 }`.
    pub const fn empty() -> Self {
        Self { offset: 0, size: 0 }
    }

    /// Returns `true` if this handle references zero bytes.
    pub const fn is_empty(self) -> bool {
        self.size == 0
    }

    /// Returns `offset + size`, failing with [`StrataError::Corruption`] on `u64` overflow.
    pub fn end(self) -> Result<u64> {
        self.offset
            .checked_add(self.size)
            .ok_or_else(|| StrataError::Corruption("block handle offset+size overflow".to_string()))
    }

    /// Encodes this handle into a fixed 16-byte little-endian array.
    pub fn encode(self) -> [u8; BLOCK_HANDLE_SIZE] {
        let mut out = [0u8; BLOCK_HANDLE_SIZE];
        out[0..8].copy_from_slice(&self.offset.to_le_bytes());
        out[8..16].copy_from_slice(&self.size.to_le_bytes());
        out
    }

    /// Appends the 16-byte little-endian encoding to `out`.
    pub fn encode_into(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.encode());
    }

    /// Decodes an exact 16-byte slice into a [`BlockHandle`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != BLOCK_HANDLE_SIZE {
            return Err(StrataError::Corruption(format!(
                "invalid block handle length: expected {BLOCK_HANDLE_SIZE}, got {}",
                bytes.len()
            )));
        }
        let offset = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let size = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        Ok(Self { offset, size })
    }

    /// Decodes a [`BlockHandle`] from the start of `bytes`, returning `(handle, 16)`.
    pub fn decode_prefix(bytes: &[u8]) -> Result<(Self, usize)> {
        if bytes.len() < BLOCK_HANDLE_SIZE {
            return Err(StrataError::Corruption(format!(
                "truncated block handle: need {BLOCK_HANDLE_SIZE}, got {}",
                bytes.len()
            )));
        }
        let handle = Self::decode(&bytes[..BLOCK_HANDLE_SIZE])?;
        Ok((handle, BLOCK_HANDLE_SIZE))
    }
}

/// Fixed 48-byte footer located at the end of every valid SSTable file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Footer {
    pub index_handle: BlockHandle,
    pub filter_handle: BlockHandle,
    pub version: u32,
    pub magic: u64,
}

impl Footer {
    /// Constructs a new [`Footer`] populated with current format version and magic.
    pub fn new(index_handle: BlockHandle, filter_handle: BlockHandle) -> Self {
        Self {
            index_handle,
            filter_handle,
            version: SST_FORMAT_VERSION,
            magic: SST_MAGIC,
        }
    }

    /// Encodes the footer into its fixed 48-byte wire representation with trailing CRC32C.
    pub fn encode(&self) -> [u8; SST_FOOTER_SIZE] {
        let mut out = [0u8; SST_FOOTER_SIZE];
        out[0..16].copy_from_slice(&self.index_handle.encode());
        out[16..32].copy_from_slice(&self.filter_handle.encode());
        out[32..36].copy_from_slice(&self.version.to_le_bytes());
        out[36..44].copy_from_slice(&self.magic.to_le_bytes());
        let crc = crc32c(&out[0..44]);
        out[44..48].copy_from_slice(&crc.to_le_bytes());
        out
    }

    /// Decodes and validates a 48-byte footer slice against `file_len`.
    pub fn decode(bytes: &[u8], file_len: u64) -> Result<Self> {
        if bytes.len() != SST_FOOTER_SIZE {
            return Err(StrataError::Corruption(format!(
                "invalid SSTable footer length: expected {SST_FOOTER_SIZE}, got {}",
                bytes.len()
            )));
        }
        if file_len < SST_FOOTER_SIZE as u64 {
            return Err(StrataError::Corruption(format!(
                "SSTable file shorter than footer: {file_len} < {SST_FOOTER_SIZE}"
            )));
        }
        let stored_crc = u32::from_le_bytes([bytes[44], bytes[45], bytes[46], bytes[47]]);
        let actual_crc = crc32c(&bytes[0..44]);
        if actual_crc != stored_crc {
            return Err(StrataError::Corruption(format!(
                "SSTable footer CRC32C mismatch: stored {stored_crc:#010x}, actual {actual_crc:#010x}"
            )));
        }
        let index_handle = BlockHandle::decode(&bytes[0..16])?;
        let filter_handle = BlockHandle::decode(&bytes[16..32])?;
        let version = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let magic = u64::from_le_bytes([
            bytes[36], bytes[37], bytes[38], bytes[39], bytes[40], bytes[41], bytes[42], bytes[43],
        ]);
        let footer = Self {
            index_handle,
            filter_handle,
            version,
            magic,
        };
        footer.validate(file_len)?;
        Ok(footer)
    }

    /// Validates magic, version, handle bounds, overflow safety, and M1 advisory #4.
    pub fn validate(&self, file_len: u64) -> Result<()> {
        if file_len < SST_FOOTER_SIZE as u64 {
            return Err(StrataError::Corruption(format!(
                "SSTable file shorter than footer: {file_len} < {SST_FOOTER_SIZE}"
            )));
        }
        if self.magic != SST_MAGIC {
            return Err(StrataError::Corruption(format!(
                "invalid SSTable magic: {:#018x}",
                self.magic
            )));
        }
        if self.version != SST_FORMAT_VERSION {
            return Err(StrataError::Corruption(format!(
                "unsupported SSTable format version: {}",
                self.version
            )));
        }
        let data_region_end = file_len - SST_FOOTER_SIZE as u64;
        if self.index_handle.size < SST_MIN_DATA_OR_INDEX_BLOCK_SIZE as u64 {
            return Err(StrataError::Corruption(format!(
                "SSTable index block too small: {} < {SST_MIN_DATA_OR_INDEX_BLOCK_SIZE}",
                self.index_handle.size
            )));
        }
        let index_end = self.index_handle.end()?;
        if index_end != data_region_end {
            return Err(StrataError::Corruption(format!(
                "SSTable index block end {index_end} does not match footer offset {data_region_end}"
            )));
        }
        if self.filter_handle.size == 0 {
            if self.filter_handle.offset != 0 {
                return Err(StrataError::Corruption(format!(
                    "absent SSTable filter block has non-zero offset: {}",
                    self.filter_handle.offset
                )));
            }
        } else {
            if self.filter_handle.size < SST_MIN_FILTER_BLOCK_SIZE as u64 {
                return Err(StrataError::Corruption(format!(
                    "SSTable filter block too small: {} < {SST_MIN_FILTER_BLOCK_SIZE}",
                    self.filter_handle.size
                )));
            }
            let filter_end = self.filter_handle.end()?;
            if filter_end > self.index_handle.offset {
                return Err(StrataError::Corruption(format!(
                    "SSTable filter block end {filter_end} overlaps index block offset {}",
                    self.index_handle.offset
                )));
            }
        }
        Ok(())
    }
}

/// Metadata produced by [`crate::sstable::SstBuilder::finish`] matching `VersionEdit::AddFile`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SstMeta {
    pub file_id: u64,
    pub file_size: u64,
    pub min_user_key: Vec<u8>,
    pub max_user_key: Vec<u8>,
    pub min_seq: SequenceNumber,
    pub max_seq: SequenceNumber,
    pub entry_count: u64,
}

impl SstMeta {
    /// Validates SSTable metadata bounds and monotonicity invariants.
    pub fn validate(&self) -> Result<()> {
        if self.min_user_key.len() > MAX_USER_KEY_LEN {
            return Err(StrataError::Corruption(format!(
                "SSTable min_user_key exceeds MAX_USER_KEY_LEN: {} > {MAX_USER_KEY_LEN}",
                self.min_user_key.len()
            )));
        }
        if self.max_user_key.len() > MAX_USER_KEY_LEN {
            return Err(StrataError::Corruption(format!(
                "SSTable max_user_key exceeds MAX_USER_KEY_LEN: {} > {MAX_USER_KEY_LEN}",
                self.max_user_key.len()
            )));
        }
        if self.min_user_key > self.max_user_key {
            return Err(StrataError::Corruption(
                "SSTable min_user_key exceeds max_user_key".to_string(),
            ));
        }
        if self.min_seq > self.max_seq {
            return Err(StrataError::Corruption(format!(
                "SSTable min_seq {} exceeds max_seq {}",
                self.min_seq, self.max_seq
            )));
        }
        if self.entry_count == 0 {
            return Err(StrataError::Corruption(
                "SSTable metadata has zero entries".to_string(),
            ));
        }
        if self.file_size < SST_FOOTER_SIZE as u64 {
            return Err(StrataError::Corruption(format!(
                "SSTable file_size smaller than footer: {} < {SST_FOOTER_SIZE}",
                self.file_size
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sst_magic_and_file_names_match_adr() {
        assert_eq!(SST_MAGIC, u64::from_le_bytes(*b"STRATSST"));
        assert_eq!(sst_file_name(0), "000000.sst");
        assert_eq!(sst_file_name(42), "000042.sst");
        assert_eq!(sst_file_name(1_234_567), "1234567.sst");
        assert_eq!(sst_tmp_file_name(42), "000042.sst.tmp");
    }

    #[test]
    fn block_handle_round_trip_and_overflow() -> Result<()> {
        let h = BlockHandle {
            offset: 1234,
            size: 5678,
        };
        let encoded = h.encode();
        assert_eq!(BlockHandle::decode(&encoded)?, h);
        assert_eq!(h.end()?, 6912);

        let mut buf = Vec::new();
        h.encode_into(&mut buf);
        buf.extend_from_slice(b"extra");
        let (decoded, consumed) = BlockHandle::decode_prefix(&buf)?;
        assert_eq!(decoded, h);
        assert_eq!(consumed, BLOCK_HANDLE_SIZE);
        assert!(matches!(
            BlockHandle::decode(&buf),
            Err(StrataError::Corruption(_))
        ));

        let overflow = BlockHandle {
            offset: u64::MAX,
            size: 1,
        };
        assert!(matches!(overflow.end(), Err(StrataError::Corruption(_))));
        assert!(BlockHandle::empty().is_empty());
        assert!(!h.is_empty());
        Ok(())
    }

    #[test]
    fn footer_round_trip_and_strict_validation() -> Result<()> {
        let index = BlockHandle {
            offset: 200,
            size: 50,
        };
        let filter = BlockHandle {
            offset: 150,
            size: 50,
        };
        let file_len = 250 + SST_FOOTER_SIZE as u64;
        let footer = Footer::new(index, filter);
        let encoded = footer.encode();
        assert_eq!(Footer::decode(&encoded, file_len)?, footer);

        // Absent filter (0, 0) is valid.
        let no_filter = Footer::new(index, BlockHandle::empty());
        assert_eq!(Footer::decode(&no_filter.encode(), file_len)?, no_filter);

        // M1 advisory #4: size == 0 with non-zero offset MUST fail.
        let bad_filter_off = Footer::new(index, BlockHandle { offset: 1, size: 0 });
        assert!(matches!(
            Footer::decode(&bad_filter_off.encode(), file_len),
            Err(StrataError::Corruption(_))
        ));

        // Undersized filter block (1..=10) must fail.
        for bad_size in 1..SST_MIN_FILTER_BLOCK_SIZE as u64 {
            let f = Footer::new(
                index,
                BlockHandle {
                    offset: 100,
                    size: bad_size,
                },
            );
            assert!(matches!(
                Footer::decode(&f.encode(), file_len),
                Err(StrataError::Corruption(_))
            ));
        }

        // Overlapping filter and index must fail.
        let overlapping = Footer::new(
            index,
            BlockHandle {
                offset: 180,
                size: 21,
            },
        );
        assert!(matches!(
            Footer::decode(&overlapping.encode(), file_len),
            Err(StrataError::Corruption(_))
        ));

        // Bad index end must fail.
        assert!(matches!(
            Footer::decode(&encoded, file_len + 1),
            Err(StrataError::Corruption(_))
        ));

        // Undersized index block must fail.
        let tiny_index = Footer::new(
            BlockHandle {
                offset: 242,
                size: 8,
            },
            BlockHandle::empty(),
        );
        assert!(matches!(
            Footer::decode(&tiny_index.encode(), file_len),
            Err(StrataError::Corruption(_))
        ));

        // Bad magic, bad version, bad CRC.
        let mut bad_crc = encoded;
        bad_crc[44] ^= 1;
        assert!(matches!(
            Footer::decode(&bad_crc, file_len),
            Err(StrataError::Corruption(_))
        ));

        let mut bad_magic = Footer::new(index, BlockHandle::empty());
        bad_magic.magic ^= 1;
        assert!(matches!(
            Footer::decode(&bad_magic.encode(), file_len),
            Err(StrataError::Corruption(_))
        ));

        let mut bad_ver = Footer::new(index, BlockHandle::empty());
        bad_ver.version = 2;
        assert!(matches!(
            Footer::decode(&bad_ver.encode(), file_len),
            Err(StrataError::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn sst_meta_validation() -> Result<()> {
        let valid = SstMeta {
            file_id: 1,
            file_size: 120,
            min_user_key: b"a".to_vec(),
            max_user_key: b"z".to_vec(),
            min_seq: 0,
            max_seq: 10,
            entry_count: 1,
        };
        valid.validate()?;

        let mut bad_keys = valid.clone();
        bad_keys.min_user_key = b"z".to_vec();
        bad_keys.max_user_key = b"a".to_vec();
        assert!(matches!(
            bad_keys.validate(),
            Err(StrataError::Corruption(_))
        ));

        let mut bad_seq = valid.clone();
        bad_seq.min_seq = 11;
        assert!(matches!(
            bad_seq.validate(),
            Err(StrataError::Corruption(_))
        ));

        let mut empty = valid.clone();
        empty.entry_count = 0;
        assert!(matches!(empty.validate(), Err(StrataError::Corruption(_))));

        let mut small = valid;
        small.file_size = 47;
        assert!(matches!(small.validate(), Err(StrataError::Corruption(_))));
        Ok(())
    }
}
