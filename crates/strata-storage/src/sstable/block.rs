use std::sync::Arc;

use strata_common::{Result, StrataError};

use crate::checksum::crc32c;
use crate::key::{InternalKeyRef, KeyKind, MAX_USER_KEY_LEN};
use crate::sstable::format::{
    BlockHandle, COMPRESSION_NONE, SST_BLOCK_TRAILER_SIZE, SST_MIN_DATA_OR_INDEX_BLOCK_SIZE,
};
use crate::wal::MAX_VALUE_LEN;

/// Appends `[COMPRESSION_NONE: u8][crc32c: u32 LE]` where `crc32c` covers `buf || [0]`.
pub fn append_block_trailer(buf: &mut Vec<u8>) {
    buf.push(COMPRESSION_NONE);
    let crc = crc32c(buf);
    buf.extend_from_slice(&crc.to_le_bytes());
}

/// Validates minimum length (>= 5), CRC32C (over `raw[..raw.len()-4]`), and
/// `compression_type == COMPRESSION_NONE`. Returns the payload slice excluding the trailer.
pub fn verify_block_trailer(raw: &[u8]) -> Result<&[u8]> {
    let len = raw.len();
    if len < SST_BLOCK_TRAILER_SIZE {
        return Err(StrataError::Corruption(format!(
            "SSTable block shorter than trailer: {len} < {SST_BLOCK_TRAILER_SIZE}"
        )));
    }
    let stored_crc = u32::from_le_bytes([raw[len - 4], raw[len - 3], raw[len - 2], raw[len - 1]]);
    let actual_crc = crc32c(&raw[..len - 4]);
    if actual_crc != stored_crc {
        return Err(StrataError::Corruption(format!(
            "SSTable block CRC32C mismatch: stored {stored_crc:#010x}, actual {actual_crc:#010x}"
        )));
    }
    let compression = raw[len - SST_BLOCK_TRAILER_SIZE];
    if compression != COMPRESSION_NONE {
        return Err(StrataError::Corruption(format!(
            "unsupported SSTable block compression type: {compression}"
        )));
    }
    Ok(&raw[..len - SST_BLOCK_TRAILER_SIZE])
}

/// Decodes a Data Block entry: `[InternalKey][val_len: u32 LE][value]`.
pub fn decode_data_entry(entry: &[u8]) -> Result<(InternalKeyRef<'_>, &[u8])> {
    let (key, consumed) = InternalKeyRef::decode_prefix(entry)?;
    let rest = &entry[consumed..];
    if rest.len() < 4 {
        return Err(StrataError::Corruption(
            "truncated SSTable data entry value length".to_string(),
        ));
    }
    let val_len = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
    if val_len > MAX_VALUE_LEN {
        return Err(StrataError::Corruption(format!(
            "SSTable value length exceeds MAX_VALUE_LEN: {val_len} > {MAX_VALUE_LEN}"
        )));
    }
    let expected = 4usize
        .checked_add(val_len)
        .ok_or_else(|| StrataError::Corruption("SSTable data entry length overflow".to_string()))?;
    if expected != rest.len() {
        return Err(StrataError::Corruption(format!(
            "SSTable data entry length mismatch: expected {expected}, got {}",
            rest.len()
        )));
    }
    if key.kind == KeyKind::Delete && val_len != 0 {
        return Err(StrataError::Corruption(format!(
            "SSTable delete tombstone has non-zero value length: {val_len}"
        )));
    }
    Ok((key, &rest[4..]))
}

/// Decodes an Index Block entry: `[InternalKey][BlockHandle (16 B)]`.
pub fn decode_index_entry(entry: &[u8]) -> Result<(InternalKeyRef<'_>, BlockHandle)> {
    let (key, consumed) = InternalKeyRef::decode_prefix(entry)?;
    let handle = BlockHandle::decode(&entry[consumed..])?;
    Ok((key, handle))
}

/// Builds a flat-offset-array SSTable Data or Index Block with trailer.
#[derive(Debug, Default)]
pub struct BlockBuilder {
    buf: Vec<u8>,
    offsets: Vec<u32>,
}

impl BlockBuilder {
    /// Creates an empty [`BlockBuilder`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if no entries have been added.
    pub fn is_empty(&self) -> bool {
        self.offsets.is_empty()
    }

    /// Returns the number of entries added so far.
    pub fn num_entries(&self) -> usize {
        self.offsets.len()
    }

    /// Exact on-disk byte size if finished right now:
    /// `buf.len() + offsets.len() * 4 + 4 + SST_BLOCK_TRAILER_SIZE`.
    pub fn estimated_size(&self) -> usize {
        self.buf
            .len()
            .saturating_add(self.offsets.len().saturating_mul(4))
            .saturating_add(4)
            .saturating_add(SST_BLOCK_TRAILER_SIZE)
    }

    /// Appends one Data Block entry after validating writer-side bounds.
    pub fn add_data_entry(&mut self, key: InternalKeyRef<'_>, value: &[u8]) -> Result<()> {
        if key.user_key.len() > MAX_USER_KEY_LEN {
            return Err(StrataError::Internal(format!(
                "SSTable key exceeds MAX_USER_KEY_LEN: {} > {MAX_USER_KEY_LEN}",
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
        let val_len_u32 = u32::try_from(value.len()).map_err(|_| {
            StrataError::Internal("SSTable value length exceeds u32::MAX".to_string())
        })?;
        let start = u32::try_from(self.buf.len()).map_err(|_| {
            StrataError::Internal("SSTable block offset exceeds u32::MAX".to_string())
        })?;
        if self.offsets.len() >= u32::MAX as usize {
            return Err(StrataError::Internal(
                "SSTable block entry count exceeds u32::MAX".to_string(),
            ));
        }

        key.encode_into(&mut self.buf);
        self.buf.extend_from_slice(&val_len_u32.to_le_bytes());
        self.buf.extend_from_slice(value);
        self.offsets.push(start);
        Ok(())
    }

    /// Appends one Index Block entry after validating writer-side bounds.
    pub fn add_index_entry(
        &mut self,
        last_key: InternalKeyRef<'_>,
        handle: BlockHandle,
    ) -> Result<()> {
        if last_key.user_key.len() > MAX_USER_KEY_LEN {
            return Err(StrataError::Internal(format!(
                "SSTable index key exceeds MAX_USER_KEY_LEN: {} > {MAX_USER_KEY_LEN}",
                last_key.user_key.len()
            )));
        }
        let start = u32::try_from(self.buf.len()).map_err(|_| {
            StrataError::Internal("SSTable index block offset exceeds u32::MAX".to_string())
        })?;
        if self.offsets.len() >= u32::MAX as usize {
            return Err(StrataError::Internal(
                "SSTable index block entry count exceeds u32::MAX".to_string(),
            ));
        }

        last_key.encode_into(&mut self.buf);
        handle.encode_into(&mut self.buf);
        self.offsets.push(start);
        Ok(())
    }

    /// Finalizes the block by appending the offset array, `num_entries`, and 5-byte trailer.
    pub fn finish(mut self) -> Result<Vec<u8>> {
        let num_entries = u32::try_from(self.offsets.len()).map_err(|_| {
            StrataError::Internal("SSTable block entry count exceeds u32::MAX".to_string())
        })?;
        self.buf
            .reserve(self.offsets.len().saturating_mul(4) + 4 + SST_BLOCK_TRAILER_SIZE);
        for off in &self.offsets {
            self.buf.extend_from_slice(&off.to_le_bytes());
        }
        self.buf.extend_from_slice(&num_entries.to_le_bytes());
        append_block_trailer(&mut self.buf);
        Ok(self.buf)
    }
}

/// Validated SSTable Data or Index Block holding a trailer-stripped payload (`>= 4` bytes).
///
/// Matches the value stored in [`crate::cache::BlockCache`] directly so cache hits
/// bypass disk I/O, CRC32C verification, and full offset-array scanning.
#[derive(Debug, Clone)]
pub struct Block {
    payload: Arc<[u8]>,
    offsets_start: usize,
    num_entries: usize,
}

impl Block {
    /// Verifies the trailer (size >= 9, CRC32C, `compression == 0`), strips the 5-byte
    /// trailer, validates all offset-array invariants, and wraps the payload in `Arc<[u8]>`.
    pub fn decode_verified(mut raw: Vec<u8>) -> Result<Self> {
        if raw.len() < SST_MIN_DATA_OR_INDEX_BLOCK_SIZE {
            return Err(StrataError::Corruption(format!(
                "SSTable block too small: {} < {SST_MIN_DATA_OR_INDEX_BLOCK_SIZE}",
                raw.len()
            )));
        }
        let payload_len = verify_block_trailer(&raw)?.len();
        raw.truncate(payload_len);

        let (num_entries, offsets_start) = parse_offset_header(&raw)?;
        if num_entries == 0 {
            if offsets_start != 0 {
                return Err(StrataError::Corruption(
                    "empty SSTable block contains unindexed bytes".to_string(),
                ));
            }
        } else {
            let mut prev = 0usize;
            for i in 0..num_entries {
                let off = read_u32_le(&raw[offsets_start + i * 4..]) as usize;
                if i == 0 && off != 0 {
                    return Err(StrataError::Corruption(format!(
                        "SSTable block first offset must be 0, got {off}"
                    )));
                }
                if off >= offsets_start {
                    return Err(StrataError::Corruption(format!(
                        "SSTable block offset {off} out of bounds (offsets_start={offsets_start})"
                    )));
                }
                if i > 0 && off <= prev {
                    return Err(StrataError::Corruption(format!(
                        "SSTable block offsets not strictly ascending: prev={prev}, curr={off}"
                    )));
                }
                prev = off;
            }
        }

        let payload: Arc<[u8]> = Arc::from(raw.into_boxed_slice());
        Ok(Self {
            payload,
            offsets_start,
            num_entries,
        })
    }

    /// Reconstructs a [`Block`] from a previously verified, cached payload in O(1).
    ///
    /// Skips CRC32C verification and full offset-array scanning while still guarding
    /// against malformed slices via checked arithmetic.
    pub fn from_cached_payload(payload: Arc<[u8]>) -> Result<Self> {
        let (num_entries, offsets_start) = parse_offset_header(&payload)?;
        Ok(Self {
            payload,
            offsets_start,
            num_entries,
        })
    }

    /// Returns the shared trailer-stripped payload buffer (always `>= 4` bytes).
    #[inline]
    pub fn payload(&self) -> &Arc<[u8]> {
        &self.payload
    }

    /// Returns the number of entries in this block.
    #[inline]
    pub fn num_entries(&self) -> usize {
        self.num_entries
    }

    /// Returns `true` if this block contains zero entries.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.num_entries == 0
    }

    /// Returns the raw byte slice for entry `idx`, or `None` if `idx >= num_entries`.
    pub fn entry_bytes(&self, idx: usize) -> Option<&[u8]> {
        if idx >= self.num_entries {
            return None;
        }
        let start = read_u32_le(&self.payload[self.offsets_start + idx * 4..]) as usize;
        let end = if idx + 1 < self.num_entries {
            read_u32_le(&self.payload[self.offsets_start + (idx + 1) * 4..]) as usize
        } else {
            self.offsets_start
        };
        self.payload.get(start..end)
    }

    /// Decodes Data Block entry `idx`.
    pub fn get_data_entry(&self, idx: usize) -> Result<(InternalKeyRef<'_>, &[u8])> {
        let bytes = self.entry_bytes(idx).ok_or_else(|| {
            StrataError::Corruption(format!(
                "SSTable data entry index {idx} out of range (len={})",
                self.num_entries
            ))
        })?;
        decode_data_entry(bytes)
    }

    /// Decodes Index Block entry `idx`.
    pub fn get_index_entry(&self, idx: usize) -> Result<(InternalKeyRef<'_>, BlockHandle)> {
        let bytes = self.entry_bytes(idx).ok_or_else(|| {
            StrataError::Corruption(format!(
                "SSTable index entry index {idx} out of range (len={})",
                self.num_entries
            ))
        })?;
        decode_index_entry(bytes)
    }

    /// Lower-bound binary search over Data Block entries using canonical `InternalKeyRef` order.
    ///
    /// Returns the smallest `idx` with `entry_key >= target`, or `Ok(None)` if empty or
    /// all entries are strictly `< target`. Propagates decode corruption errors cleanly.
    pub fn find_data_entry(&self, target: InternalKeyRef<'_>) -> Result<Option<usize>> {
        let mut lo = 0usize;
        let mut hi = self.num_entries;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let bytes = self.entry_bytes(mid).ok_or_else(|| {
                StrataError::Corruption(format!("SSTable data block entry {mid} slice invalid"))
            })?;
            let (key, _) = InternalKeyRef::decode_prefix(bytes)?;
            if key < target {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo < self.num_entries {
            Ok(Some(lo))
        } else {
            Ok(None)
        }
    }

    /// Lower-bound binary search over Index Block entries using canonical `InternalKeyRef` order.
    ///
    /// Returns the first `(last_key, BlockHandle)` with `last_key >= target`, or `Ok(None)`
    /// if empty or all blocks' `last_key < target`.
    pub fn find_index_entry(
        &self,
        target: InternalKeyRef<'_>,
    ) -> Result<Option<(InternalKeyRef<'_>, BlockHandle)>> {
        let mut lo = 0usize;
        let mut hi = self.num_entries;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let (key, _) = self.get_index_entry(mid)?;
            if key < target {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo < self.num_entries {
            self.get_index_entry(lo).map(Some)
        } else {
            Ok(None)
        }
    }
}

#[inline]
fn read_u32_le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[inline]
fn parse_offset_header(payload: &[u8]) -> Result<(usize, usize)> {
    let len = payload.len();
    if len < 4 {
        return Err(StrataError::Corruption(format!(
            "SSTable block payload smaller than num_entries header: {len} < 4"
        )));
    }
    let num_entries = read_u32_le(&payload[len - 4..]) as usize;
    let offsets_bytes = num_entries.checked_mul(4).ok_or_else(|| {
        StrataError::Corruption("SSTable block offset table overflow".to_string())
    })?;
    let offsets_start = len
        .checked_sub(4)
        .and_then(|x| x.checked_sub(offsets_bytes))
        .ok_or_else(|| {
            StrataError::Corruption(format!(
                "SSTable block offset table exceeds payload (num_entries={num_entries}, payload_len={len})"
            ))
        })?;
    Ok((num_entries, offsets_start))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::InternalKey;

    #[test]
    fn data_block_round_trip_and_binary_search() -> Result<()> {
        let entries = vec![
            (InternalKey::put(b"".to_vec(), 0), b"empty-key".to_vec()),
            (InternalKey::put(b"a".to_vec(), 10), b"v10".to_vec()),
            (InternalKey::delete(b"a".to_vec(), 10), Vec::new()),
            (InternalKey::put(b"a".to_vec(), 5), Vec::new()),
            (
                InternalKey::put(b"a\x00".to_vec(), u64::MAX),
                b"nul".to_vec(),
            ),
            (InternalKey::put(b"b".to_vec(), 1), b"bval".to_vec()),
        ];

        let mut builder = BlockBuilder::new();
        assert!(builder.is_empty());
        for (k, v) in &entries {
            builder.add_data_entry(k.as_ref(), v)?;
        }
        assert_eq!(builder.num_entries(), entries.len());
        let expected_size = builder.estimated_size();
        let raw = builder.finish()?;
        assert_eq!(raw.len(), expected_size);

        let block = Block::decode_verified(raw)?;
        assert_eq!(block.num_entries(), entries.len());
        assert!(!block.is_empty());
        assert!(block.payload().len() >= 4);

        // Cached payload round-trip skips full scan and preserves identical results.
        let cached = Block::from_cached_payload(Arc::clone(block.payload()))?;
        assert_eq!(cached.num_entries(), entries.len());

        for (i, (k, v)) in entries.iter().enumerate() {
            let (dk, dv) = block.get_data_entry(i)?;
            assert_eq!(dk, k.as_ref());
            assert_eq!(dv, v.as_slice());
            let (ck, cv) = cached.get_data_entry(i)?;
            assert_eq!(ck, k.as_ref());
            assert_eq!(cv, v.as_slice());
        }
        assert!(block.entry_bytes(entries.len()).is_none());

        // lookup(a, 10) hits (a, 10, Put) at index 1.
        assert_eq!(
            block.find_data_entry(InternalKeyRef::lookup(b"a", 10))?,
            Some(1)
        );
        // lookup(a, 9) skips (a, 10, *) and hits (a, 5, Put) at index 3.
        assert_eq!(
            block.find_data_entry(InternalKeyRef::lookup(b"a", 9))?,
            Some(3)
        );
        // lookup(a, 4) lands on next user key (a\x00, u64::MAX, Put) at index 4.
        assert_eq!(
            block.find_data_entry(InternalKeyRef::lookup(b"a", 4))?,
            Some(4)
        );
        // lookup(z, u64::MAX) returns None.
        assert_eq!(
            block.find_data_entry(InternalKeyRef::lookup(b"z", u64::MAX))?,
            None
        );
        Ok(())
    }

    #[test]
    fn index_block_round_trip_and_search() -> Result<()> {
        let mut builder = BlockBuilder::new();
        let h0 = BlockHandle {
            offset: 0,
            size: 100,
        };
        let h1 = BlockHandle {
            offset: 100,
            size: 120,
        };
        let k0 = InternalKey::put(b"a".to_vec(), 10);
        let k1 = InternalKey::delete(b"a".to_vec(), 10);
        let h2 = BlockHandle {
            offset: 220,
            size: 80,
        };
        let k2 = InternalKey::put(b"a".to_vec(), 8);
        builder.add_index_entry(k0.as_ref(), h0)?;
        builder.add_index_entry(k1.as_ref(), h1)?;
        builder.add_index_entry(k2.as_ref(), h2)?;
        let block = Block::decode_verified(builder.finish()?)?;

        assert_eq!(
            block.find_index_entry(InternalKeyRef::lookup(b"a", 10))?,
            Some((k0.as_ref(), h0))
        );
        assert_eq!(
            block.find_index_entry(InternalKeyRef::new(b"a", 10, KeyKind::Delete))?,
            Some((k1.as_ref(), h1))
        );
        assert_eq!(
            block.find_index_entry(InternalKeyRef::lookup(b"a", 9))?,
            Some((k2.as_ref(), h2))
        );
        assert_eq!(
            block.find_index_entry(InternalKeyRef::lookup(b"a", 7))?,
            None
        );
        assert_eq!(
            block.find_index_entry(InternalKeyRef::lookup(b"b", u64::MAX))?,
            None
        );
        Ok(())
    }

    #[test]
    fn block_rejects_corrupt_trailer_offsets_and_entries() -> Result<()> {
        let mut builder = BlockBuilder::new();
        builder.add_data_entry(InternalKeyRef::new(b"a", 1, KeyKind::Put), b"val")?;
        builder.add_data_entry(InternalKeyRef::new(b"b", 1, KeyKind::Put), b"val2")?;
        let valid = builder.finish()?;

        // Too short (< 9).
        for len in 0..SST_MIN_DATA_OR_INDEX_BLOCK_SIZE {
            assert!(matches!(
                Block::decode_verified(vec![0u8; len]),
                Err(StrataError::Corruption(_))
            ));
        }

        // Bad CRC.
        let mut bad_crc = valid.clone();
        bad_crc[0] ^= 1;
        assert!(matches!(
            Block::decode_verified(bad_crc),
            Err(StrataError::Corruption(_))
        ));

        // Bad compression byte (with recomputed valid CRC).
        let mut bad_comp = valid[..valid.len() - SST_BLOCK_TRAILER_SIZE].to_vec();
        bad_comp.push(1);
        let crc = crc32c(&bad_comp);
        bad_comp.extend_from_slice(&crc.to_le_bytes());
        assert!(matches!(
            Block::decode_verified(bad_comp),
            Err(StrataError::Corruption(_))
        ));

        // Empty block with unindexed trailing byte must fail.
        let mut empty_dirty = vec![0xAAu8];
        empty_dirty.extend_from_slice(&0u32.to_le_bytes());
        append_block_trailer(&mut empty_dirty);
        assert!(matches!(
            Block::decode_verified(empty_dirty),
            Err(StrataError::Corruption(_))
        ));

        // Non-zero offset_0 must fail.
        let mut bad_off0 = valid[..valid.len() - SST_BLOCK_TRAILER_SIZE].to_vec();
        let offsets_start = bad_off0.len() - 4 - 2 * 4;
        bad_off0[offsets_start..offsets_start + 4].copy_from_slice(&1u32.to_le_bytes());
        append_block_trailer(&mut bad_off0);
        assert!(matches!(
            Block::decode_verified(bad_off0),
            Err(StrataError::Corruption(_))
        ));

        // Non-strictly-ascending offsets (offset_1 == offset_0 == 0) must fail.
        let mut dup_off = valid[..valid.len() - SST_BLOCK_TRAILER_SIZE].to_vec();
        dup_off[offsets_start + 4..offsets_start + 8].copy_from_slice(&0u32.to_le_bytes());
        append_block_trailer(&mut dup_off);
        assert!(matches!(
            Block::decode_verified(dup_off),
            Err(StrataError::Corruption(_))
        ));

        // Offset >= offsets_start must fail.
        let mut oob_off = valid[..valid.len() - SST_BLOCK_TRAILER_SIZE].to_vec();
        oob_off[offsets_start + 4..offsets_start + 8]
            .copy_from_slice(&(offsets_start as u32).to_le_bytes());
        append_block_trailer(&mut oob_off);
        assert!(matches!(
            Block::decode_verified(oob_off),
            Err(StrataError::Corruption(_))
        ));

        // Huge num_entries exceeding payload must fail without allocation.
        let mut huge_count = Vec::new();
        huge_count.extend_from_slice(&u32::MAX.to_le_bytes());
        append_block_trailer(&mut huge_count);
        assert!(matches!(
            Block::decode_verified(huge_count),
            Err(StrataError::Corruption(_))
        ));

        // Writer rejects Delete with non-empty value.
        let mut b = BlockBuilder::new();
        assert!(matches!(
            b.add_data_entry(InternalKeyRef::new(b"x", 1, KeyKind::Delete), b"bad"),
            Err(StrataError::Internal(_))
        ));
        assert!(b.is_empty());

        // Decoder rejects Delete with non-zero value and trailing bytes.
        let mut bad_del = InternalKey::delete(b"x".to_vec(), 1).encode();
        bad_del.extend_from_slice(&1u32.to_le_bytes());
        bad_del.push(b'z');
        assert!(matches!(
            decode_data_entry(&bad_del),
            Err(StrataError::Corruption(_))
        ));

        let mut trailing = InternalKey::put(b"x".to_vec(), 1).encode();
        trailing.extend_from_slice(&0u32.to_le_bytes());
        trailing.push(0);
        assert!(matches!(
            decode_data_entry(&trailing),
            Err(StrataError::Corruption(_))
        ));
        Ok(())
    }
}
