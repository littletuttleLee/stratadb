use strata_common::{Result, StrataError};

use crate::checksum::hash64;

/// Bloom filter wire format version.
pub const BLOOM_FORMAT_VERSION: u8 = 1;

/// Fixed wire header size: `version (1) + k (1) + bit_array_len (4)`.
pub const BLOOM_HEADER_SIZE: usize = 6;

/// Minimum probe count for non-empty filters.
pub const BLOOM_MIN_K: u8 = 1;

/// Maximum probe count for non-empty filters.
pub const BLOOM_MAX_K: u8 = 30;

/// Minimum bitset width (8 bytes) for non-empty filters.
pub const BLOOM_MIN_BITS: usize = 64;

/// Upper bound on decoded Bloom filter bitset length (64 MiB).
pub const BLOOM_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Computes deterministic double-hashing pair `(h1, h2)` with odd non-zero step `h2`.
#[inline]
fn bloom_hashes(key: &[u8]) -> (u64, u64) {
    let h = hash64(key);
    let h1 = h;
    // `h2` is always odd while `num_bits = bits.len() * 8` is always even,
    // so `h2 % num_bits != 0` holds unconditionally.
    let h2 = h.rotate_right(32) | 1;
    (h1, h2)
}

/// Probabilistic set membership filter keyed on `user_key` (never full `InternalKey`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BloomFilter {
    bits: Vec<u8>,
    num_bits: usize,
    k: u8,
}

impl BloomFilter {
    /// Returns an empty (disabled/no-op) filter whose [`Self::may_contain`] always returns `true`.
    pub fn empty() -> Self {
        Self {
            bits: Vec::new(),
            num_bits: 0,
            k: 0,
        }
    }

    /// Builds a Bloom filter over `user_key` slices.
    ///
    /// Returns [`Self::empty`] when `keys` is empty or `bits_per_key == 0`.
    pub fn build(keys: &[&[u8]], bits_per_key: usize) -> Self {
        if keys.is_empty() || bits_per_key == 0 {
            return Self::empty();
        }

        let k = ((bits_per_key as f64) * std::f64::consts::LN_2)
            .round()
            .clamp(f64::from(BLOOM_MIN_K), f64::from(BLOOM_MAX_K)) as u8;

        let raw_bits = keys.len().saturating_mul(bits_per_key).max(BLOOM_MIN_BITS);
        let num_bytes = raw_bits.div_ceil(8).clamp(1, BLOOM_MAX_BYTES);
        let num_bits = num_bytes * 8;
        let mut bits = vec![0u8; num_bytes];

        for key in keys {
            let (h1, h2) = bloom_hashes(key);
            for i in 0..k {
                let bit_idx =
                    (h1.wrapping_add(u64::from(i).wrapping_mul(h2)) % (num_bits as u64)) as usize;
                bits[bit_idx / 8] |= 1u8 << (bit_idx % 8);
            }
        }

        Self { bits, num_bits, k }
    }

    /// Returns `true` if this filter has no active bitset.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.k == 0 || self.bits.is_empty()
    }

    /// Returns `false` if `key` (`user_key`) is definitely absent; `true` if possibly present.
    ///
    /// Empty filters always return `true` to guarantee zero false negatives.
    pub fn may_contain(&self, key: &[u8]) -> bool {
        if self.is_empty() {
            return true;
        }
        let (h1, h2) = bloom_hashes(key);
        let num_bits_u64 = self.num_bits as u64;
        for i in 0..self.k {
            let bit_idx = (h1.wrapping_add(u64::from(i).wrapping_mul(h2)) % num_bits_u64) as usize;
            if (self.bits[bit_idx / 8] & (1u8 << (bit_idx % 8))) == 0 {
                return false;
            }
        }
        true
    }

    /// Returns the number of probe positions per key (`0` for an empty filter).
    #[inline]
    pub fn num_probes(&self) -> u8 {
        self.k
    }

    /// Returns the byte length of the underlying bit array (`0` for an empty filter).
    #[inline]
    pub fn byte_len(&self) -> usize {
        self.bits.len()
    }

    /// Encodes the filter payload: `[version: u8][k: u8][bit_array_len: u32 LE][bits...]`.
    pub fn encode(&self) -> Vec<u8> {
        let bit_array_len = u32::try_from(self.bits.len()).expect("bloom filter exceeds u32::MAX");
        let mut out = Vec::with_capacity(BLOOM_HEADER_SIZE + self.bits.len());
        out.push(BLOOM_FORMAT_VERSION);
        out.push(self.k);
        out.extend_from_slice(&bit_array_len.to_le_bytes());
        out.extend_from_slice(&self.bits);
        out
    }

    /// Decodes a Bloom filter payload, validating version, probe count, and byte bounds.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < BLOOM_HEADER_SIZE {
            return Err(StrataError::Corruption(
                "truncated bloom filter header".to_string(),
            ));
        }
        let version = bytes[0];
        if version != BLOOM_FORMAT_VERSION {
            return Err(StrataError::Corruption(format!(
                "unsupported bloom filter version: {version}"
            )));
        }
        let k = bytes[1];
        let bit_array_len = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize;
        if bit_array_len > BLOOM_MAX_BYTES {
            return Err(StrataError::Corruption(format!(
                "bloom filter exceeds maximum size: {bit_array_len} > {BLOOM_MAX_BYTES}"
            )));
        }
        let expected_len = BLOOM_HEADER_SIZE
            .checked_add(bit_array_len)
            .ok_or_else(|| StrataError::Corruption("bloom filter length overflow".to_string()))?;
        if expected_len != bytes.len() {
            return Err(StrataError::Corruption(format!(
                "bloom filter length mismatch: expected {expected_len}, got {}",
                bytes.len()
            )));
        }
        if k == 0 {
            if bit_array_len != 0 {
                return Err(StrataError::Corruption(
                    "empty bloom filter (k=0) has non-zero bit array".to_string(),
                ));
            }
            return Ok(Self::empty());
        }
        if k > BLOOM_MAX_K {
            return Err(StrataError::Corruption(format!(
                "bloom filter probe count out of bounds: {k}"
            )));
        }
        if bit_array_len == 0 {
            return Err(StrataError::Corruption(
                "non-empty bloom filter (k>0) has zero-length bit array".to_string(),
            ));
        }
        let num_bits = bit_array_len.checked_mul(8).ok_or_else(|| {
            StrataError::Corruption("bloom filter bit count overflow".to_string())
        })?;
        Ok(Self {
            bits: bytes[BLOOM_HEADER_SIZE..].to_vec(),
            num_bits,
            k,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_disabled_filters_round_trip_with_no_false_negatives() -> Result<()> {
        let empty = BloomFilter::build(&[], 10);
        assert!(empty.is_empty());
        assert_eq!(empty.num_probes(), 0);
        assert_eq!(empty.byte_len(), 0);
        assert!(empty.may_contain(b"anything"));
        assert!(empty.may_contain(b""));
        assert_eq!(empty.encode(), vec![BLOOM_FORMAT_VERSION, 0, 0, 0, 0, 0]);
        assert_eq!(BloomFilter::decode(&empty.encode())?, empty);

        let disabled = BloomFilter::build(&[b"alpha", b"beta"], 0);
        assert!(disabled.is_empty());
        assert!(disabled.may_contain(b"alpha"));
        assert!(disabled.may_contain(b"gamma"));
        assert_eq!(BloomFilter::decode(&disabled.encode())?, disabled);
        Ok(())
    }

    #[test]
    fn zero_false_negatives_empty_key_binary_and_duplicates() -> Result<()> {
        let owned_keys: Vec<Vec<u8>> = vec![
            Vec::new(),
            Vec::new(), // duplicate
            vec![0x00],
            vec![0x00, 0x00],
            vec![0xFF],
            vec![0xFF, 0x00, 0xFF],
            b"user:1".to_vec(),
            b"user:1".to_vec(), // duplicate
            b"user:2".to_vec(),
        ];
        let key_refs: Vec<&[u8]> = owned_keys.iter().map(Vec::as_slice).collect();

        let filter = BloomFilter::build(&key_refs, 10);
        assert!(!filter.is_empty());
        assert_eq!(filter.num_probes(), 7);
        assert!(filter.byte_len() >= BLOOM_MIN_BITS / 8);

        for key in &key_refs {
            assert!(filter.may_contain(key), "false negative for {key:?}");
        }

        // Round-trip encoding preserves exact filter state and answers.
        let encoded = filter.encode();
        let decoded = BloomFilter::decode(&encoded)?;
        assert_eq!(decoded, filter);
        for key in &key_refs {
            assert!(decoded.may_contain(key));
        }

        // Determinism check: identical input yields identical encoded bytes.
        let filter2 = BloomFilter::build(&key_refs, 10);
        assert_eq!(filter2.encode(), encoded);
        Ok(())
    }

    #[test]
    fn probe_count_clamps_to_min_and_max() {
        let low = BloomFilter::build(&[b"a"], 1);
        assert_eq!(low.num_probes(), BLOOM_MIN_K);

        let high = BloomFilter::build(&[b"a"], 100);
        assert_eq!(high.num_probes(), BLOOM_MAX_K);
    }

    #[test]
    fn empirical_false_positive_rate_within_bound() {
        let count = 10_000usize;
        let present: Vec<Vec<u8>> = (0..count)
            .map(|i| format!("present-{i:08}").into_bytes())
            .collect();
        let refs: Vec<&[u8]> = present.iter().map(Vec::as_slice).collect();

        let filter = BloomFilter::build(&refs, 10);
        assert_eq!(filter.num_probes(), 7);

        for key in &refs {
            assert!(filter.may_contain(key));
        }

        let mut false_positives = 0usize;
        for i in 0..count {
            let probe = format!("absent--{i:08}");
            if filter.may_contain(probe.as_bytes()) {
                false_positives += 1;
            }
        }
        let fp_rate = false_positives as f64 / count as f64;
        assert!(
            fp_rate < 0.03,
            "false positive rate too high: {fp_rate:.4} ({false_positives}/{count})"
        );
    }

    #[test]
    fn decode_rejects_corrupt_inputs() {
        // Truncated headers (0..6 bytes).
        for len in 0..BLOOM_HEADER_SIZE {
            assert!(matches!(
                BloomFilter::decode(&vec![0u8; len]),
                Err(StrataError::Corruption(_))
            ));
        }

        // Unsupported versions.
        for bad_ver in [0u8, 2u8] {
            assert!(matches!(
                BloomFilter::decode(&[bad_ver, 0, 0, 0, 0, 0]),
                Err(StrataError::Corruption(_))
            ));
        }

        // k == 0 with non-zero bit_array_len.
        let mut k0_nonempty = vec![BLOOM_FORMAT_VERSION, 0];
        k0_nonempty.extend_from_slice(&1u32.to_le_bytes());
        k0_nonempty.push(0);
        assert!(matches!(
            BloomFilter::decode(&k0_nonempty),
            Err(StrataError::Corruption(_))
        ));

        // k out of bounds (31, 255).
        for bad_k in [31u8, 255u8] {
            let mut buf = vec![BLOOM_FORMAT_VERSION, bad_k];
            buf.extend_from_slice(&1u32.to_le_bytes());
            buf.push(0);
            assert!(matches!(
                BloomFilter::decode(&buf),
                Err(StrataError::Corruption(_))
            ));
        }

        // k > 0 with zero bit_array_len.
        let mut zero_bits = vec![BLOOM_FORMAT_VERSION, 7];
        zero_bits.extend_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            BloomFilter::decode(&zero_bits),
            Err(StrataError::Corruption(_))
        ));

        // Declared bit_array_len exceeds payload slice.
        let mut truncated = vec![BLOOM_FORMAT_VERSION, 7];
        truncated.extend_from_slice(&8u32.to_le_bytes());
        truncated.extend_from_slice(&[0u8; 4]);
        assert!(matches!(
            BloomFilter::decode(&truncated),
            Err(StrataError::Corruption(_))
        ));

        // Extra trailing byte.
        let mut trailing = BloomFilter::build(&[b"x"], 10).encode();
        trailing.push(0);
        assert!(matches!(
            BloomFilter::decode(&trailing),
            Err(StrataError::Corruption(_))
        ));

        // bit_array_len > BLOOM_MAX_BYTES.
        let mut oversized = vec![BLOOM_FORMAT_VERSION, 7];
        oversized.extend_from_slice(&((BLOOM_MAX_BYTES as u32) + 1).to_le_bytes());
        assert!(matches!(
            BloomFilter::decode(&oversized),
            Err(StrataError::Corruption(_))
        ));
    }
}
