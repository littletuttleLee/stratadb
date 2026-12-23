/// Reflected CRC-32C (Castagnoli) polynomial.
pub const CRC32C_POLY: u32 = 0x82F6_3B78;

/// Standard SplitMix64 golden-ratio state increment.
const SPLITMIX64_GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;

/// Compile-time 256-entry lookup table for reflected CRC32C.
const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Computes the CRC32C (Castagnoli) checksum of `data`.
#[inline]
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_update(0, data)
}

/// Incrementally updates a CRC32C checksum with `data`.
///
/// Passing `seed = 0` starts a fresh checksum:
/// `crc32c_update(crc32c(a), b) == crc32c(&[a, b].concat())`.
#[inline]
pub fn crc32c_update(seed: u32, data: &[u8]) -> u32 {
    let mut crc = !seed;
    for &byte in data {
        let idx = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

/// SplitMix64 mixing function (bijective finalizer & PRNG step).
#[inline]
pub fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(SPLITMIX64_GAMMA);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Advances a SplitMix64 PRNG state and returns the next pseudorandom `u64`.
///
/// Safe for `state == 0` because [`splitmix64`] adds the golden-ratio gamma
/// before mixing.
#[inline]
pub fn splitmix64_next(state: &mut u64) -> u64 {
    let out = splitmix64(*state);
    *state = state.wrapping_add(SPLITMIX64_GAMMA);
    out
}

/// Deterministic 64-bit hash: FNV-1a 64-bit followed by a SplitMix64 finalizer.
///
/// Uses only deterministic arithmetic, never OS-seeded standard library hashers.
#[inline]
pub fn hash64(data: &[u8]) -> u64 {
    const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

    let mut h = FNV_OFFSET_BASIS;
    for &byte in data {
        h ^= u64::from(byte);
        h = h.wrapping_mul(FNV_PRIME);
    }
    splitmix64(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Standard Castagnoli check vector for `b"123456789"`.
    const CRC32C_CHECK_VALUE: u32 = 0xE306_9283;

    #[test]
    fn crc32c_empty_and_standard_vector() {
        assert_eq!(crc32c(b""), 0);
        assert_eq!(crc32c(b"123456789"), CRC32C_CHECK_VALUE);
        assert_eq!(crc32c_update(0, b"123456789"), CRC32C_CHECK_VALUE);
    }

    #[test]
    fn crc32c_update_chains_across_arbitrary_splits() {
        let data = b"StrataDB LSM-Tree WAL & SSTable checksum test payload!\x00\xff\x7f";
        let expected = crc32c(data);

        // Split at every possible offset.
        for split in 0..=data.len() {
            let (left, right) = data.split_at(split);
            let chained = crc32c_update(crc32c(left), right);
            assert_eq!(chained, expected, "split at {split}");
        }

        // Byte-by-byte streaming with interspersed empty slices.
        let mut crc = 0u32;
        crc = crc32c_update(crc, b"");
        for byte in data {
            crc = crc32c_update(crc, std::slice::from_ref(byte));
            crc = crc32c_update(crc, b"");
        }
        assert_eq!(crc, expected);
    }

    #[test]
    fn crc32c_detects_every_single_bit_flip() {
        let data = b"critical WAL frame payload 0123456789";
        let baseline = crc32c(data);

        for byte_idx in 0..data.len() {
            for bit in 0..8 {
                let mut mutated = data.to_vec();
                mutated[byte_idx] ^= 1u8 << bit;
                assert_ne!(
                    crc32c(&mutated),
                    baseline,
                    "bit flip at byte {byte_idx} bit {bit} went undetected"
                );
            }
        }
    }

    #[test]
    fn splitmix64_seed_zero_and_progression() {
        // Known SplitMix64 output for seed = 0 (Stafford Mix13 after +gamma).
        assert_eq!(splitmix64(0), 0xE220_A839_7B1D_CDAF);

        let mut state = 0u64;
        let first = splitmix64_next(&mut state);
        let second = splitmix64_next(&mut state);
        let third = splitmix64_next(&mut state);
        assert_eq!(first, 0xE220_A839_7B1D_CDAF);
        assert_ne!(first, second);
        assert_ne!(second, third);
        assert_ne!(first, third);
    }

    #[test]
    fn hash64_is_deterministic_and_distinguishes_prefix_zeros() {
        let h_empty = hash64(b"");
        let h_one_zero = hash64(b"\x00");
        let h_two_zeros = hash64(b"\x00\x00");

        assert_eq!(h_empty, hash64(b""));
        assert_ne!(h_empty, h_one_zero);
        assert_ne!(h_empty, h_two_zeros);
        assert_ne!(h_one_zero, h_two_zeros);

        // Sequential ASCII keys should exhibit strong avalanche (average ~32 bits flipped).
        let mut total_hamming = 0u32;
        let pairs = 100usize;
        for i in 0..pairs {
            let a = format!("key{i}");
            let b = format!("key{}", i + 1);
            total_hamming += (hash64(a.as_bytes()) ^ hash64(b.as_bytes())).count_ones();
        }
        let avg_hamming = total_hamming as f64 / pairs as f64;
        assert!(
            avg_hamming > 24.0 && avg_hamming < 40.0,
            "unexpected avalanche average: {avg_hamming}"
        );
    }
}
