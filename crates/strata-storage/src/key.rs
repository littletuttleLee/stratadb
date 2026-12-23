use std::cmp::Ordering;

use strata_common::{Result, StrataError};

/// Monotonically increasing logical sequence number persisted in WAL and Manifest.
pub type SequenceNumber = u64;

/// Fixed encoding overhead: `user_key_len (4) + seq (8) + kind (1)`.
pub const INTERNAL_KEY_OVERHEAD: usize = 4 + 8 + 1;

/// Upper bound on encoded `user_key` length to reject corrupt length headers safely.
pub const MAX_USER_KEY_LEN: usize = 16 * 1024 * 1024;

/// Entry kind distinguishing writes from tombstones (so empty value != delete).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KeyKind {
    Delete = 0,
    Put = 1,
}

impl KeyKind {
    /// Returns the wire tag byte for this key kind.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parses a key kind from its wire tag byte.
    #[inline]
    pub fn from_u8(byte: u8) -> Result<Self> {
        match byte {
            0 => Ok(Self::Delete),
            1 => Ok(Self::Put),
            other => Err(StrataError::Corruption(format!(
                "invalid key kind byte: {other}"
            ))),
        }
    }
}

/// Canonical LSM key comparator: `user_key ASC, seq DESC, kind DESC`.
///
/// At equal `(user_key, seq)`, [`KeyKind::Put`] (`1`) sorts strictly before
/// [`KeyKind::Delete`] (`0`).
#[inline]
pub fn compare_internal_key(
    a_user_key: &[u8],
    a_seq: SequenceNumber,
    a_kind: KeyKind,
    b_user_key: &[u8],
    b_seq: SequenceNumber,
    b_kind: KeyKind,
) -> Ordering {
    a_user_key
        .cmp(b_user_key)
        .then_with(|| b_seq.cmp(&a_seq))
        .then_with(|| b_kind.as_u8().cmp(&a_kind.as_u8()))
}

/// Owned internal key ordered by `user_key ASC, seq DESC, kind DESC`.
///
/// Wire format: `[user_key_len: u32 LE][user_key][seq: u64 LE][kind: u8]`.
/// Never compare serialized bytes directly as raw `&[u8]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct InternalKey {
    pub user_key: Vec<u8>,
    pub seq: SequenceNumber,
    pub kind: KeyKind,
}

impl InternalKey {
    /// Constructs a new [`InternalKey`].
    pub fn new(user_key: Vec<u8>, seq: SequenceNumber, kind: KeyKind) -> Self {
        Self {
            user_key,
            seq,
            kind,
        }
    }

    /// Constructs a [`KeyKind::Put`] internal key.
    pub fn put(user_key: Vec<u8>, seq: SequenceNumber) -> Self {
        Self::new(user_key, seq, KeyKind::Put)
    }

    /// Constructs a [`KeyKind::Delete`] tombstone internal key.
    pub fn delete(user_key: Vec<u8>, seq: SequenceNumber) -> Self {
        Self::new(user_key, seq, KeyKind::Delete)
    }

    /// Returns a zero-allocation borrowed view of this key.
    #[inline]
    pub fn as_ref(&self) -> InternalKeyRef<'_> {
        InternalKeyRef::new(&self.user_key, self.seq, self.kind)
    }

    /// Returns the exact encoded wire length in bytes.
    #[inline]
    pub fn encoded_len(&self) -> usize {
        INTERNAL_KEY_OVERHEAD + self.user_key.len()
    }

    /// Encodes this key into a freshly allocated byte vector.
    pub fn encode(&self) -> Vec<u8> {
        self.as_ref().encode()
    }

    /// Appends the wire encoding of this key to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        self.as_ref().encode_into(out);
    }

    /// Decodes an exact [`InternalKey`] slice, rejecting trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        InternalKeyRef::decode(bytes).map(InternalKeyRef::to_owned_key)
    }

    /// Decodes one [`InternalKey`] from the start of `bytes`, returning `(key, bytes_consumed)`.
    pub fn decode_prefix(bytes: &[u8]) -> Result<(Self, usize)> {
        let (key_ref, consumed) = InternalKeyRef::decode_prefix(bytes)?;
        Ok((key_ref.to_owned_key(), consumed))
    }
}

impl Ord for InternalKey {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        compare_internal_key(
            &self.user_key,
            self.seq,
            self.kind,
            &other.user_key,
            other.seq,
            other.kind,
        )
    }
}

impl PartialOrd for InternalKey {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Zero-allocation borrowed view of an [`InternalKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InternalKeyRef<'a> {
    pub user_key: &'a [u8],
    pub seq: SequenceNumber,
    pub kind: KeyKind,
}

impl<'a> InternalKeyRef<'a> {
    /// Constructs a borrowed [`InternalKeyRef`].
    #[inline]
    pub const fn new(user_key: &'a [u8], seq: SequenceNumber, kind: KeyKind) -> Self {
        Self {
            user_key,
            seq,
            kind,
        }
    }

    /// Seek target matching the newest visible entry for `user_key` with `entry.seq <= seq`.
    #[inline]
    pub const fn lookup(user_key: &'a [u8], seq: SequenceNumber) -> Self {
        Self::new(user_key, seq, KeyKind::Put)
    }

    /// Copies this borrowed view into an owned [`InternalKey`].
    #[inline]
    pub fn to_owned_key(self) -> InternalKey {
        InternalKey::new(self.user_key.to_vec(), self.seq, self.kind)
    }

    /// Returns the exact encoded wire length in bytes.
    #[inline]
    pub const fn encoded_len(self) -> usize {
        INTERNAL_KEY_OVERHEAD + self.user_key.len()
    }

    /// Encodes this key view into a freshly allocated byte vector.
    pub fn encode(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out);
        out
    }

    /// Appends the wire encoding of this key view to `out`.
    pub fn encode_into(self, out: &mut Vec<u8>) {
        let key_len = u32::try_from(self.user_key.len()).expect("user_key exceeds u32::MAX");
        out.reserve(INTERNAL_KEY_OVERHEAD + self.user_key.len());
        out.extend_from_slice(&key_len.to_le_bytes());
        out.extend_from_slice(self.user_key);
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.push(self.kind.as_u8());
    }

    /// Decodes an exact [`InternalKeyRef`] slice, rejecting trailing bytes.
    pub fn decode(bytes: &'a [u8]) -> Result<Self> {
        let (key_ref, consumed) = Self::decode_prefix(bytes)?;
        if consumed != bytes.len() {
            return Err(StrataError::Corruption(format!(
                "trailing bytes after internal key: consumed {consumed} of {}",
                bytes.len()
            )));
        }
        Ok(key_ref)
    }

    /// Decodes one [`InternalKeyRef`] from the start of `bytes`, returning `(ref, bytes_consumed)`.
    pub fn decode_prefix(bytes: &'a [u8]) -> Result<(Self, usize)> {
        if bytes.len() < 4 {
            return Err(StrataError::Corruption(
                "truncated internal key length".to_string(),
            ));
        }
        let user_key_len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        if user_key_len > MAX_USER_KEY_LEN {
            return Err(StrataError::Corruption(format!(
                "internal key exceeds maximum length: {user_key_len} > {MAX_USER_KEY_LEN}"
            )));
        }
        let total = INTERNAL_KEY_OVERHEAD
            .checked_add(user_key_len)
            .ok_or_else(|| StrataError::Corruption("internal key length overflow".to_string()))?;
        if bytes.len() < total {
            return Err(StrataError::Corruption(format!(
                "truncated internal key payload: need {total} bytes, got {}",
                bytes.len()
            )));
        }
        let key_end = 4 + user_key_len;
        let user_key = &bytes[4..key_end];
        let seq_bytes = [
            bytes[key_end],
            bytes[key_end + 1],
            bytes[key_end + 2],
            bytes[key_end + 3],
            bytes[key_end + 4],
            bytes[key_end + 5],
            bytes[key_end + 6],
            bytes[key_end + 7],
        ];
        let seq = u64::from_le_bytes(seq_bytes);
        let kind = KeyKind::from_u8(bytes[key_end + 8])?;
        Ok((
            Self {
                user_key,
                seq,
                kind,
            },
            total,
        ))
    }
}

impl Ord for InternalKeyRef<'_> {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        compare_internal_key(
            self.user_key,
            self.seq,
            self.kind,
            other.user_key,
            other.seq,
            other.kind,
        )
    }
}

impl PartialOrd for InternalKeyRef<'_> {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_key_round_trips() -> Result<()> {
        let key = InternalKey::put(Vec::new(), 42);
        assert_eq!(key.encoded_len(), INTERNAL_KEY_OVERHEAD);
        let encoded = key.encode();
        assert_eq!(encoded.len(), 13);

        let decoded = InternalKey::decode(&encoded)?;
        assert_eq!(decoded, key);
        assert_eq!(InternalKeyRef::decode(&encoded)?, key.as_ref());
        Ok(())
    }

    #[test]
    fn canonical_ordering_handles_prefixes_seq_and_kind() {
        let mut keys = vec![
            InternalKey::put(b"b".to_vec(), u64::MAX),
            InternalKey::delete(b"a\x00".to_vec(), 1),
            InternalKey::put(b"a\xff".to_vec(), 10),
            InternalKey::delete(b"a".to_vec(), 0),
            InternalKey::put(b"a\x00".to_vec(), u64::MAX),
            InternalKey::put(b"a".to_vec(), 0),
            InternalKey::put(b"a\x00".to_vec(), 1),
            InternalKey::delete(b"\x00".to_vec(), u64::MAX),
            InternalKey::put(Vec::new(), 0),
        ];
        keys.sort();

        let expected = vec![
            InternalKey::put(Vec::new(), 0),
            InternalKey::delete(b"\x00".to_vec(), u64::MAX),
            InternalKey::put(b"a".to_vec(), 0),
            InternalKey::delete(b"a".to_vec(), 0),
            InternalKey::put(b"a\x00".to_vec(), u64::MAX),
            InternalKey::put(b"a\x00".to_vec(), 1),
            InternalKey::delete(b"a\x00".to_vec(), 1),
            InternalKey::put(b"a\xff".to_vec(), 10),
            InternalKey::put(b"b".to_vec(), u64::MAX),
        ];
        assert_eq!(keys, expected);

        // Verify Ord consistency with Eq across all pairs.
        for a in &keys {
            for b in &keys {
                assert_eq!(a.cmp(b) == Ordering::Equal, a == b);
                assert_eq!(a.as_ref().cmp(&b.as_ref()), a.cmp(b));
            }
        }
    }

    #[test]
    fn lookup_seek_target_orders_correctly() {
        let target = InternalKeyRef::lookup(b"k", 10);
        assert!(InternalKeyRef::new(b"k", 11, KeyKind::Delete) < target);
        assert!(InternalKeyRef::new(b"k", u64::MAX, KeyKind::Put) < target);
        assert_eq!(InternalKeyRef::new(b"k", 10, KeyKind::Put), target);
        assert!(target < InternalKeyRef::new(b"k", 10, KeyKind::Delete));
        assert!(target < InternalKeyRef::new(b"k", 9, KeyKind::Put));
        assert!(target < InternalKeyRef::new(b"k", 0, KeyKind::Delete));
    }

    #[test]
    fn decode_prefix_handles_trailing_payload() -> Result<()> {
        let key = InternalKey::delete(b"hello\x00world".to_vec(), 999);
        let mut buf = key.encode();
        buf.extend_from_slice(b"value-bytes");

        let (decoded, consumed) = InternalKey::decode_prefix(&buf)?;
        assert_eq!(decoded, key);
        assert_eq!(consumed, key.encoded_len());
        assert_eq!(&buf[consumed..], b"value-bytes");

        let (decoded_ref, ref_consumed) = InternalKeyRef::decode_prefix(&buf)?;
        assert_eq!(decoded_ref, key.as_ref());
        assert_eq!(ref_consumed, consumed);

        // Exact decode must reject the trailing value bytes.
        assert!(matches!(
            InternalKey::decode(&buf),
            Err(StrataError::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn decode_rejects_corrupt_and_truncated_inputs() {
        // Empty and truncated headers/payloads (0..13 bytes).
        for len in 0..INTERNAL_KEY_OVERHEAD {
            let bytes = vec![0u8; len];
            assert!(matches!(
                InternalKeyRef::decode_prefix(&bytes),
                Err(StrataError::Corruption(_))
            ));
        }

        // Declared user_key_len exceeds remaining bytes.
        let mut short_payload = Vec::new();
        short_payload.extend_from_slice(&5u32.to_le_bytes());
        short_payload.extend_from_slice(b"abc");
        short_payload.extend_from_slice(&1u64.to_le_bytes());
        short_payload.push(KeyKind::Put.as_u8());
        assert!(matches!(
            InternalKey::decode(&short_payload),
            Err(StrataError::Corruption(_))
        ));

        // Declared user_key_len exceeds MAX_USER_KEY_LEN.
        let mut oversized = Vec::new();
        oversized.extend_from_slice(&((MAX_USER_KEY_LEN as u32) + 1).to_le_bytes());
        oversized.extend_from_slice(&[0u8; 16]);
        assert!(matches!(
            InternalKey::decode_prefix(&oversized),
            Err(StrataError::Corruption(_))
        ));

        // Invalid kind bytes (2 and 0xFF).
        for bad_kind in [2u8, 0xFFu8] {
            let mut buf = InternalKey::put(b"k".to_vec(), 7).encode();
            *buf.last_mut().expect("non-empty") = bad_kind;
            assert!(matches!(
                InternalKey::decode(&buf),
                Err(StrataError::Corruption(_))
            ));
        }
    }
}
