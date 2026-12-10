//! Avail's block header, SCALE-encoded as Avail encodes it, hashed with Keccak-256 in place of Blake2b.

use alloc::vec::Vec;
use parity_scale_codec::{Compact, Encode};

/// The consensus engine id of BABE's digest items.
pub const BABE_ENGINE_ID: [u8; 4] = *b"BABE";

/// A header digest item, encoded as `sp_runtime::generic::DigestItem`: its type byte, then its fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DigestItem {
    PreRuntime([u8; 4], Vec<u8>),
    Consensus([u8; 4], Vec<u8>),
    Seal([u8; 4], Vec<u8>),
    Other(Vec<u8>),
    RuntimeEnvironmentUpdated,
}

/// An Avail header: parent hash, block number (SCALE compact), state and extrinsics roots, the digest, and the
/// SCALE-encoded header extension, which BABE does not read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvailHeader {
    parent_hash: [u8; 32],
    number: u32,
    state_root: [u8; 32],
    extrinsics_root: [u8; 32],
    digest: Vec<DigestItem>,
    extension: Vec<u8>,
}

impl DigestItem {
    /// `DigestItemType` of `sp_runtime`.
    #[must_use]
    pub fn type_byte(&self) -> u8 {
        match self {
            Self::Other(_) => 0,
            Self::Consensus(..) => 4,
            Self::Seal(..) => 5,
            Self::PreRuntime(..) => 6,
            Self::RuntimeEnvironmentUpdated => 8,
        }
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        out.push(self.type_byte());
        match self {
            Self::PreRuntime(engine, data) | Self::Consensus(engine, data) | Self::Seal(engine, data) => {
                out.extend_from_slice(engine);
                data.encode_to(out);
            }
            Self::Other(data) => data.encode_to(out),
            Self::RuntimeEnvironmentUpdated => {}
        }
    }
}

/// `len` as SCALE encodes a collection's length.
fn encode_length(len: usize, out: &mut Vec<u8>) {
    Compact(u32::try_from(len).unwrap_or(u32::MAX)).encode_to(out);
}

impl AvailHeader {
    #[must_use]
    pub fn new(parent_hash: [u8; 32], number: u32, state_root: [u8; 32], extrinsics_root: [u8; 32], digest: Vec<DigestItem>, extension: Vec<u8>) -> Self {
        Self {
            parent_hash,
            number,
            state_root,
            extrinsics_root,
            digest,
            extension,
        }
    }

    #[must_use]
    pub fn parent_hash(&self) -> [u8; 32] {
        self.parent_hash
    }

    #[must_use]
    pub fn number(&self) -> u32 {
        self.number
    }

    #[must_use]
    pub fn state_root(&self) -> [u8; 32] {
        self.state_root
    }

    #[must_use]
    pub fn extrinsics_root(&self) -> [u8; 32] {
        self.extrinsics_root
    }

    #[must_use]
    pub fn digest(&self) -> &[DigestItem] {
        &self.digest
    }

    #[must_use]
    pub fn extension(&self) -> &[u8] {
        &self.extension
    }

    /// The SCALE encoding, with the first `item_count` digest items.
    fn encode_with_items(&self, item_count: usize) -> Vec<u8> {
        let items = self.digest.get(..item_count).unwrap_or(&self.digest);
        let mut out = Vec::new();
        out.extend_from_slice(&self.parent_hash);
        Compact(self.number).encode_to(&mut out);
        out.extend_from_slice(&self.state_root);
        out.extend_from_slice(&self.extrinsics_root);
        encode_length(items.len(), &mut out);
        for item in items {
            item.encode_to(&mut out);
        }
        out.extend_from_slice(&self.extension);
        out
    }

    /// The SCALE encoding of the whole header.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.encode_with_items(self.digest.len())
    }

    /// The header's hash: Keccak-256 of its encoding.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        leanvm_keccak256::hash(&self.encode())
    }

    /// The SCALE encoding without the last digest item: the header a BABE seal signs.
    #[must_use]
    pub fn encode_unsealed(&self) -> Vec<u8> {
        self.encode_with_items(self.digest.len().saturating_sub(1))
    }

    /// The hash a BABE seal signs: Keccak-256 of the header without its last digest item.
    #[must_use]
    pub fn pre_hash(&self) -> [u8; 32] {
        leanvm_keccak256::hash(&self.encode_unsealed())
    }

    /// The last digest item's engine and data, if it is a seal.
    #[must_use]
    pub fn seal(&self) -> Option<(&[u8; 4], &[u8])> {
        match self.digest.last() {
            Some(DigestItem::Seal(engine, data)) => Some((engine, data)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AvailHeader, BABE_ENGINE_ID, DigestItem};
    use std::vec;
    use std::vec::Vec;

    fn header(digest: Vec<DigestItem>) -> AvailHeader {
        AvailHeader::new([1; 32], 2_000_000, [2; 32], [3; 32], digest, vec![0xee, 0xff])
    }

    #[test]
    fn encoding_is_scale_with_a_compact_number_and_typed_digest_items() {
        let encoded = header(vec![
            DigestItem::PreRuntime(BABE_ENGINE_ID, vec![9, 9]),
            DigestItem::Other(vec![7]),
            DigestItem::RuntimeEnvironmentUpdated,
            DigestItem::Seal(BABE_ENGINE_ID, vec![5; 3]),
        ])
        .encode();
        let mut expected = vec![1; 32];
        // 2_000_000 < 2^30: the four-byte mode, (n << 2) | 0b10, little-endian.
        expected.extend((2_000_000_u32 << 2 | 0b10).to_le_bytes());
        expected.extend([2; 32]);
        expected.extend([3; 32]);
        expected.push(4 << 2);
        expected.extend([6, b'B', b'A', b'B', b'E', 2 << 2, 9, 9]);
        expected.extend([0, 1 << 2, 7]);
        expected.push(8);
        expected.extend([5, b'B', b'A', b'B', b'E', 3 << 2, 5, 5, 5]);
        expected.extend([0xee, 0xff]);
        assert_eq!(encoded, expected);
    }

    #[test]
    fn small_numbers_use_the_one_and_two_byte_modes() {
        let one_byte = AvailHeader::new([0; 32], 63, [0; 32], [0; 32], Vec::new(), Vec::new()).encode();
        assert_eq!(one_byte.get(32..34), Some([63 << 2, 0].as_slice()));
        let two_bytes = AvailHeader::new([0; 32], 64, [0; 32], [0; 32], Vec::new(), Vec::new()).encode();
        assert_eq!(two_bytes.get(32..35), Some([1, 1, 0].as_slice()));
    }

    #[test]
    fn pre_hash_drops_the_seal_and_counts_one_item_less() {
        let sealed = header(vec![
            DigestItem::PreRuntime(BABE_ENGINE_ID, vec![9]),
            DigestItem::Seal(BABE_ENGINE_ID, vec![5; 70]),
        ]);
        let unsealed = header(vec![DigestItem::PreRuntime(BABE_ENGINE_ID, vec![9])]);
        assert_eq!(sealed.encode_unsealed(), unsealed.encode());
        assert_eq!(sealed.pre_hash(), unsealed.hash());
        assert_ne!(sealed.pre_hash(), sealed.hash());
        assert_eq!(sealed.seal(), Some((&BABE_ENGINE_ID, [5; 70].as_slice())));
        assert_eq!(unsealed.seal(), None);
    }

    #[test]
    fn hash_is_keccak_256_of_the_encoding() {
        let header = header(Vec::new());
        assert_eq!(header.hash(), leanvm_keccak256::hash(&header.encode()));
    }
}
