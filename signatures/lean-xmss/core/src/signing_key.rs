use crate::public_key::PublicKey;
use crate::signature::Signature;
use core::fmt;
use core::ops::RangeInclusive;
use leanvm_lean_xmss::{LeafIndex, LeanXmssExpandedSecretKey, Message, SECRET_KEY_LEN};

pub const KEY_SEED_BYTE_LENGTH: usize = SECRET_KEY_LEN;

pub type KeySeed = [u8; KEY_SEED_BYTE_LENGTH];

/// A `leanXMSS` key over a range of leaf indices, which signs at most once at each leaf index.
///
/// A key over every leaf index hashes `2^32` one-time keys, so benchmarks and test vectors use pruned keys.
/// The signature of a pruned key has the same size and verification cost as the signature of a full key.
pub struct SigningKey {
    inner: LeanXmssExpandedSecretKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SigningKeyError {
    EmptyLeafRange,
    LeafIndexOutsideKey {
        leaf_index: LeafIndex,
        key_leaf_indices: RangeInclusive<LeafIndex>,
    },
}

impl SigningKey {
    pub fn pruned(seed: &KeySeed, leaf_indices: RangeInclusive<LeafIndex>) -> Result<Self, SigningKeyError> {
        LeanXmssExpandedSecretKey::pruned(seed, leaf_indices)
            .map(|inner| Self { inner })
            .ok_or(SigningKeyError::EmptyLeafRange)
    }

    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey::from_lean_xmss(self.inner.public_key())
    }

    #[must_use]
    pub fn leaf_indices(&self) -> RangeInclusive<LeafIndex> {
        self.inner.leaf_indices()
    }

    /// Signs `message` with the one-time key at `leaf_index`. The caller must never reuse a leaf index.
    pub fn sign(&self, message: &Message, leaf_index: LeafIndex) -> Result<Signature, SigningKeyError> {
        let key_leaf_indices = self.leaf_indices();
        if !key_leaf_indices.contains(&leaf_index) {
            return Err(SigningKeyError::LeafIndexOutsideKey { leaf_index, key_leaf_indices });
        }
        Ok(Signature::from_lean_xmss(leanvm_lean_xmss::sign(&self.inner, message, leaf_index)))
    }
}

impl fmt::Display for SigningKeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyLeafRange => formatter.write_str("leanXMSS key needs at least one leaf index"),
            Self::LeafIndexOutsideKey { leaf_index, key_leaf_indices } => write!(
                formatter,
                "leaf index {leaf_index} is outside the leanXMSS key's leaf indices {}..={}",
                key_leaf_indices.start(),
                key_leaf_indices.end()
            ),
        }
    }
}

impl core::error::Error for SigningKeyError {}
