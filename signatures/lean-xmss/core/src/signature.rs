use core::fmt;
use leanvm_lean_xmss::{LeafIndex, LeanXmssSignature, SIG_SIZE};

pub const SIGNATURE_BYTE_LENGTH: usize = SIG_SIZE;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Signature {
    inner: LeanXmssSignature,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureLengthError {
    actual_byte_length: usize,
}

impl Signature {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SignatureLengthError> {
        let array: &[u8; SIGNATURE_BYTE_LENGTH] = bytes.try_into().map_err(|_| SignatureLengthError {
            actual_byte_length: bytes.len(),
        })?;
        Ok(Self {
            inner: LeanXmssSignature::from_bytes(array),
        })
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; SIGNATURE_BYTE_LENGTH] {
        self.inner.to_bytes()
    }

    #[must_use]
    pub fn leaf_index(&self) -> LeafIndex {
        self.inner.leaf_index()
    }

    #[must_use]
    pub fn as_lean_xmss(&self) -> &LeanXmssSignature {
        &self.inner
    }

    #[cfg(feature = "signing")]
    pub(crate) fn from_lean_xmss(inner: LeanXmssSignature) -> Self {
        Self { inner }
    }
}

impl fmt::Display for SignatureLengthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "leanXMSS signature has {} bytes, not {SIGNATURE_BYTE_LENGTH}",
            self.actual_byte_length
        )
    }
}

impl core::error::Error for SignatureLengthError {}
