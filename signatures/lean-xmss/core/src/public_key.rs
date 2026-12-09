use crate::signature::Signature;
use core::fmt;
use leanvm_lean_xmss::{LeanXmssPublicKey, Message, PUB_KEY_SIZE};

pub const PUBLIC_KEY_BYTE_LENGTH: usize = PUB_KEY_SIZE;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey {
    inner: LeanXmssPublicKey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKeyLengthError {
    actual_byte_length: usize,
}

impl PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PublicKeyLengthError> {
        let array: &[u8; PUBLIC_KEY_BYTE_LENGTH] = bytes.try_into().map_err(|_| PublicKeyLengthError {
            actual_byte_length: bytes.len(),
        })?;
        Ok(Self {
            inner: LeanXmssPublicKey::from_bytes(array),
        })
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_BYTE_LENGTH] {
        self.inner.to_bytes()
    }

    #[must_use]
    pub fn verify(&self, message: &Message, signature: &Signature) -> bool {
        leanvm_lean_xmss::verify(&self.inner, message, signature.as_lean_xmss())
    }

    #[must_use]
    pub fn as_lean_xmss(&self) -> &LeanXmssPublicKey {
        &self.inner
    }

    pub(crate) fn from_lean_xmss(inner: LeanXmssPublicKey) -> Self {
        Self { inner }
    }
}

impl fmt::Display for PublicKeyLengthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "leanXMSS public key has {} bytes, not {PUBLIC_KEY_BYTE_LENGTH}",
            self.actual_byte_length
        )
    }
}

impl core::error::Error for PublicKeyLengthError {}
