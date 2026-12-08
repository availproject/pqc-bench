use crate::verification_claim::PublicValuesDecodingError;
use alloc::vec::Vec;
use slh_dsa::{Context, ContextLengthError};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CommittedContext {
    bytes: Vec<u8>,
    byte_length: u8,
}

impl CommittedContext {
    pub(crate) fn new(bytes: Vec<u8>) -> Result<Self, ContextLengthError> {
        let byte_length = Context::new(&bytes)?.byte_length();
        Ok(Self { bytes, byte_length })
    }

    pub(crate) fn split_from_public_values(encoded: &[u8]) -> Result<(Self, &[u8]), PublicValuesDecodingError> {
        let (byte_length, after_byte_length) = encoded.split_first().ok_or(PublicValuesDecodingError::MissingContextLength)?;
        let (context, rest) = after_byte_length
            .split_at_checked(usize::from(*byte_length))
            .ok_or(PublicValuesDecodingError::TruncatedContext {
                declared_byte_length: *byte_length,
                actual_byte_length: after_byte_length.len(),
            })?;
        let committed_context = Self {
            bytes: context.to_vec(),
            byte_length: *byte_length,
        };
        Ok((committed_context, rest))
    }

    pub(crate) fn append_to_public_values(&self, public_values: &mut Vec<u8>) {
        public_values.push(self.byte_length);
        public_values.extend_from_slice(&self.bytes);
    }

    pub(crate) fn encoded_byte_length(&self) -> usize {
        1 + self.bytes.len()
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}
