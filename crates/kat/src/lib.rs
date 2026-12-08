mod signature_verification_vector;

use core::fmt;

pub use signature_verification_vector::{ExpectedVerdict, SignatureInterface, SignatureVerificationVector, SignatureVerificationVectorError};

const SHAKE_128S_SIMPLE_VECTORS: &str = include_str!("../../../kats/sphincs-shake-128s-simple.kat");
const RECORD_SEPARATOR: &str = "\n\n";
const FIELD_SEPARATOR: &str = " = ";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownAnswerVector {
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

#[derive(Debug)]
pub enum KnownAnswerVectorError {
    MissingField {
        field_name: &'static str,
    },
    InvalidHex {
        field_name: &'static str,
        source: const_hex::FromHexError,
    },
}

impl KnownAnswerVector {
    pub fn shake_128s_simple() -> Result<Vec<Self>, KnownAnswerVectorError> {
        SHAKE_128S_SIMPLE_VECTORS
            .split(RECORD_SEPARATOR)
            .filter(|record| !record.trim().is_empty())
            .map(Self::parse)
            .collect()
    }

    fn parse(record: &str) -> Result<Self, KnownAnswerVectorError> {
        let field = |field_name: &'static str| -> Result<Vec<u8>, KnownAnswerVectorError> {
            let hex_value = record
                .lines()
                .find_map(|line| line.strip_prefix(field_name).and_then(|rest| rest.strip_prefix(FIELD_SEPARATOR)))
                .ok_or(KnownAnswerVectorError::MissingField { field_name })?;
            const_hex::decode(hex_value).map_err(|source| KnownAnswerVectorError::InvalidHex { field_name, source })
        };
        let mut public_key = field("pk_seed")?;
        public_key.extend(field("pk_root")?);
        Ok(Self {
            public_key,
            message: field("msg")?,
            signature: field("sig")?,
        })
    }

    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    #[must_use]
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    #[must_use]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

impl fmt::Display for KnownAnswerVectorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingField { field_name } => write!(formatter, "known answer record has no `{field_name}` field"),
            Self::InvalidHex { field_name, source } => write!(formatter, "known answer field `{field_name}` is not valid hex: {source}"),
        }
    }
}

impl std::error::Error for KnownAnswerVectorError {}

#[cfg(test)]
mod tests {
    use super::KnownAnswerVector;

    const SHAKE_128S_SIMPLE_VECTOR_COUNT: usize = 100;

    #[test]
    fn shake_128s_simple_file_has_one_hundred_complete_vectors() -> Result<(), super::KnownAnswerVectorError> {
        let vectors = KnownAnswerVector::shake_128s_simple()?;
        assert_eq!(vectors.len(), SHAKE_128S_SIMPLE_VECTOR_COUNT);
        assert!(vectors.iter().all(|vector| vector.public_key().len() == 32 && vector.signature().len() == 7856));
        Ok(())
    }
}
