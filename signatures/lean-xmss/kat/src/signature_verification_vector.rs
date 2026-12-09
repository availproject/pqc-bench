use core::fmt;
use core::num::ParseIntError;
use lean_xmss::GrandpaPrecommit;

const AVAIL_GRANDPA_PRECOMMIT_VECTORS: &str = include_str!("../../kats/lean-xmss-avail-grandpa-precommit.kat");
const RECORD_SEPARATOR: &str = "\n\n";
const FIELD_SEPARATOR: char = '=';
const COMMENT_PREFIX: char = '#';
const ACCEPTED_TEST_PASSED_VALUE: &str = "true";
const REJECTED_TEST_PASSED_VALUE: &str = "false";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpectedVerdict {
    Accepted,
    Rejected,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureVerificationVector {
    test_case_id: u32,
    precommit: GrandpaPrecommit,
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
    expected_verdict: ExpectedVerdict,
    reason: String,
}

#[derive(Debug)]
pub enum SignatureVerificationVectorError {
    MissingField {
        field_name: &'static str,
    },
    InvalidHex {
        field_name: &'static str,
        source: const_hex::FromHexError,
    },
    InvalidNumber {
        field_name: &'static str,
        source: ParseIntError,
    },
    InvalidTargetHashLength {
        actual_byte_length: usize,
    },
    UnknownTestPassed {
        test_passed: String,
    },
}

struct VectorRecord<'text> {
    text: &'text str,
}

impl<'text> VectorRecord<'text> {
    fn new(text: &'text str) -> Self {
        Self { text }
    }

    fn is_comment_only(&self) -> bool {
        self.text
            .lines()
            .all(|line| line.trim().is_empty() || line.trim_start().starts_with(COMMENT_PREFIX))
    }

    fn field(&self, field_name: &'static str) -> Result<&'text str, SignatureVerificationVectorError> {
        self.text
            .lines()
            .filter(|line| !line.trim_start().starts_with(COMMENT_PREFIX))
            .filter_map(|line| line.split_once(FIELD_SEPARATOR))
            .find_map(|(name, value)| (name.trim() == field_name).then_some(value.trim()))
            .ok_or(SignatureVerificationVectorError::MissingField { field_name })
    }

    fn hex_field(&self, field_name: &'static str) -> Result<Vec<u8>, SignatureVerificationVectorError> {
        const_hex::decode(self.field(field_name)?).map_err(|source| SignatureVerificationVectorError::InvalidHex { field_name, source })
    }

    fn number_field<Number: core::str::FromStr<Err = ParseIntError>>(&self, field_name: &'static str) -> Result<Number, SignatureVerificationVectorError> {
        self.field(field_name)?
            .parse()
            .map_err(|source| SignatureVerificationVectorError::InvalidNumber { field_name, source })
    }

    fn precommit(&self) -> Result<GrandpaPrecommit, SignatureVerificationVectorError> {
        let target_hash_bytes = self.hex_field("target_hash")?;
        let target_hash: [u8; 32] = target_hash_bytes
            .as_slice()
            .try_into()
            .map_err(|_| SignatureVerificationVectorError::InvalidTargetHashLength {
                actual_byte_length: target_hash_bytes.len(),
            })?;
        Ok(GrandpaPrecommit::new(
            target_hash,
            self.number_field("target_number")?,
            self.number_field("round")?,
            self.number_field("set_id")?,
        ))
    }

    fn expected_verdict(&self) -> Result<ExpectedVerdict, SignatureVerificationVectorError> {
        match self.field("test_passed")? {
            ACCEPTED_TEST_PASSED_VALUE => Ok(ExpectedVerdict::Accepted),
            REJECTED_TEST_PASSED_VALUE => Ok(ExpectedVerdict::Rejected),
            unknown_value => Err(SignatureVerificationVectorError::UnknownTestPassed {
                test_passed: unknown_value.to_owned(),
            }),
        }
    }

    fn into_vector(self) -> Result<SignatureVerificationVector, SignatureVerificationVectorError> {
        Ok(SignatureVerificationVector {
            test_case_id: self.number_field("test_case_id")?,
            precommit: self.precommit()?,
            public_key: self.hex_field("public_key")?,
            message: self.hex_field("message")?,
            signature: self.hex_field("signature")?,
            expected_verdict: self.expected_verdict()?,
            reason: self.field("reason")?.to_owned(),
        })
    }
}

impl SignatureVerificationVector {
    pub fn avail_grandpa_precommits() -> Result<Vec<Self>, SignatureVerificationVectorError> {
        AVAIL_GRANDPA_PRECOMMIT_VECTORS
            .split(RECORD_SEPARATOR)
            .map(VectorRecord::new)
            .filter(|record| !record.is_comment_only())
            .map(VectorRecord::into_vector)
            .collect()
    }

    #[must_use]
    pub fn test_case_id(&self) -> u32 {
        self.test_case_id
    }

    #[must_use]
    pub fn precommit(&self) -> &GrandpaPrecommit {
        &self.precommit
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

    #[must_use]
    pub fn expected_verdict(&self) -> ExpectedVerdict {
        self.expected_verdict
    }

    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl fmt::Display for SignatureVerificationVectorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingField { field_name } => write!(formatter, "signature verification record has no `{field_name}` field"),
            Self::InvalidHex { field_name, source } => {
                write!(formatter, "signature verification field `{field_name}` is not valid hex: {source}")
            }
            Self::InvalidNumber { field_name, source } => {
                write!(formatter, "signature verification field `{field_name}` is not a number: {source}")
            }
            Self::InvalidTargetHashLength { actual_byte_length } => {
                write!(formatter, "signature verification target hash has {actual_byte_length} bytes, not 32")
            }
            Self::UnknownTestPassed { test_passed } => {
                write!(formatter, "signature verification record has unknown `test_passed` value `{test_passed}`")
            }
        }
    }
}

impl std::error::Error for SignatureVerificationVectorError {}

#[cfg(test)]
mod tests {
    use super::{ExpectedVerdict, SignatureVerificationVector};
    use lean_xmss::{PUBLIC_KEY_BYTE_LENGTH, PublicKey, SIGNATURE_BYTE_LENGTH, Signature};
    use std::error::Error;

    const VECTOR_COUNT: usize = 13;
    const ACCEPTED_VECTOR_COUNT: usize = 5;

    #[test]
    fn every_message_is_the_keccak_256_of_its_precommit_payload() -> Result<(), Box<dyn Error>> {
        for vector in SignatureVerificationVector::avail_grandpa_precommits()? {
            assert_eq!(vector.message(), vector.precommit().message().as_slice(), "test case {}", vector.test_case_id());
        }
        Ok(())
    }

    #[test]
    fn file_has_five_vectors_that_must_verify_with_full_length_keys_and_signatures() -> Result<(), Box<dyn Error>> {
        let vectors = SignatureVerificationVector::avail_grandpa_precommits()?;
        let accepted: Vec<_> = vectors.iter().filter(|vector| vector.expected_verdict() == ExpectedVerdict::Accepted).collect();
        assert_eq!(vectors.len(), VECTOR_COUNT);
        assert_eq!(accepted.len(), ACCEPTED_VECTOR_COUNT);
        assert!(
            accepted
                .iter()
                .all(|vector| vector.public_key().len() == PUBLIC_KEY_BYTE_LENGTH && vector.signature().len() == SIGNATURE_BYTE_LENGTH)
        );
        Ok(())
    }

    #[test]
    fn native_verification_gives_the_expected_verdict_for_every_vector() -> Result<(), Box<dyn Error>> {
        for vector in SignatureVerificationVector::avail_grandpa_precommits()? {
            let accepted = match (PublicKey::from_bytes(vector.public_key()), Signature::from_bytes(vector.signature())) {
                (Ok(public_key), Ok(signature)) => public_key.verify(&vector.precommit().message(), &signature),
                (Err(_), _) | (_, Err(_)) => false,
            };
            let expected = vector.expected_verdict() == ExpectedVerdict::Accepted;
            assert_eq!(accepted, expected, "test case {} ({})", vector.test_case_id(), vector.reason());
        }
        Ok(())
    }
}
