use core::fmt;
use core::num::ParseIntError;

const SLH_DSA_SHAKE_128S_VECTORS: &str = include_str!("../../kats/slh-dsa-shake-128s-sigver.kat");
const SLH_DSA_TURBOSHAKE_128S_VECTORS: &str = include_str!("../../kats/slh-dsa-turboshake-128s-sigver.kat");
const RECORD_SEPARATOR: &str = "\n\n";
const FIELD_SEPARATOR: char = '=';
const INTERNAL_INTERFACE_NAME: &str = "internal";
const EXTERNAL_INTERFACE_NAME: &str = "external";
const ACCEPTED_TEST_PASSED_VALUE: &str = "true";
const REJECTED_TEST_PASSED_VALUE: &str = "false";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignatureInterface {
    Internal,
    External { context: Vec<u8> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpectedVerdict {
    Accepted,
    Rejected,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureVerificationVector {
    test_case_id: u32,
    interface: SignatureInterface,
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
    InvalidTestCaseId {
        source: ParseIntError,
    },
    UnknownSignatureInterface {
        interface_name: String,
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

    fn field(&self, field_name: &'static str) -> Result<&'text str, SignatureVerificationVectorError> {
        self.text
            .lines()
            .filter_map(|line| line.split_once(FIELD_SEPARATOR))
            .find_map(|(name, value)| (name.trim() == field_name).then_some(value.trim()))
            .ok_or(SignatureVerificationVectorError::MissingField { field_name })
    }

    fn hex_field(&self, field_name: &'static str) -> Result<Vec<u8>, SignatureVerificationVectorError> {
        const_hex::decode(self.field(field_name)?).map_err(|source| SignatureVerificationVectorError::InvalidHex { field_name, source })
    }

    fn interface(&self) -> Result<SignatureInterface, SignatureVerificationVectorError> {
        match self.field("signature_interface")? {
            INTERNAL_INTERFACE_NAME => Ok(SignatureInterface::Internal),
            EXTERNAL_INTERFACE_NAME => Ok(SignatureInterface::External {
                context: self.hex_field("context")?,
            }),
            unknown_name => Err(SignatureVerificationVectorError::UnknownSignatureInterface {
                interface_name: unknown_name.to_owned(),
            }),
        }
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
            test_case_id: self
                .field("test_case_id")?
                .parse()
                .map_err(|source| SignatureVerificationVectorError::InvalidTestCaseId { source })?,
            interface: self.interface()?,
            public_key: self.hex_field("public_key")?,
            message: self.hex_field("message")?,
            signature: self.hex_field("signature")?,
            expected_verdict: self.expected_verdict()?,
            reason: self.field("reason")?.to_owned(),
        })
    }
}

impl SignatureVerificationVector {
    pub fn slh_dsa_shake_128s() -> Result<Vec<Self>, SignatureVerificationVectorError> {
        Self::parse_records(SLH_DSA_SHAKE_128S_VECTORS)
    }

    pub fn slh_dsa_turboshake_128s() -> Result<Vec<Self>, SignatureVerificationVectorError> {
        Self::parse_records(SLH_DSA_TURBOSHAKE_128S_VECTORS)
    }

    fn parse_records(text: &str) -> Result<Vec<Self>, SignatureVerificationVectorError> {
        text.split(RECORD_SEPARATOR)
            .filter(|record| !record.trim().is_empty())
            .map(|record| VectorRecord::new(record).into_vector())
            .collect()
    }

    #[must_use]
    pub fn test_case_id(&self) -> u32 {
        self.test_case_id
    }

    #[must_use]
    pub fn interface(&self) -> &SignatureInterface {
        &self.interface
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
            Self::InvalidTestCaseId { source } => write!(formatter, "signature verification test case id is not a number: {source}"),
            Self::UnknownSignatureInterface { interface_name } => {
                write!(formatter, "signature verification record has unknown interface `{interface_name}`")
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
    use super::{ExpectedVerdict, SignatureInterface, SignatureVerificationVector};
    use std::error::Error;

    const VECTOR_COUNT_PER_INTERFACE: usize = 14;
    const ACCEPTED_VECTOR_COUNT: usize = 4;
    const EMPTY_CONTEXT_TEST_CASE_ID: u32 = 349;
    const TURBOSHAKE_EMPTY_CONTEXT_TEST_CASE_ID: u32 = 8;

    #[test]
    fn shake_128s_file_has_fourteen_internal_and_fourteen_external_vectors() -> Result<(), Box<dyn Error>> {
        let vectors = SignatureVerificationVector::slh_dsa_shake_128s()?;
        let internal_count = vectors.iter().filter(|vector| vector.interface() == &SignatureInterface::Internal).count();
        assert_eq!(internal_count, VECTOR_COUNT_PER_INTERFACE);
        assert_eq!(vectors.len() - internal_count, VECTOR_COUNT_PER_INTERFACE);
        Ok(())
    }

    #[test]
    fn shake_128s_file_has_four_vectors_that_must_verify() -> Result<(), Box<dyn Error>> {
        let vectors = SignatureVerificationVector::slh_dsa_shake_128s()?;
        let accepted_vectors: Vec<_> = vectors.iter().filter(|vector| vector.expected_verdict() == ExpectedVerdict::Accepted).collect();
        assert_eq!(accepted_vectors.len(), ACCEPTED_VECTOR_COUNT);
        assert!(
            accepted_vectors
                .iter()
                .all(|vector| vector.public_key().len() == 32 && vector.signature().len() == 7856)
        );
        Ok(())
    }

    #[test]
    fn empty_context_field_gives_empty_external_context() -> Result<(), Box<dyn Error>> {
        let vectors = SignatureVerificationVector::slh_dsa_shake_128s()?;
        let vector = vectors
            .iter()
            .find(|vector| vector.test_case_id() == EMPTY_CONTEXT_TEST_CASE_ID)
            .ok_or("no empty context vector")?;
        assert_eq!(vector.interface(), &SignatureInterface::External { context: Vec::new() });
        Ok(())
    }

    #[test]
    fn turboshake_128s_file_has_the_layout_of_the_shake_128s_file() -> Result<(), Box<dyn Error>> {
        let vectors = SignatureVerificationVector::slh_dsa_turboshake_128s()?;
        let internal_count = vectors.iter().filter(|vector| vector.interface() == &SignatureInterface::Internal).count();
        assert_eq!(internal_count, VECTOR_COUNT_PER_INTERFACE);
        assert_eq!(vectors.len() - internal_count, VECTOR_COUNT_PER_INTERFACE);
        let accepted_count = vectors.iter().filter(|vector| vector.expected_verdict() == ExpectedVerdict::Accepted).count();
        assert_eq!(accepted_count, ACCEPTED_VECTOR_COUNT);
        let empty_context_vector = vectors
            .iter()
            .find(|vector| vector.test_case_id() == TURBOSHAKE_EMPTY_CONTEXT_TEST_CASE_ID)
            .ok_or("no empty context vector")?;
        assert_eq!(empty_context_vector.interface(), &SignatureInterface::External { context: Vec::new() });
        Ok(())
    }
}
