use crate::committed_context::CommittedContext;
use alloc::vec::Vec;
use core::fmt;
use slh_dsa::ParameterSet;

const ACCEPTED_VERDICT_BYTE: u8 = 1;
const REJECTED_VERDICT_BYTE: u8 = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accepted,
    Rejected,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationClaim {
    verdict: Verdict,
    public_key: Vec<u8>,
    context: CommittedContext,
    message: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicValuesDecodingError {
    MissingVerdict,
    UnknownVerdict { verdict_byte: u8 },
    TruncatedPublicKey { actual_byte_length: usize },
    MissingContextLength,
    TruncatedContext { declared_byte_length: u8, actual_byte_length: usize },
    TruncatedInputsDigest { actual_byte_length: usize },
    TrailingClaimDigestBytes { trailing_byte_length: usize },
}

impl Verdict {
    pub(crate) fn to_byte(self) -> u8 {
        match self {
            Self::Accepted => ACCEPTED_VERDICT_BYTE,
            Self::Rejected => REJECTED_VERDICT_BYTE,
        }
    }

    pub(crate) fn from_byte(verdict_byte: u8) -> Result<Self, PublicValuesDecodingError> {
        match verdict_byte {
            ACCEPTED_VERDICT_BYTE => Ok(Self::Accepted),
            REJECTED_VERDICT_BYTE => Ok(Self::Rejected),
            unknown_byte => Err(PublicValuesDecodingError::UnknownVerdict { verdict_byte: unknown_byte }),
        }
    }
}

impl VerificationClaim {
    pub(crate) fn new(verdict: Verdict, public_key: Vec<u8>, context: CommittedContext, message: Vec<u8>) -> Self {
        Self {
            verdict,
            public_key,
            context,
            message,
        }
    }

    pub fn from_public_values<Parameters: ParameterSet>(public_values: &[u8]) -> Result<Self, PublicValuesDecodingError> {
        let (verdict_byte, after_verdict) = public_values.split_first().ok_or(PublicValuesDecodingError::MissingVerdict)?;
        let (public_key, after_public_key) =
            after_verdict
                .split_at_checked(Parameters::PUBLIC_KEY_BYTE_LENGTH)
                .ok_or(PublicValuesDecodingError::TruncatedPublicKey {
                    actual_byte_length: after_verdict.len(),
                })?;
        let (context, message) = CommittedContext::split_from_public_values(after_public_key)?;
        Ok(Self {
            verdict: Verdict::from_byte(*verdict_byte)?,
            public_key: public_key.to_vec(),
            context,
            message: message.to_vec(),
        })
    }

    #[must_use]
    pub fn to_public_values(&self) -> Vec<u8> {
        let mut public_values = Vec::with_capacity(1 + self.public_key.len() + self.context.encoded_byte_length() + self.message.len());
        public_values.push(self.verdict.to_byte());
        public_values.extend_from_slice(&self.public_key);
        self.context.append_to_public_values(&mut public_values);
        public_values.extend_from_slice(&self.message);
        public_values
    }

    #[must_use]
    pub fn verdict(&self) -> Verdict {
        self.verdict
    }

    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    #[must_use]
    pub fn context(&self) -> &[u8] {
        self.context.as_bytes()
    }

    #[must_use]
    pub fn message(&self) -> &[u8] {
        &self.message
    }
}

impl fmt::Display for PublicValuesDecodingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingVerdict => formatter.write_str("public values are empty and have no verdict byte"),
            Self::UnknownVerdict { verdict_byte } => write!(formatter, "public values have unknown verdict byte {verdict_byte:#04x}"),
            Self::TruncatedPublicKey { actual_byte_length } => {
                write!(
                    formatter,
                    "public values have only {actual_byte_length} bytes after the verdict, which is too few for a public key"
                )
            }
            Self::MissingContextLength => formatter.write_str("public values end after the public key and have no context length byte"),
            Self::TruncatedContext {
                declared_byte_length,
                actual_byte_length,
            } => write!(
                formatter,
                "public values declare a context of {declared_byte_length} bytes but have only {actual_byte_length} bytes after the context length"
            ),
            Self::TruncatedInputsDigest { actual_byte_length } => write!(
                formatter,
                "public values have only {actual_byte_length} bytes after the verdict, which is too few for an inputs digest"
            ),
            Self::TrailingClaimDigestBytes { trailing_byte_length } => write!(
                formatter,
                "public values end with {trailing_byte_length} bytes, which is too few for one more claim digest"
            ),
        }
    }
}

impl core::error::Error for PublicValuesDecodingError {}

#[cfg(test)]
mod tests {
    use super::{PublicValuesDecodingError, Verdict, VerificationClaim};
    use crate::committed_context::CommittedContext;
    use slh_dsa::Shake128s;
    use std::boxed::Box;
    use std::error::Error;
    use std::vec::Vec;

    const PUBLIC_KEY_HEX: &str = "b505d7cfad1b497499323c8686325e47ac524902fc81f5032bc27b17d9261ebd";
    const CONTEXT_HEX: &str = "64d2ab";
    const MESSAGE_HEX: &str = "d81c4d8d734fcbfbeade3d3f8a039faa2a2c9957e835ad55b22e75bf57bb556ac8";

    struct ClaimFixture {
        public_key: Vec<u8>,
        context: CommittedContext,
        message: Vec<u8>,
    }

    impl ClaimFixture {
        fn new(context_hex: &str) -> Result<Self, Box<dyn Error>> {
            Ok(Self {
                public_key: const_hex::decode(PUBLIC_KEY_HEX)?,
                context: CommittedContext::new(const_hex::decode(context_hex)?)?,
                message: const_hex::decode(MESSAGE_HEX)?,
            })
        }

        fn claim(self, verdict: Verdict) -> VerificationClaim {
            VerificationClaim::new(verdict, self.public_key, self.context, self.message)
        }
    }

    #[test]
    fn claim_survives_public_values_round_trip() -> Result<(), Box<dyn Error>> {
        let claim = ClaimFixture::new(CONTEXT_HEX)?.claim(Verdict::Accepted);
        let decoded = VerificationClaim::from_public_values::<Shake128s>(&claim.to_public_values())?;
        assert_eq!(decoded, claim);
        Ok(())
    }

    #[test]
    fn claim_with_empty_context_survives_public_values_round_trip() -> Result<(), Box<dyn Error>> {
        let claim = ClaimFixture::new("")?.claim(Verdict::Accepted);
        let decoded = VerificationClaim::from_public_values::<Shake128s>(&claim.to_public_values())?;
        assert_eq!(decoded, claim);
        Ok(())
    }

    #[test]
    fn public_values_are_verdict_then_public_key_then_context_length_then_context_then_message() -> Result<(), Box<dyn Error>> {
        let claim = ClaimFixture::new(CONTEXT_HEX)?.claim(Verdict::Rejected);
        let expected: Vec<u8> = const_hex::decode(["00", PUBLIC_KEY_HEX, "03", CONTEXT_HEX, MESSAGE_HEX].concat())?;
        assert_eq!(claim.to_public_values(), expected);
        Ok(())
    }

    #[test]
    fn unknown_verdict_byte_is_rejected() {
        let decoded = VerificationClaim::from_public_values::<Shake128s>(&[2; 40]);
        assert_eq!(decoded, Err(PublicValuesDecodingError::UnknownVerdict { verdict_byte: 2 }));
    }

    #[test]
    fn public_values_shorter_than_public_key_are_rejected() {
        let decoded = VerificationClaim::from_public_values::<Shake128s>(&[1; 20]);
        assert_eq!(decoded, Err(PublicValuesDecodingError::TruncatedPublicKey { actual_byte_length: 19 }));
    }

    #[test]
    fn public_values_without_context_length_are_rejected() {
        let decoded = VerificationClaim::from_public_values::<Shake128s>(&[1; 33]);
        assert_eq!(decoded, Err(PublicValuesDecodingError::MissingContextLength));
    }

    #[test]
    fn public_values_shorter_than_declared_context_are_rejected() {
        let mut public_values = std::vec![1; 33];
        public_values.extend_from_slice(&[5, 0, 0]);
        let decoded = VerificationClaim::from_public_values::<Shake128s>(&public_values);
        assert_eq!(
            decoded,
            Err(PublicValuesDecodingError::TruncatedContext {
                declared_byte_length: 5,
                actual_byte_length: 2
            })
        );
    }
}
