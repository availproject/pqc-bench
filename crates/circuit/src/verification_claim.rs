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
    message: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicValuesDecodingError {
    MissingVerdict,
    UnknownVerdict { verdict_byte: u8 },
    TruncatedPublicKey { actual_byte_length: usize },
}

impl Verdict {
    fn to_byte(self) -> u8 {
        match self {
            Self::Accepted => ACCEPTED_VERDICT_BYTE,
            Self::Rejected => REJECTED_VERDICT_BYTE,
        }
    }

    fn from_byte(verdict_byte: u8) -> Result<Self, PublicValuesDecodingError> {
        match verdict_byte {
            ACCEPTED_VERDICT_BYTE => Ok(Self::Accepted),
            REJECTED_VERDICT_BYTE => Ok(Self::Rejected),
            unknown_byte => Err(PublicValuesDecodingError::UnknownVerdict { verdict_byte: unknown_byte }),
        }
    }
}

impl VerificationClaim {
    pub(crate) fn new(verdict: Verdict, public_key: Vec<u8>, message: Vec<u8>) -> Self {
        Self { verdict, public_key, message }
    }

    pub fn from_public_values<Parameters: ParameterSet>(public_values: &[u8]) -> Result<Self, PublicValuesDecodingError> {
        let (verdict_byte, after_verdict) = public_values.split_first().ok_or(PublicValuesDecodingError::MissingVerdict)?;
        let (public_key, message) =
            after_verdict
                .split_at_checked(Parameters::PUBLIC_KEY_BYTE_LENGTH)
                .ok_or(PublicValuesDecodingError::TruncatedPublicKey {
                    actual_byte_length: after_verdict.len(),
                })?;
        Ok(Self {
            verdict: Verdict::from_byte(*verdict_byte)?,
            public_key: public_key.to_vec(),
            message: message.to_vec(),
        })
    }

    #[must_use]
    pub fn to_public_values(&self) -> Vec<u8> {
        let mut public_values = Vec::with_capacity(1 + self.public_key.len() + self.message.len());
        public_values.push(self.verdict.to_byte());
        public_values.extend_from_slice(&self.public_key);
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
        }
    }
}

impl core::error::Error for PublicValuesDecodingError {}

#[cfg(test)]
mod tests {
    use super::{PublicValuesDecodingError, Verdict, VerificationClaim};
    use slh_dsa::Shake128sSimple;
    use std::boxed::Box;
    use std::error::Error;
    use std::vec::Vec;

    const PUBLIC_KEY_HEX: &str = "b505d7cfad1b497499323c8686325e47ac524902fc81f5032bc27b17d9261ebd";
    const MESSAGE_HEX: &str = "d81c4d8d734fcbfbeade3d3f8a039faa2a2c9957e835ad55b22e75bf57bb556ac8";

    #[test]
    fn claim_survives_public_values_round_trip() -> Result<(), Box<dyn Error>> {
        let claim = VerificationClaim::new(Verdict::Accepted, const_hex::decode(PUBLIC_KEY_HEX)?, const_hex::decode(MESSAGE_HEX)?);
        let decoded = VerificationClaim::from_public_values::<Shake128sSimple>(&claim.to_public_values())?;
        assert_eq!(decoded, claim);
        Ok(())
    }

    #[test]
    fn public_values_start_with_verdict_then_public_key_then_message() -> Result<(), Box<dyn Error>> {
        let claim = VerificationClaim::new(Verdict::Rejected, const_hex::decode(PUBLIC_KEY_HEX)?, const_hex::decode(MESSAGE_HEX)?);
        let expected: Vec<u8> = const_hex::decode(["00", PUBLIC_KEY_HEX, MESSAGE_HEX].concat())?;
        assert_eq!(claim.to_public_values(), expected);
        Ok(())
    }

    #[test]
    fn unknown_verdict_byte_is_rejected() {
        let decoded = VerificationClaim::from_public_values::<Shake128sSimple>(&[2; 40]);
        assert_eq!(decoded, Err(PublicValuesDecodingError::UnknownVerdict { verdict_byte: 2 }));
    }

    #[test]
    fn public_values_shorter_than_public_key_are_rejected() {
        let decoded = VerificationClaim::from_public_values::<Shake128sSimple>(&[1; 20]);
        assert_eq!(decoded, Err(PublicValuesDecodingError::TruncatedPublicKey { actual_byte_length: 19 }));
    }
}
