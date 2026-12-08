use core::fmt;
use slh_dsa_circuit::PublicValuesDecodingError;

#[derive(Debug)]
pub enum Sp1HostError {
    Execution { reason: String },
    Setup { reason: String },
    Proving { reason: String },
    ProofVerification { reason: String },
    PublicValues(PublicValuesDecodingError),
}

impl fmt::Display for Sp1HostError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Execution { reason } => write!(formatter, "SP1 guest execution failed: {reason}"),
            Self::Setup { reason } => write!(formatter, "SP1 proving key setup failed: {reason}"),
            Self::Proving { reason } => write!(formatter, "SP1 proving failed: {reason}"),
            Self::ProofVerification { reason } => write!(formatter, "SP1 proof verification failed: {reason}"),
            Self::PublicValues(source) => write!(formatter, "SP1 guest committed malformed public values: {source}"),
        }
    }
}

impl std::error::Error for Sp1HostError {}

impl From<PublicValuesDecodingError> for Sp1HostError {
    fn from(source: PublicValuesDecodingError) -> Self {
        Self::PublicValues(source)
    }
}
