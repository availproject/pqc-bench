use core::fmt;
use slh_dsa_circuit::PublicValuesDecodingError;

#[derive(Debug)]
pub enum ZiskHostError {
    Client { reason: String },
    Execution { reason: String },
    Setup { reason: String },
    Proving { reason: String },
    ProofVerification { reason: String },
    ProofEncoding { reason: String },
    PublicValues(PublicValuesDecodingError),
}

impl fmt::Display for ZiskHostError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client { reason } => write!(formatter, "ZisK client could not be built: {reason}"),
            Self::Execution { reason } => write!(formatter, "ZisK guest execution failed: {reason}"),
            Self::Setup { reason } => write!(formatter, "ZisK program setup failed: {reason}"),
            Self::Proving { reason } => write!(formatter, "ZisK proving failed: {reason}"),
            Self::ProofVerification { reason } => write!(formatter, "ZisK proof verification failed: {reason}"),
            Self::ProofEncoding { reason } => write!(formatter, "ZisK proof could not be encoded: {reason}"),
            Self::PublicValues(source) => write!(formatter, "ZisK guest committed malformed public values: {source}"),
        }
    }
}

impl std::error::Error for ZiskHostError {}

impl From<PublicValuesDecodingError> for ZiskHostError {
    fn from(source: PublicValuesDecodingError) -> Self {
        Self::PublicValues(source)
    }
}
