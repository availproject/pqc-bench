use core::fmt;

#[derive(Debug)]
pub enum Sp1HostError {
    Execution {
        reason: String,
    },
    Setup {
        reason: String,
    },
    Proving {
        reason: String,
    },
    ProofVerification {
        reason: String,
    },
    ProofEncoding {
        reason: String,
    },
    NetworkProofRequest {
        reason: String,
    },
    NetworkProofFulfillment {
        request_id: String,
        reason: String,
    },
    /// The guest committed neither nothing nor a 32-byte statement digest.
    PublicValues {
        byte_length: usize,
    },
}

impl fmt::Display for Sp1HostError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Execution { reason } => write!(formatter, "SP1 guest execution failed: {reason}"),
            Self::Setup { reason } => write!(formatter, "SP1 proving key setup failed: {reason}"),
            Self::Proving { reason } => write!(formatter, "SP1 proving failed: {reason}"),
            Self::ProofVerification { reason } => write!(formatter, "SP1 proof verification failed: {reason}"),
            Self::ProofEncoding { reason } => write!(formatter, "SP1 proof does not encode: {reason}"),
            Self::NetworkProofRequest { reason } => write!(formatter, "SP1 prover network refused the proof request: {reason}"),
            Self::NetworkProofFulfillment { request_id, reason } => {
                write!(formatter, "SP1 prover network did not fulfill proof request {request_id}: {reason}")
            }
            Self::PublicValues { byte_length } => {
                write!(
                    formatter,
                    "SP1 guest committed {byte_length} bytes of public values, not none or a 32-byte digest"
                )
            }
        }
    }
}

impl std::error::Error for Sp1HostError {}
