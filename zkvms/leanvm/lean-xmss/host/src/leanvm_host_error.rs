use core::fmt;

#[derive(Debug)]
pub enum LeanVmHostError {
    NoSignatures,
    InvalidSignature { signature_index: usize },
    LogInverseRateOutOfRange { log_inv_rate: usize },
    Aggregation { reason: String },
    ProofVerification,
    NotSupermajority { authority_count: usize, signer_count: usize },
    ProgramCompilation { reason: String },
    Justification { source: lean_xmss::JustificationError },
    Proving { reason: String },
}

impl fmt::Display for LeanVmHostError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSignatures => formatter.write_str("leanVM aggregation needs at least one signature"),
            Self::InvalidSignature { signature_index } => {
                write!(formatter, "signature {signature_index} does not verify, so leanVM cannot prove it")
            }
            Self::LogInverseRateOutOfRange { log_inv_rate } => write!(
                formatter,
                "log inverse rate {log_inv_rate} is outside {}..={}",
                lean_vm::MIN_LOG_INV_RATE,
                lean_vm::MAX_LOG_INV_RATE
            ),
            Self::Aggregation { reason } => write!(formatter, "leanVM aggregation failed: {reason}"),
            Self::ProofVerification => formatter.write_str("leanVM proof does not verify its statement"),
            Self::NotSupermajority { authority_count, signer_count } => write!(
                formatter,
                "{signer_count} signers of {authority_count} authorities are not a GRANDPA supermajority"
            ),
            Self::ProgramCompilation { reason } => write!(formatter, "the GRANDPA justification program does not compile: {reason}"),
            Self::Justification { source } => write!(formatter, "the GRANDPA justification does not verify: {source}"),
            Self::Proving { reason } => write!(formatter, "leanVM cannot prove the GRANDPA justification: {reason}"),
        }
    }
}

impl std::error::Error for LeanVmHostError {}
