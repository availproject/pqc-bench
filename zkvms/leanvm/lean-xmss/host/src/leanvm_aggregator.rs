use crate::leanvm_aggregation::LeanVmAggregation;
use crate::leanvm_host_error::LeanVmHostError;
use lean_vm::OutputClaims;
use lean_xmss::SignedMessage;
use std::sync::Once;

#[cfg(feature = "experimental-prover")]
pub(crate) type Prover = experimental_dispatch::ExperimentalProver;
#[cfg(not(feature = "experimental-prover"))]
pub(crate) type Prover = stable_lean_vm_core::StableProver;

#[cfg(feature = "experimental-prover")]
pub const PROVER_NAME: &str = "experimental";
#[cfg(not(feature = "experimental-prover"))]
pub const PROVER_NAME: &str = "stable";

/// One thread per physical core, in `lean_vm::setup`.
const THREADS_PER_PHYSICAL_CORE: usize = 0;

static LEANVM_SETUP: Once = Once::new();

/// Starts the leanVM thread pool and compiles the aggregation guest, once per process.
pub(crate) fn setup_leanvm() {
    LEANVM_SETUP.call_once(|| lean_vm::setup(THREADS_PER_PHYSICAL_CORE));
}

/// Aggregates `leanXMSS` signatures with the fixed aggregation guest of leanVM.
///
/// leanVM has no user guest program: its guest verifies `leanXMSS` signatures and child proofs, and commits the
/// `(public key, message)` claims. The proof attests that each public key signed its message.
#[derive(Debug)]
pub struct LeanVmAggregator {
    log_inv_rate: usize,
}

impl LeanVmAggregator {
    /// Starts the leanVM thread pool and compiles the aggregation guest, once per process.
    pub fn new(log_inv_rate: usize) -> Result<Self, LeanVmHostError> {
        if !(lean_vm::MIN_LOG_INV_RATE..=lean_vm::MAX_LOG_INV_RATE).contains(&log_inv_rate) {
            return Err(LeanVmHostError::LogInverseRateOutOfRange { log_inv_rate });
        }
        setup_leanvm();
        Ok(Self { log_inv_rate })
    }

    /// Proves one aggregate of `signed_messages`. leanVM cannot prove an invalid signature, so they are verified first.
    pub fn aggregate(&self, signed_messages: &[SignedMessage]) -> Result<LeanVmAggregation, LeanVmHostError> {
        if signed_messages.is_empty() {
            return Err(LeanVmHostError::NoSignatures);
        }
        if let Some(signature_index) = signed_messages.iter().position(|signed_message| !signed_message.verify()) {
            return Err(LeanVmHostError::InvalidSignature { signature_index });
        }
        let raw_signatures = signed_messages
            .iter()
            .map(|signed_message| {
                (
                    *signed_message.public_key().as_lean_xmss(),
                    *signed_message.message(),
                    signed_message.signature().as_lean_xmss().clone(),
                )
            })
            .collect();
        let (claims, proof, stats) = aggregation::aggregate::<Prover>(&[], raw_signatures, Vec::new(), None, OutputClaims::All, self.log_inv_rate)
            .map_err(|source| LeanVmHostError::Aggregation { reason: format!("{source:?}") })?;
        Ok(LeanVmAggregation::new(claims, proof, &stats))
    }

    #[must_use]
    pub fn log_inv_rate(&self) -> usize {
        self.log_inv_rate
    }
}
