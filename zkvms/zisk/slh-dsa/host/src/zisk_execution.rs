use slh_dsa_circuit::VerificationClaimDigest;

pub struct ZiskExecution {
    claim: VerificationClaimDigest,
    steps: u64,
}

impl ZiskExecution {
    pub(crate) fn new(claim: VerificationClaimDigest, steps: u64) -> Self {
        Self { claim, steps }
    }

    #[must_use]
    pub fn claim(&self) -> &VerificationClaimDigest {
        &self.claim
    }

    #[must_use]
    pub fn step_count(&self) -> u64 {
        self.steps
    }
}
