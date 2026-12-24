use slh_dsa_circuit::VerificationClaim;
use sp1_sdk::ExecutionReport;

pub struct Sp1Execution<Claim = VerificationClaim> {
    claim: Claim,
    report: ExecutionReport,
}

impl<Claim> Sp1Execution<Claim> {
    pub(crate) fn new(claim: Claim, report: ExecutionReport) -> Self {
        Self { claim, report }
    }

    #[must_use]
    pub fn claim(&self) -> &Claim {
        &self.claim
    }

    #[must_use]
    pub fn instruction_count(&self) -> u64 {
        self.report.total_instruction_count()
    }

    #[must_use]
    pub fn syscall_count(&self) -> u64 {
        self.report.total_syscall_count()
    }

    #[must_use]
    pub fn prover_gas(&self) -> Option<u64> {
        self.report.gas()
    }
}
