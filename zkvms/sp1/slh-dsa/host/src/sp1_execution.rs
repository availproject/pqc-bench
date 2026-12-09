use slh_dsa_circuit::VerificationClaim;
use sp1_sdk::ExecutionReport;

pub struct Sp1Execution {
    claim: VerificationClaim,
    report: ExecutionReport,
}

impl Sp1Execution {
    pub(crate) fn new(claim: VerificationClaim, report: ExecutionReport) -> Self {
        Self { claim, report }
    }

    #[must_use]
    pub fn claim(&self) -> &VerificationClaim {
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
