use sp1_sdk::ExecutionReport;

/// One execution of a guest, without a proof: what it committed and what it cost.
pub struct Sp1Execution {
    statement_digest: Option<[u8; 32]>,
    report: ExecutionReport,
}

impl Sp1Execution {
    pub(crate) fn new(statement_digest: Option<[u8; 32]>, report: ExecutionReport) -> Self {
        Self { statement_digest, report }
    }

    /// The committed statement digest, or `None` if the input did not verify.
    #[must_use]
    pub fn statement_digest(&self) -> Option<[u8; 32]> {
        self.statement_digest
    }

    /// RISC-V instructions executed, the SP1 counterpart of leanVM's cycles.
    #[must_use]
    pub fn instruction_count(&self) -> u64 {
        self.report.total_instruction_count()
    }

    /// Syscalls made, each Keccak permutation among them.
    #[must_use]
    pub fn syscall_count(&self) -> u64 {
        self.report.total_syscall_count()
    }

    /// SP1's estimate of the proving cost.
    #[must_use]
    pub fn prover_gas(&self) -> Option<u64> {
        self.report.gas()
    }
}
