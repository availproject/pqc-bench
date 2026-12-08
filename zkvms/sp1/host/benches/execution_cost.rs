use slh_dsa::Shake128sSimple;
use slh_dsa_circuit::{Verdict, VerificationRequest};
use slh_dsa_kat::{ExpectedVerdict, SignatureInterface, SignatureVerificationVector};
use slh_dsa_sp1_host::{Sp1Execution, Sp1Executor};
use std::error::Error;

struct CostSummary {
    metric_name: &'static str,
    sorted_samples: Vec<u64>,
}

impl CostSummary {
    fn new(metric_name: &'static str, executions: &[Sp1Execution], metric: impl Fn(&Sp1Execution) -> u64) -> Self {
        let mut sorted_samples: Vec<u64> = executions.iter().map(metric).collect();
        sorted_samples.sort_unstable();
        Self { metric_name, sorted_samples }
    }

    fn row(&self) -> String {
        let minimum = self.sorted_samples.first().copied().unwrap_or_default();
        let median = self.sorted_samples.get(self.sorted_samples.len() / 2).copied().unwrap_or_default();
        let maximum = self.sorted_samples.last().copied().unwrap_or_default();
        format!("| {:<12} | {minimum:>12} | {median:>12} | {maximum:>12} |", self.metric_name)
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let executor = Sp1Executor::<Shake128sSimple>::new();
    let mut executions = Vec::new();
    let accepted_external_vectors = SignatureVerificationVector::slh_dsa_shake_128s()?
        .into_iter()
        .filter(|vector| matches!(vector.interface(), SignatureInterface::External { .. }) && vector.expected_verdict() == ExpectedVerdict::Accepted);
    for vector in accepted_external_vectors {
        let SignatureInterface::External { context } = vector.interface() else {
            return Err("known answer vector is not external".into());
        };
        let request = VerificationRequest::new(
            vector.public_key().to_vec(),
            vector.message().to_vec(),
            context.clone(),
            vector.signature().to_vec(),
        )?;
        let execution = executor.execute(&request)?;
        if execution.claim().verdict() != Verdict::Accepted {
            return Err("known answer vector was rejected inside the SP1 guest".into());
        }
        executions.push(execution);
    }

    println!("## SP1 execution cost of SPHINCS+-SHAKE-128s-simple verify over {} vectors\n", executions.len());
    println!("| {:<12} | {:>12} | {:>12} | {:>12} |", "Metric", "Minimum", "Median", "Maximum");
    println!("| {:-<12} | {:->12} | {:->12} | {:->12} |", "", "", "", "");
    println!("{}", CostSummary::new("Instructions", &executions, Sp1Execution::instruction_count).row());
    println!("{}", CostSummary::new("Syscalls", &executions, Sp1Execution::syscall_count).row());
    println!(
        "{}",
        CostSummary::new("Prover gas", &executions, |execution| execution.prover_gas().unwrap_or_default()).row()
    );
    Ok(())
}
