use slh_dsa::Shake128s;
use slh_dsa_circuit::{Verdict, VerificationRequest};
use slh_dsa_kat::{ExpectedVerdict, SignatureInterface, SignatureVerificationVector};
use slh_dsa_sp1_host::{Sp1Execution, Sp1Executor, Sp1GuestInstance};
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

    fn all(executions: &[Sp1Execution]) -> [Self; 3] {
        [
            Self::new("Instructions", executions, Sp1Execution::instruction_count),
            Self::new("Syscalls", executions, Sp1Execution::syscall_count),
            Self::new("Prover gas", executions, |execution| execution.prover_gas().unwrap_or_default()),
        ]
    }

    fn median(&self) -> u64 {
        self.sorted_samples.get(self.sorted_samples.len() / 2).copied().unwrap_or_default()
    }

    fn row(&self) -> String {
        let minimum = self.sorted_samples.first().copied().unwrap_or_default();
        let median = self.median();
        let maximum = self.sorted_samples.last().copied().unwrap_or_default();
        format!("| {:<12} | {minimum:>12} | {median:>12} | {maximum:>12} |", self.metric_name)
    }
}

fn report<Parameters: Sp1GuestInstance>(scheme_name: &str, vectors: Vec<SignatureVerificationVector>) -> Result<[CostSummary; 3], Box<dyn Error>> {
    let executor = Sp1Executor::<Parameters>::new();
    let mut executions = Vec::new();
    let accepted_external_vectors = vectors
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

    println!("## SP1 execution cost of {scheme_name} verify over {} vectors\n", executions.len());
    println!("| {:<12} | {:>12} | {:>12} | {:>12} |", "Metric", "Minimum", "Median", "Maximum");
    println!("| {:-<12} | {:->12} | {:->12} | {:->12} |", "", "", "", "");
    let summaries = CostSummary::all(&executions);
    for summary in &summaries {
        println!("{}", summary.row());
    }
    println!();
    Ok(summaries)
}

#[cfg(not(feature = "turboshake"))]
fn main() -> Result<(), Box<dyn Error>> {
    report::<Shake128s>("SLH-DSA-SHAKE-128s", SignatureVerificationVector::slh_dsa_shake_128s()?)?;
    Ok(())
}

#[cfg(feature = "turboshake")]
fn main() -> Result<(), Box<dyn Error>> {
    let shake_summaries = report::<Shake128s>("SLH-DSA-SHAKE-128s", SignatureVerificationVector::slh_dsa_shake_128s()?)?;
    let turboshake_summaries = report::<slh_dsa::TurboShake128s>("SLH-DSA-TurboSHAKE-128s", SignatureVerificationVector::slh_dsa_turboshake_128s()?)?;
    println!("## Median of SLH-DSA-TurboSHAKE-128s over median of SLH-DSA-SHAKE-128s\n");
    println!("| {:<12} | {:>12} | {:>12} | {:>8} |", "Metric", "SHAKE", "TurboSHAKE", "Ratio");
    println!("| {:-<12} | {:->12} | {:->12} | {:->8} |", "", "", "", "");
    for (shake, turboshake) in shake_summaries.iter().zip(&turboshake_summaries) {
        let (shake_median, turboshake_median) = (shake.median(), turboshake.median());
        let ratio = f64::from(u32::try_from(turboshake_median)?) / f64::from(u32::try_from(shake_median)?.max(1));
        println!("| {:<12} | {shake_median:>12} | {turboshake_median:>12} | {ratio:>8.3} |", shake.metric_name);
    }
    Ok(())
}
