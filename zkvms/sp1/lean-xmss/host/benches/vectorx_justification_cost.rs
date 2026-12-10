//! Executes, and with the `proving` feature proves, the SP1 GRANDPA justification guest for N Avail authorities and
//! the fewest signers above two thirds of them, for each N: once with every signer voting for the target, and once
//! with every signer voting for the target's grandchild, through two ancestry headers. The same statements as the
//! leanVM benchmark `vectorx_justification_cost`.

use lean_xmss_sp1_host::avail_fixtures::{GrandpaFixture, VotesFor};
use lean_xmss_sp1_host::{Sp1Execution, Sp1Executor};
use std::error::Error;

/// 1200 is `MaxActiveValidators` of the Avail runtime.
const AUTHORITY_COUNTS: [usize; 3] = [100, 600, 1200];

#[cfg(feature = "proving")]
mod proving {
    use lean_xmss_sp1_host::{JustificationInput, Sp1Prover};
    use std::error::Error;
    use std::time::{Duration, Instant};

    const VERIFYING_REPETITIONS: u32 = 10;

    pub(crate) struct ProvingCost {
        pub(crate) proof_byte_length: usize,
        pub(crate) proving_time: Duration,
        pub(crate) verifying_time: Duration,
    }

    pub(crate) fn measure(prover: &Sp1Prover<JustificationInput>, input: &JustificationInput) -> Result<ProvingCost, Box<dyn Error>> {
        let proving_start = Instant::now();
        let proof = prover.prove(input)?;
        let proving_time = proving_start.elapsed();
        let expected = input.justification().statement_digest(input.authorities());
        let verifying_start = Instant::now();
        for _ in 0..VERIFYING_REPETITIONS {
            if prover.verify(&proof)? != Some(expected) {
                return Err("the proof attests another statement".into());
            }
        }
        Ok(ProvingCost {
            proof_byte_length: proof.byte_length()?,
            proving_time,
            verifying_time: verifying_start.elapsed() / VERIFYING_REPETITIONS,
        })
    }
}

struct JustificationCost {
    authority_count: usize,
    votes_for: VotesFor,
    execution: Sp1Execution,
    #[cfg(feature = "proving")]
    proving: proving::ProvingCost,
}

impl JustificationCost {
    fn row(&self) -> Result<String, Box<dyn Error>> {
        let signer_count = GrandpaFixture::signer_count(self.authority_count);
        let instruction_count = self.execution.instruction_count();
        let execution_columns = format!(
            "| {:>11} | {:>7} | {:>10} | {:>12} | {:>16} | {:>8} | {:>12} |",
            self.authority_count,
            signer_count,
            self.votes_for.label(),
            instruction_count,
            instruction_count / u64::try_from(signer_count)?,
            self.execution.syscall_count(),
            self.execution.prover_gas().unwrap_or_default(),
        );
        #[cfg(feature = "proving")]
        let execution_columns = format!(
            "{execution_columns} {:>11} | {:>11.3} s | {:>9.2} ms |",
            self.proving.proof_byte_length,
            self.proving.proving_time.as_secs_f64(),
            self.proving.verifying_time.as_secs_f64() * 1e3,
        );
        Ok(execution_columns)
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let fixture = GrandpaFixture::new(AUTHORITY_COUNTS.into_iter().max().unwrap_or_default())?;
    let executor = Sp1Executor::new();
    #[cfg(feature = "proving")]
    let prover = lean_xmss_sp1_host::Sp1Prover::<lean_xmss_sp1_host::JustificationInput>::new()?;

    let mut costs = Vec::with_capacity(2 * AUTHORITY_COUNTS.len());
    for authority_count in AUTHORITY_COUNTS {
        for votes_for in [VotesFor::Target, VotesFor::Grandchild] {
            let input = fixture.input(authority_count, votes_for)?;
            let execution = executor.execute(&input)?;
            if execution.statement_digest() != Some(input.justification().statement_digest(input.authorities())) {
                return Err("the guest committed another statement".into());
            }
            let cost = JustificationCost {
                authority_count,
                votes_for,
                execution,
                #[cfg(feature = "proving")]
                proving: proving::measure(&prover, &input)?,
            };
            eprintln!("{}", cost.row()?);
            costs.push(cost);
        }
    }

    println!("## SP1 GRANDPA justifications of Avail authorities\n");
    let header_row = format!(
        "| {:>11} | {:>7} | {:>10} | {:>12} | {:>16} | {:>8} | {:>12} |",
        "Authorities", "Signers", "Votes for", "Instructions", "Per signer", "Syscalls", "Prover gas"
    );
    let rule_row = format!(
        "| {:->11} | {:->7} | {:->10} | {:->12} | {:->16} | {:->8} | {:->12} |",
        "", "", "", "", "", "", ""
    );
    #[cfg(feature = "proving")]
    let (header_row, rule_row) = (
        format!("{header_row} {:>11} | {:>13} | {:>12} |", "Proof bytes", "Proving time", "Verify time"),
        format!("{rule_row} {:->11} | {:->13} | {:->12} |", "", "", ""),
    );
    println!("{header_row}\n{rule_row}");
    for cost in &costs {
        println!("{}", cost.row()?);
    }
    Ok(())
}
