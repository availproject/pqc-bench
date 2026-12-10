//! Executes, and with the `proving` feature proves, the SP1 BABE header range guest over Avail's 1200 authorities, for
//! several range lengths and two header extensions. The same statements as the leanVM benchmark
//! `babe_header_range_cost`.

use lean_xmss_sp1_host::avail_fixtures::{AVAIL_AUTHORITY_COUNT, BabeFixture};
use lean_xmss_sp1_host::{Sp1Execution, Sp1Executor};
use std::error::Error;

/// The ranges: header count and the data matrix rows of each header's extension.
const CASES: [(u64, u16); 5] = [(1, 1), (16, 1), (64, 1), (1, 256), (16, 256)];

#[cfg(feature = "proving")]
mod proving {
    use lean_xmss_sp1_host::{BabeRangeInput, Sp1Prover};
    use std::error::Error;
    use std::time::{Duration, Instant};

    const VERIFYING_REPETITIONS: u32 = 10;

    pub(crate) struct ProvingCost {
        pub(crate) proof_byte_length: usize,
        pub(crate) proving_time: Duration,
        pub(crate) verifying_time: Duration,
    }

    pub(crate) fn measure(prover: &Sp1Prover<BabeRangeInput>, input: &BabeRangeInput) -> Result<ProvingCost, Box<dyn Error>> {
        let proving_start = Instant::now();
        let proof = prover.prove(input)?;
        let proving_time = proving_start.elapsed();
        let expected = input.range().statement_digest(input.epoch());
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

struct RangeCost {
    header_count: u64,
    extension_length: usize,
    execution: Sp1Execution,
    #[cfg(feature = "proving")]
    proving: proving::ProvingCost,
}

impl RangeCost {
    fn row(&self) -> String {
        let instruction_count = self.execution.instruction_count();
        let execution_columns = format!(
            "| {:>11} | {:>7} | {:>15} | {:>12} | {:>16} | {:>8} | {:>12} |",
            AVAIL_AUTHORITY_COUNT,
            self.header_count,
            self.extension_length,
            instruction_count,
            instruction_count / self.header_count.max(1),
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
        execution_columns
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let fixture = BabeFixture::new()?;
    let executor = Sp1Executor::new();
    #[cfg(feature = "proving")]
    let prover = lean_xmss_sp1_host::Sp1Prover::<lean_xmss_sp1_host::BabeRangeInput>::new()?;

    let mut costs = Vec::with_capacity(CASES.len());
    for (header_count, rows) in CASES {
        let input = fixture.input(header_count, rows)?;
        let execution = executor.execute(&input)?;
        if execution.statement_digest() != Some(input.range().statement_digest(input.epoch())) {
            return Err("the guest committed another statement".into());
        }
        let cost = RangeCost {
            header_count,
            extension_length: input.range().headers().first().map(|header| header.extension().len()).unwrap_or_default(),
            execution,
            #[cfg(feature = "proving")]
            proving: proving::measure(&prover, &input)?,
        };
        eprintln!("{}", cost.row());
        costs.push(cost);
    }

    println!("## SP1 BABE header ranges, {AVAIL_AUTHORITY_COUNT} authorities\n");
    let header_row = format!(
        "| {:>11} | {:>7} | {:>15} | {:>12} | {:>16} | {:>8} | {:>12} |",
        "Authorities", "Headers", "Extension bytes", "Instructions", "Per header", "Syscalls", "Prover gas"
    );
    let rule_row = format!(
        "| {:->11} | {:->7} | {:->15} | {:->12} | {:->16} | {:->8} | {:->12} |",
        "", "", "", "", "", "", ""
    );
    #[cfg(feature = "proving")]
    let (header_row, rule_row) = (
        format!("{header_row} {:>11} | {:>13} | {:>12} |", "Proof bytes", "Proving time", "Verify time"),
        format!("{rule_row} {:->11} | {:->13} | {:->12} |", "", "", ""),
    );
    println!("{header_row}\n{rule_row}");
    for cost in &costs {
        println!("{}", cost.row());
    }
    Ok(())
}
