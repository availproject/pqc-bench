//! Proves one leanVM aggregate of the GRANDPA precommits of N Avail validators, for each N, and prints its cost.

use lean_xmss::{GrandpaPrecommit, KEY_SEED_BYTE_LENGTH, KeySeed, LeafIndex, SIGNATURE_BYTE_LENGTH, SignedMessage, SigningKey};
use lean_xmss_leanvm_host::{LeanVmAggregation, LeanVmAggregator, PROVER_NAME};
use std::error::Error;
use std::time::{Duration, Instant};

/// 1200 is `MaxActiveValidators` of the Avail runtime.
const VALIDATOR_COUNTS: [usize; 4] = [1, 100, 600, 1200];
const LOG_INV_RATE: usize = 2;
const PROVING_REPETITIONS: u32 = 3;
const VERIFYING_REPETITIONS: u32 = 10;
const SIGNING_LEAF_INDEX: LeafIndex = 0;

struct AggregationCost {
    validator_count: usize,
    aggregation: LeanVmAggregation,
    proving_time: Duration,
    verifying_time: Duration,
}

impl AggregationCost {
    fn measure(aggregator: &LeanVmAggregator, signed_messages: &[SignedMessage]) -> Result<Self, Box<dyn Error>> {
        let mut aggregation = aggregator.aggregate(signed_messages)?;
        let proving_start = Instant::now();
        for _ in 0..PROVING_REPETITIONS {
            aggregation = aggregator.aggregate(signed_messages)?;
        }
        let proving_time = proving_start.elapsed() / PROVING_REPETITIONS;
        let verifying_start = Instant::now();
        for _ in 0..VERIFYING_REPETITIONS {
            aggregation.verify()?;
        }
        let verifying_time = verifying_start.elapsed() / VERIFYING_REPETITIONS;
        if aggregation.verifies_without_last_claim() {
            return Err("aggregate proof verifies a claim set it does not cover".into());
        }
        Ok(Self {
            validator_count: signed_messages.len(),
            aggregation,
            proving_time,
            verifying_time,
        })
    }

    fn row(&self) -> Result<String, Box<dyn Error>> {
        let cycle_count = self.aggregation.cycle_count();
        let proof_byte_length = self.aggregation.proof_bytes().len();
        let signature_byte_length = self.validator_count.checked_mul(SIGNATURE_BYTE_LENGTH).ok_or("signature bytes overflow")?;
        let proving_seconds = self.proving_time.as_secs_f64();
        let signatures_per_second = if proving_seconds > 0.0 {
            f64::from(u32::try_from(self.validator_count)?) / proving_seconds
        } else {
            0.0
        };
        Ok(format!(
            "| {:>10} | {:>10} | {:>14} | {:>11} | {:>12} | {:>11.3} s | {:>12.1} | {:>9.2} ms |",
            self.validator_count,
            cycle_count,
            cycle_count / self.validator_count,
            proof_byte_length,
            signature_byte_length,
            proving_seconds,
            signatures_per_second,
            self.verifying_time.as_secs_f64() * 1e3,
        ))
    }

    fn table_heights_line(&self) -> String {
        let heights: Vec<String> = self
            .aggregation
            .table_heights()
            .iter()
            .map(|(table_name, height)| format!("{table_name} {height}"))
            .collect();
        format!("- {} validators: {}", self.validator_count, heights.join(", "))
    }
}

fn validator_seed(validator_index: usize) -> Result<KeySeed, Box<dyn Error>> {
    let mut seed = [0; KEY_SEED_BYTE_LENGTH];
    for (slot, byte) in seed.iter_mut().zip(u64::try_from(validator_index)?.to_le_bytes()) {
        *slot = byte;
    }
    Ok(seed)
}

fn main() -> Result<(), Box<dyn Error>> {
    let precommit = GrandpaPrecommit::new([0x6f; 32], 1_500_000, 1_000, 1_500);
    let message = precommit.message();
    let largest_validator_count = VALIDATOR_COUNTS.into_iter().max().unwrap_or_default();
    let signed_messages = (0..largest_validator_count)
        .map(|validator_index| {
            let key = SigningKey::pruned(&validator_seed(validator_index)?, SIGNING_LEAF_INDEX..=SIGNING_LEAF_INDEX)?;
            Ok(SignedMessage::new(key.public_key(), message, key.sign(&message, SIGNING_LEAF_INDEX)?))
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let aggregator = LeanVmAggregator::new(LOG_INV_RATE)?;

    let mut costs = Vec::with_capacity(VALIDATOR_COUNTS.len());
    for validator_count in VALIDATOR_COUNTS {
        let validators = signed_messages.get(..validator_count).ok_or("too few signatures")?;
        costs.push(AggregationCost::measure(&aggregator, validators)?);
    }

    println!("## leanVM aggregation of leanXMSS signatures on one Avail GRANDPA precommit ({PROVER_NAME} prover, log inverse rate {LOG_INV_RATE})\n");
    println!(
        "| {:>10} | {:>10} | {:>14} | {:>11} | {:>12} | {:>13} | {:>12} | {:>12} |",
        "Validators", "Cycles", "Cycles per sig", "Proof bytes", "Raw sig bytes", "Proving time", "Sigs per s", "Verify time"
    );
    println!(
        "| {:->10} | {:->10} | {:->14} | {:->11} | {:->12} | {:->13} | {:->12} | {:->12} |",
        "", "", "", "", "", "", "", ""
    );
    for cost in &costs {
        println!("{}", cost.row()?);
    }
    println!("\nRows per table:\n");
    for cost in &costs {
        println!("{}", cost.table_heights_line());
    }
    Ok(())
}
