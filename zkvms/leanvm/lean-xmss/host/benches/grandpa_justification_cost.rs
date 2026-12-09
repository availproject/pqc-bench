//! Proves one leanVM GRANDPA justification for N Avail authorities and the fewest signers above two thirds of them,
//! for each N, and prints its cost.

use lean_xmss::{AuthoritySet, GrandpaJustification, GrandpaPrecommit, KEY_SEED_BYTE_LENGTH, KeySeed, LeafIndex, Signature, SigningKey};
use lean_xmss_leanvm_host::{JustificationShape, LeanVmGrandpaProof, LeanVmGrandpaProver, PROVER_NAME};
use std::error::Error;
use std::time::{Duration, Instant};

/// 1200 is `MaxActiveValidators` of the Avail runtime.
const AUTHORITY_COUNTS: [usize; 3] = [100, 600, 1200];
const LOG_INV_RATE: usize = 2;
const PROVING_REPETITIONS: u32 = 3;
const VERIFYING_REPETITIONS: u32 = 10;
const SIGNING_LEAF_INDEX: LeafIndex = 0;

struct JustificationCost {
    proof: LeanVmGrandpaProof,
    proving_time: Duration,
    verifying_time: Duration,
}

impl JustificationCost {
    fn measure(prover: &LeanVmGrandpaProver, authorities: &AuthoritySet, justification: &GrandpaJustification) -> Result<Self, Box<dyn Error>> {
        // The first proof also compiles the program of the shape, which the timed ones reuse.
        let mut proof = prover.prove(authorities, justification)?;
        let proving_start = Instant::now();
        for _ in 0..PROVING_REPETITIONS {
            proof = prover.prove(authorities, justification)?;
        }
        let proving_time = proving_start.elapsed() / PROVING_REPETITIONS;
        let statement_digest = justification.statement_digest(authorities);
        let verifying_start = Instant::now();
        for _ in 0..VERIFYING_REPETITIONS {
            proof.verify_statement(statement_digest)?;
        }
        let verifying_time = verifying_start.elapsed() / VERIFYING_REPETITIONS;
        Ok(Self {
            proof,
            proving_time,
            verifying_time,
        })
    }

    fn row(&self) -> String {
        let shape = self.proof.shape();
        let cycle_count = self.proof.cycle_count();
        format!(
            "| {:>11} | {:>7} | {:>10} | {:>17} | {:>11} | {:>11.3} s | {:>9.2} ms |",
            shape.authority_count(),
            shape.signer_count(),
            cycle_count,
            cycle_count / shape.signer_count(),
            self.proof.proof_bytes().len(),
            self.proving_time.as_secs_f64(),
            self.verifying_time.as_secs_f64() * 1e3,
        )
    }

    fn table_heights_line(&self) -> String {
        let heights: Vec<String> = self
            .proof
            .table_heights()
            .iter()
            .map(|(table_name, height)| format!("{table_name} {height}"))
            .collect();
        format!("- {} authorities: {}", self.proof.shape().authority_count(), heights.join(", "))
    }
}

fn authority_seed(authority_index: usize) -> Result<KeySeed, Box<dyn Error>> {
    let mut seed = [0; KEY_SEED_BYTE_LENGTH];
    for (slot, byte) in seed.iter_mut().zip(u64::try_from(authority_index)?.to_le_bytes()) {
        *slot = byte;
    }
    Ok(seed)
}

fn main() -> Result<(), Box<dyn Error>> {
    let precommit = GrandpaPrecommit::new([0x6f; 32], 1_500_000, 1_000, 1_500);
    let message = precommit.message();
    let largest_authority_count = AUTHORITY_COUNTS.into_iter().max().unwrap_or_default();
    let keys = (0..largest_authority_count)
        .map(|authority_index| Ok(SigningKey::pruned(&authority_seed(authority_index)?, SIGNING_LEAF_INDEX..=SIGNING_LEAF_INDEX)?))
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let prover = LeanVmGrandpaProver::new(LOG_INV_RATE)?;

    let mut costs = Vec::with_capacity(AUTHORITY_COUNTS.len());
    for authority_count in AUTHORITY_COUNTS {
        let shape = JustificationShape::smallest(authority_count)?;
        let authority_keys = keys.get(..authority_count).ok_or("too few keys")?;
        let authorities = AuthoritySet::new(authority_keys.iter().map(SigningKey::public_key).collect());
        let signers = authority_keys
            .iter()
            .take(shape.signer_count())
            .enumerate()
            .map(|(authority_index, key)| Ok((u32::try_from(authority_index)?, key.sign(&message, SIGNING_LEAF_INDEX)?)))
            .collect::<Result<Vec<(u32, Signature)>, Box<dyn Error>>>()?;
        let justification = GrandpaJustification::new(precommit, signers);
        costs.push(JustificationCost::measure(&prover, &authorities, &justification)?);
    }

    println!("## leanVM proofs of GRANDPA justifications of Avail authorities ({PROVER_NAME} prover, log inverse rate {LOG_INV_RATE})\n");
    println!(
        "| {:>11} | {:>7} | {:>10} | {:>17} | {:>11} | {:>13} | {:>12} |",
        "Authorities", "Signers", "Cycles", "Cycles per signer", "Proof bytes", "Proving time", "Verify time"
    );
    println!(
        "| {:->11} | {:->7} | {:->10} | {:->17} | {:->11} | {:->13} | {:->12} |",
        "", "", "", "", "", "", ""
    );
    for cost in &costs {
        println!("{}", cost.row());
    }
    println!("\nRows per table:\n");
    for cost in &costs {
        println!("{}", cost.table_heights_line());
    }
    Ok(())
}
