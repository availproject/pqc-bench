//! Proves one leanVM GRANDPA justification for N Avail authorities and the fewest signers above two thirds of them,
//! for each N, and prints its cost: once with every signer voting for the target, and once with every signer voting
//! for the target's grandchild, through two ancestry headers.

use lean_xmss::{AuthoritySet, GrandpaJustification, GrandpaPrecommit, KEY_SEED_BYTE_LENGTH, KeySeed, LeafIndex, SigningKey, Vote, header_hash};
use lean_xmss_leanvm_host::{JustificationShape, LeanVmGrandpaProof, LeanVmGrandpaProver, PROVER_NAME};
use std::error::Error;
use std::time::{Duration, Instant};

/// 1200 is `MaxActiveValidators` of the Avail runtime.
const AUTHORITY_COUNTS: [usize; 3] = [100, 600, 1200];
const LOG_INV_RATE: usize = 2;
const PROVING_REPETITIONS: u32 = 3;
const VERIFYING_REPETITIONS: u32 = 10;
const SIGNING_LEAF_INDEX: LeafIndex = 0;
/// The length of each ancestry header in the descendant case.
const HEADER_BYTE_LENGTH: usize = 1024;

/// What every signer of a justification voted for.
#[derive(Clone, Copy)]
enum VotesFor {
    Target,
    /// The target's grandchild, two ancestry headers of `HEADER_BYTE_LENGTH` bytes away.
    Grandchild,
}

impl VotesFor {
    fn label(self) -> &'static str {
        match self {
            Self::Target => "target",
            Self::Grandchild => "grandchild",
        }
    }
}

struct JustificationCost {
    votes_for: VotesFor,
    proof: LeanVmGrandpaProof,
    proving_time: Duration,
    verifying_time: Duration,
}

impl JustificationCost {
    fn measure(
        prover: &LeanVmGrandpaProver,
        authorities: &AuthoritySet,
        justification: &GrandpaJustification,
        votes_for: VotesFor,
    ) -> Result<Self, Box<dyn Error>> {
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
            votes_for,
            proof,
            proving_time,
            verifying_time,
        })
    }

    fn row(&self) -> String {
        let shape = self.proof.shape();
        let cycle_count = self.proof.cycle_count();
        format!(
            "| {:>11} | {:>7} | {:>10} | {:>10} | {:>17} | {:>11} | {:>11.3} s | {:>9.2} ms |",
            shape.authority_count(),
            shape.signer_count(),
            self.votes_for.label(),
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
        format!(
            "- {} authorities, votes for the {}: {}",
            self.proof.shape().authority_count(),
            self.votes_for.label(),
            heights.join(", ")
        )
    }
}

fn authority_seed(authority_index: usize) -> Result<KeySeed, Box<dyn Error>> {
    let mut seed = [0; KEY_SEED_BYTE_LENGTH];
    for (slot, byte) in seed.iter_mut().zip(u64::try_from(authority_index)?.to_le_bytes()) {
        *slot = byte;
    }
    Ok(seed)
}

/// A header whose parent is `parent`: the parent hash first, as Avail's SCALE encoding starts, then filler.
fn header(parent: [u8; 32], filler: u8) -> Vec<u8> {
    parent.into_iter().chain(std::iter::repeat(filler)).take(HEADER_BYTE_LENGTH).collect()
}

/// The justification of `commit` whose first `signer_count` keys voted for `votes_for`, with the ancestry it needs.
fn justification(keys: &[SigningKey], signer_count: usize, commit: &GrandpaPrecommit, votes_for: VotesFor) -> Result<GrandpaJustification, Box<dyn Error>> {
    let (target_hash, target_number, ancestry) = match votes_for {
        VotesFor::Target => (commit.target_hash(), commit.target_number(), Vec::new()),
        VotesFor::Grandchild => {
            let child = header(commit.target_hash(), 0xc1);
            let grandchild = header(header_hash(&child), 0xc2);
            (header_hash(&grandchild), commit.target_number() + 2, vec![child, grandchild])
        }
    };
    let message = GrandpaPrecommit::new(target_hash, target_number, commit.round(), commit.set_id()).message();
    let votes: Vec<Vote> = keys
        .iter()
        .take(signer_count)
        .enumerate()
        .map(|(authority_index, key)| {
            Ok(Vote::new(
                u32::try_from(authority_index)?,
                target_hash,
                target_number,
                key.sign(&message, SIGNING_LEAF_INDEX)?,
            ))
        })
        .collect::<Result<_, Box<dyn Error>>>()?;
    Ok(GrandpaJustification::with_ancestry(*commit, votes, ancestry))
}

fn main() -> Result<(), Box<dyn Error>> {
    let commit = GrandpaPrecommit::new([0x6f; 32], 1_500_000, 1_000, 1_500);
    let largest_authority_count = AUTHORITY_COUNTS.into_iter().max().unwrap_or_default();
    let keys = (0..largest_authority_count)
        .map(|authority_index| Ok(SigningKey::pruned(&authority_seed(authority_index)?, SIGNING_LEAF_INDEX..=SIGNING_LEAF_INDEX)?))
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let prover = LeanVmGrandpaProver::new(LOG_INV_RATE)?;

    let mut costs = Vec::with_capacity(2 * AUTHORITY_COUNTS.len());
    for authority_count in AUTHORITY_COUNTS {
        let shape = JustificationShape::smallest(authority_count)?;
        let authority_keys = keys.get(..authority_count).ok_or("too few keys")?;
        let authorities = AuthoritySet::new(authority_keys.iter().map(SigningKey::public_key).collect());
        for votes_for in [VotesFor::Target, VotesFor::Grandchild] {
            let justification = justification(authority_keys, shape.signer_count(), &commit, votes_for)?;
            costs.push(JustificationCost::measure(&prover, &authorities, &justification, votes_for)?);
        }
    }

    println!("## leanVM proofs of GRANDPA justifications of Avail authorities ({PROVER_NAME} prover, log inverse rate {LOG_INV_RATE})\n");
    println!(
        "| {:>11} | {:>7} | {:>10} | {:>10} | {:>17} | {:>11} | {:>13} | {:>12} |",
        "Authorities", "Signers", "Votes for", "Cycles", "Cycles per signer", "Proof bytes", "Proving time", "Verify time"
    );
    println!(
        "| {:->11} | {:->7} | {:->10} | {:->10} | {:->17} | {:->11} | {:->13} | {:->12} |",
        "", "", "", "", "", "", "", ""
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
