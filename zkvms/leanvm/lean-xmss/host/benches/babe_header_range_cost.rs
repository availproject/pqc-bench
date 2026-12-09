//! Proves leanVM BABE header ranges of Avail's 1200 authorities, for several range lengths and two header extensions,
//! and prints their cost.

use lean_xmss::{BabeAuthorityKeys, BabeEpoch, BabeHeaderRange, KEY_SEED_BYTE_LENGTH, KeySeed, build_range};
use lean_xmss_leanvm_host::{LeanVmBabeProof, LeanVmBabeProver, PROVER_NAME, avail_primary_threshold};
use std::error::Error;
use std::time::{Duration, Instant};

/// `MaxActiveValidators` of the Avail runtime.
const AUTHORITY_COUNT: usize = 1200;
const LOG_INV_RATE: usize = 2;
const VERIFYING_REPETITIONS: u32 = 10;
const START_SLOT: u32 = 1_000_000;
const FIRST_NUMBER: u32 = 2_000_000;
/// Headers each authority may seal: the leaf indices of its leanXMSS key.
const SEALS_PER_AUTHORITY: u32 = 64;
/// The ranges: header count and the data matrix rows of each header's extension.
const CASES: [(u64, u16); 5] = [(1, 1), (16, 1), (64, 1), (1, 256), (16, 256)];

/// SCALE compact encoding of a number below 2^30.
fn compact(value: usize, out: &mut Vec<u8>) {
    match u32::try_from(value) {
        Ok(small) if small < 1 << 6 => out.extend((small << 2).to_le_bytes().get(..1).unwrap_or_default()),
        Ok(medium) if medium < 1 << 14 => out.extend(((medium << 2) | 1).to_le_bytes().get(..2).unwrap_or_default()),
        Ok(large) => out.extend(((large << 2) | 2).to_le_bytes()),
        Err(_) => {}
    }
}

/// An Avail `HeaderExtension::V3` of one application's data over `rows` rows of 256 columns: its data lookup, then
/// its KZG commitment, 48 bytes for each row of the extended (doubled) matrix, and the data root.
fn extension(rows: u16) -> Vec<u8> {
    let mut out = vec![2];
    // CompactDataLookup: its size, then one item, application 0 from row 0.
    compact(usize::from(rows) * 256, &mut out);
    compact(1, &mut out);
    compact(0, &mut out);
    compact(0, &mut out);
    // KateCommitment: rows and columns compact, the commitment, the data root.
    compact(usize::from(rows), &mut out);
    compact(256, &mut out);
    let commitment_length = 48 * 2 * usize::from(rows);
    compact(commitment_length, &mut out);
    out.extend((0..commitment_length).map(|index| u8::try_from(index % 251).unwrap_or_default()));
    out.extend([0xd7; 32]);
    out
}

fn authority_seed(authority_index: usize) -> Result<KeySeed, Box<dyn Error>> {
    let mut seed = [0; KEY_SEED_BYTE_LENGTH];
    for (slot, byte) in seed.iter_mut().zip(u64::try_from(authority_index)?.to_le_bytes()) {
        *slot = byte;
    }
    Ok(seed)
}

struct RangeCost {
    extension_length: usize,
    proof: LeanVmBabeProof,
    proving_time: Duration,
    verifying_time: Duration,
}

impl RangeCost {
    fn measure(prover: &LeanVmBabeProver, epoch: &BabeEpoch, range: &BabeHeaderRange) -> Result<Self, Box<dyn Error>> {
        // The first proof also compiles the program of the shape, which the timed one reuses.
        prover.prove(epoch, range)?;
        let proving_start = Instant::now();
        let proof = prover.prove(epoch, range)?;
        let proving_time = proving_start.elapsed();
        let statement_digest = range.statement_digest(epoch);
        let verifying_start = Instant::now();
        for _ in 0..VERIFYING_REPETITIONS {
            proof.verify_statement(statement_digest)?;
        }
        Ok(Self {
            extension_length: range.headers().first().map(|header| header.extension().len()).unwrap_or_default(),
            proof,
            proving_time,
            verifying_time: verifying_start.elapsed() / VERIFYING_REPETITIONS,
        })
    }

    fn row(&self) -> String {
        let shape = self.proof.shape();
        let cycle_count = self.proof.cycle_count();
        format!(
            "| {:>11} | {:>7} | {:>15} | {:>10} | {:>17} | {:>11} | {:>11.3} s | {:>9.2} ms |",
            shape.authority_count(),
            shape.header_count(),
            self.extension_length,
            cycle_count,
            cycle_count / shape.header_count(),
            self.proof.proof_bytes().len(),
            self.proving_time.as_secs_f64(),
            self.verifying_time.as_secs_f64() * 1e3,
        )
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let keys = (0..AUTHORITY_COUNT)
        .map(|index| {
            Ok(BabeAuthorityKeys::generate(
                &authority_seed(index)?,
                0..=SEALS_PER_AUTHORITY - 1,
                START_SLOT..START_SLOT + 720,
            )?)
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let threshold = avail_primary_threshold(AUTHORITY_COUNT).ok_or("no threshold")?;
    let epoch = BabeEpoch::new(
        1_389,
        u64::from(START_SLOT),
        [0x42; 32],
        keys.iter().map(BabeAuthorityKeys::authority).collect(),
        threshold,
    );
    let prover = LeanVmBabeProver::new(LOG_INV_RATE)?;

    let mut costs = Vec::with_capacity(CASES.len());
    for (header_count, rows) in CASES {
        let slots: Vec<u64> = (1..=header_count).map(|offset| u64::from(START_SLOT) + offset).collect();
        let range = build_range(&epoch, &keys, [0x11; 32], FIRST_NUMBER, &slots, &[], &extension(rows))?;
        let cost = RangeCost::measure(&prover, &epoch, &range)?;
        eprintln!("{}", cost.row());
        costs.push(cost);
    }

    println!("leanVM BABE header ranges ({PROVER_NAME}, log inverse rate {LOG_INV_RATE}), {AUTHORITY_COUNT} authorities");
    println!();
    println!("| Authorities | Headers | Extension bytes |     Cycles | Cycles per header | Proof bytes |     Proving |    Verify |");
    println!("|------------:|--------:|----------------:|-----------:|------------------:|------------:|------------:|----------:|");
    for cost in &costs {
        println!("{}", cost.row());
    }
    Ok(())
}
