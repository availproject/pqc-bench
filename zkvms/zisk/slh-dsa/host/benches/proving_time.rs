mod signature_batch;

use signature_batch::{SIGNATURE_COUNT, SignatureBatch};
use slh_dsa::Shake128s;
use slh_dsa_zisk_host::ZiskProver;
use std::error::Error;
use std::time::{Duration, Instant};

const PROVING_SAMPLE_SIZE: usize = 10;

fn print_row(metric: &str, time: Duration) {
    println!("| {metric} | {time:.3?} | {:.3?} |", time / SIGNATURE_COUNT);
}

fn main() -> Result<(), Box<dyn Error>> {
    let batch = SignatureBatch::new()?;
    let prover = ZiskProver::<Shake128s>::new()?;

    println!("## ZisK VADCOP final proof of SLH-DSA-SHAKE-128s verify, {SIGNATURE_COUNT} signatures in one proof\n");
    println!("| Metric | {SIGNATURE_COUNT} signatures | Per signature |");
    println!("| --- | ---: | ---: |");

    // The first proof also generates files that the next proofs use again, so it is not a sample.
    let first_proof_start = Instant::now();
    let proof = prover.prove(batch.requests())?;
    print_row("First proof", first_proof_start.elapsed());
    let verification_start = Instant::now();
    let claim = prover.verify(&proof)?;
    print_row("Proof verification", verification_start.elapsed());
    batch.check(&claim)?;
    let proof_byte_length = proof.byte_length()?;
    println!(
        "| Proof size | {proof_byte_length} bytes | {} bytes |",
        proof_byte_length / usize::try_from(SIGNATURE_COUNT)?
    );

    let mut samples = Vec::with_capacity(PROVING_SAMPLE_SIZE);
    for _ in 0..PROVING_SAMPLE_SIZE {
        let start = Instant::now();
        prover.prove(batch.requests())?;
        samples.push(start.elapsed());
    }
    samples.sort_unstable();
    for (metric, sample) in [
        ("Minimum proving time", samples.first()),
        ("Median proving time", samples.get(samples.len() / 2)),
        ("Maximum proving time", samples.last()),
    ] {
        print_row(metric, *sample.ok_or("no proving time samples")?);
    }
    Ok(())
}
