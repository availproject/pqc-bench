mod signature_batch;

use signature_batch::{SIGNATURE_COUNT, SignatureBatch};
use slh_dsa::Shake128s;
use slh_dsa_zisk_host::ZiskExecutor;
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let batch = SignatureBatch::new()?;
    let execution = ZiskExecutor::<Shake128s>::new()?.execute(batch.requests())?;
    batch.check(execution.claim())?;

    println!("## ZisK execution cost of SLH-DSA-SHAKE-128s verify, {SIGNATURE_COUNT} signatures in one execution\n");
    println!("| Metric | {SIGNATURE_COUNT} signatures | Per signature |");
    println!("| --- | ---: | ---: |");
    println!(
        "| Steps | {} | {} |",
        execution.step_count(),
        execution.step_count() / u64::from(SIGNATURE_COUNT)
    );
    Ok(())
}
