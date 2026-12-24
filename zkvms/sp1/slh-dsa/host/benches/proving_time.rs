use criterion::Criterion;
use slh_dsa::Shake128s;
use slh_dsa_circuit::VerificationRequest;
use slh_dsa_kat::{ExpectedVerdict, SignatureInterface, SignatureVerificationVector};
use slh_dsa_sp1_host::{Sp1Prover, Sp1VerificationBatch};
use std::error::Error;
use std::hint::black_box;

const PROVING_SAMPLE_SIZE: usize = 10;
const SIGNATURES_PER_PROOF: usize = 100;

fn main() -> Result<(), Box<dyn Error>> {
    let mut accepted_requests = Vec::new();
    let accepted_external_vectors = SignatureVerificationVector::slh_dsa_shake_128s()?
        .into_iter()
        .filter(|vector| matches!(vector.interface(), SignatureInterface::External { .. }) && vector.expected_verdict() == ExpectedVerdict::Accepted);
    for vector in accepted_external_vectors {
        let SignatureInterface::External { context } = vector.interface().clone() else {
            return Err("known answer vector is not external".into());
        };
        accepted_requests.push(VerificationRequest::new(
            vector.public_key().to_vec(),
            vector.message().to_vec(),
            context,
            vector.signature().to_vec(),
        )?);
    }
    let batch = Sp1VerificationBatch::new(accepted_requests.iter().cycle().take(SIGNATURES_PER_PROOF).cloned().collect())?;
    let prover = Sp1Prover::<Shake128s>::new()?;

    let mut criterion = Criterion::default().sample_size(PROVING_SAMPLE_SIZE).configure_from_args();
    criterion.bench_function(&format!("sp1/prove_compressed/shake_128s/batch_{SIGNATURES_PER_PROOF}"), |bencher| {
        bencher.iter(|| prover.prove(black_box(&batch)));
    });
    criterion.final_summary();
    Ok(())
}
