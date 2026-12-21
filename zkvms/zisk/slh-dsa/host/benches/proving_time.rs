use criterion::Criterion;
use slh_dsa::{NativeKeccak, Shake128s};
use slh_dsa_circuit::{VerificationClaimDigest, VerificationRequest};
use slh_dsa_kat::{ExpectedVerdict, SignatureInterface, SignatureVerificationVector};
use slh_dsa_zisk_host::ZiskProver;
use std::error::Error;
use std::hint::black_box;
use std::slice::from_ref;
use std::time::Instant;

const PROVING_SAMPLE_SIZE: usize = 10;

fn main() -> Result<(), Box<dyn Error>> {
    let vector = SignatureVerificationVector::slh_dsa_shake_128s()?
        .into_iter()
        .find(|vector| matches!(vector.interface(), SignatureInterface::External { .. }) && vector.expected_verdict() == ExpectedVerdict::Accepted)
        .ok_or("no accepted external vector")?;
    let SignatureInterface::External { context } = vector.interface().clone() else {
        return Err("known answer vector is not external".into());
    };
    let request = VerificationRequest::new(vector.public_key().to_vec(), vector.message().to_vec(), context, vector.signature().to_vec())?;
    let prover = ZiskProver::<Shake128s>::new()?;

    let proof = prover.prove(from_ref(&request))?;
    let verification_start = Instant::now();
    let digest = prover.verify(&proof)?;
    let verification_time = verification_start.elapsed();
    let native_claim = request.clone().evaluate::<Shake128s, NativeKeccak>(NativeKeccak::new());
    let native_digest = VerificationClaimDigest::new(&native_claim, NativeKeccak::new());
    if digest != VerificationClaimDigest::aggregate(&[native_digest], NativeKeccak::new()) {
        return Err("proved claim digest differs from the native one".into());
    }
    println!(
        "zisk/vadcop_final/shake_128s: proof {} bytes, verified in {verification_time:?}",
        proof.byte_length()?
    );

    let mut criterion = Criterion::default().sample_size(PROVING_SAMPLE_SIZE).configure_from_args();
    criterion.bench_function("zisk/prove_vadcop_final/shake_128s", |bencher| {
        bencher.iter(|| prover.prove(black_box(from_ref(&request))));
    });
    criterion.final_summary();
    Ok(())
}
