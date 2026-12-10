use criterion::Criterion;
use slh_dsa::Shake128s;
use slh_dsa_circuit::VerificationRequest;
use slh_dsa_kat::{ExpectedVerdict, SignatureInterface, SignatureVerificationVector};
use slh_dsa_zisk_host::ZiskProver;
use std::error::Error;
use std::hint::black_box;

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

    let mut criterion = Criterion::default().sample_size(PROVING_SAMPLE_SIZE).configure_from_args();
    criterion.bench_function("zisk/prove_vadcop_final/shake_128s", |bencher| {
        bencher.iter(|| prover.prove(black_box(&request)));
    });
    criterion.final_summary();
    Ok(())
}
