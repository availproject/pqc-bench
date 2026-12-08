use criterion::Criterion;
use slh_dsa::Shake128sSimple;
use slh_dsa_circuit::VerificationRequest;
use slh_dsa_kat::KnownAnswerVector;
use slh_dsa_sp1_host::Sp1Prover;
use std::error::Error;
use std::hint::black_box;

const PROVING_SAMPLE_SIZE: usize = 10;

fn main() -> Result<(), Box<dyn Error>> {
    let vector = KnownAnswerVector::shake_128s_simple()?.into_iter().next().ok_or("no vectors")?;
    let request = VerificationRequest::new(vector.public_key().to_vec(), vector.message().to_vec(), vector.signature().to_vec());
    let prover = Sp1Prover::<Shake128sSimple>::new()?;

    let mut criterion = Criterion::default().sample_size(PROVING_SAMPLE_SIZE).configure_from_args();
    criterion.bench_function("sp1/prove_compressed/shake_128s_simple", |bencher| {
        bencher.iter(|| prover.prove(black_box(&request)));
    });
    criterion.final_summary();
    Ok(())
}
