use criterion::Criterion;
use lean_xmss::{GrandpaPrecommit, KEY_SEED_BYTE_LENGTH, LeafIndex, SigningKey};
use std::error::Error;
use std::hint::black_box;

const KEY_SEED: [u8; KEY_SEED_BYTE_LENGTH] = [7; KEY_SEED_BYTE_LENGTH];
const SIGNING_LEAF_INDEX: LeafIndex = 0;
const LOG_KEY_LEAF_COUNTS: [u32; 3] = [0, 6, 10];
const KEY_GENERATION_SAMPLE_SIZE: usize = 10;

fn main() -> Result<(), Box<dyn Error>> {
    let precommit = GrandpaPrecommit::new([0x6f; 32], 1_500_000, 1_000, 1_500);
    let message = precommit.message();
    let key = SigningKey::pruned(&KEY_SEED, SIGNING_LEAF_INDEX..=SIGNING_LEAF_INDEX)?;
    let public_key = key.public_key();
    let signature = key.sign(&message, SIGNING_LEAF_INDEX)?;
    if !public_key.verify(&message, &signature) {
        return Err("benchmark signature does not verify".into());
    }

    let mut criterion = Criterion::default().configure_from_args();
    criterion.bench_function("lean_xmss/grandpa_precommit_message", |bencher| {
        bencher.iter(|| black_box(&precommit).message());
    });
    criterion.bench_function("lean_xmss/sign", |bencher| {
        bencher.iter(|| key.sign(black_box(&message), SIGNING_LEAF_INDEX));
    });
    criterion.bench_function("lean_xmss/verify", |bencher| {
        bencher.iter(|| public_key.verify(black_box(&message), black_box(&signature)));
    });

    let mut key_generation = criterion.benchmark_group("lean_xmss/key_generation");
    key_generation.sample_size(KEY_GENERATION_SAMPLE_SIZE);
    for log_leaf_count in LOG_KEY_LEAF_COUNTS {
        let last_leaf_index = (1 << log_leaf_count) - 1;
        key_generation.bench_function(format!("2^{log_leaf_count}_leaves"), |bencher| {
            bencher.iter(|| SigningKey::pruned(black_box(&KEY_SEED), 0..=last_leaf_index));
        });
    }
    key_generation.finish();
    criterion.final_summary();
    Ok(())
}
