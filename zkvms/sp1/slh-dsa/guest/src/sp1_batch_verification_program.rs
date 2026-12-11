use alloc::vec::Vec;
use core::marker::PhantomData;
use slh_dsa::{KeccakPermutation, ParameterSet};
use slh_dsa_circuit::{BatchVerificationClaim, VerificationClaimDigest, VerificationRequest};

#[derive(Clone, Copy, Debug, Default)]
pub struct Sp1BatchVerificationProgram<Parameters, Permutation> {
    parameters: PhantomData<(Parameters, Permutation)>,
}

impl<Parameters: ParameterSet, Permutation: KeccakPermutation + Default> Sp1BatchVerificationProgram<Parameters, Permutation> {
    #[must_use]
    pub fn new() -> Self {
        Self { parameters: PhantomData }
    }

    pub fn run(&self) {
        let request_count = sp1_zkvm::io::read::<u32>();
        let mut claim_digests = Vec::new();
        for _ in 0..request_count {
            let public_key = sp1_zkvm::io::read_vec();
            let message = sp1_zkvm::io::read_vec();
            let context = sp1_zkvm::io::read_vec();
            let signature = sp1_zkvm::io::read_vec();
            let Ok(request) = VerificationRequest::new(public_key, message, context, signature) else {
                return;
            };
            let claim = request.evaluate::<Parameters, Permutation>(Permutation::default());
            claim_digests.push(VerificationClaimDigest::new(&claim, Permutation::default()));
        }
        sp1_zkvm::io::commit_slice(&BatchVerificationClaim::new(claim_digests).to_public_values());
    }
}
