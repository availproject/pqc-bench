use core::marker::PhantomData;
use slh_dsa::{KeccakPermutation, ParameterSet};
use slh_dsa_circuit::VerificationRequest;

#[derive(Clone, Copy, Debug, Default)]
pub struct Sp1VerificationProgram<Parameters, Permutation> {
    parameters: PhantomData<(Parameters, Permutation)>,
}

impl<Parameters: ParameterSet, Permutation: KeccakPermutation + Default> Sp1VerificationProgram<Parameters, Permutation> {
    #[must_use]
    pub fn new() -> Self {
        Self { parameters: PhantomData }
    }

    pub fn run(&self) {
        let public_key = sp1_zkvm::io::read_vec();
        let message = sp1_zkvm::io::read_vec();
        let context = sp1_zkvm::io::read_vec();
        let signature = sp1_zkvm::io::read_vec();
        let Ok(request) = VerificationRequest::new(public_key, message, context, signature) else {
            return;
        };
        let claim = request.evaluate::<Parameters, Permutation>(Permutation::default());
        sp1_zkvm::io::commit_slice(&claim.to_public_values());
    }
}
