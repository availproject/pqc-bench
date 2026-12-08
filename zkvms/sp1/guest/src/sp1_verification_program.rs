use crate::sp1_keccak::Sp1Keccak;
use core::marker::PhantomData;
use slh_dsa::ParameterSet;
use slh_dsa_circuit::VerificationRequest;

#[derive(Clone, Copy, Debug, Default)]
pub struct Sp1VerificationProgram<Parameters> {
    parameters: PhantomData<Parameters>,
}

impl<Parameters: ParameterSet> Sp1VerificationProgram<Parameters> {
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
        let claim = request.evaluate::<Parameters, Sp1Keccak>(Sp1Keccak);
        sp1_zkvm::io::commit_slice(&claim.to_public_values());
    }
}
