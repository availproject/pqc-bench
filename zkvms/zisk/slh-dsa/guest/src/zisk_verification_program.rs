use core::marker::PhantomData;
use slh_dsa::ParameterSet;
use slh_dsa_circuit::{VerificationClaimDigest, VerificationRequest};
use slh_dsa_zisk_keccak::ZiskKeccak;

#[derive(Clone, Copy, Debug, Default)]
pub struct ZiskVerificationProgram<Parameters> {
    parameters: PhantomData<Parameters>,
}

impl<Parameters: ParameterSet> ZiskVerificationProgram<Parameters> {
    #[must_use]
    pub fn new() -> Self {
        Self { parameters: PhantomData }
    }

    pub fn run(&self) {
        let public_key = ziskos::io::read_slice().to_vec();
        let message = ziskos::io::read_slice().to_vec();
        let context = ziskos::io::read_slice().to_vec();
        let signature = ziskos::io::read_slice().to_vec();
        let Ok(request) = VerificationRequest::new(public_key, message, context, signature) else {
            return;
        };
        let claim = request.evaluate::<Parameters, ZiskKeccak>(ZiskKeccak);
        ziskos::io::commit_slice(&VerificationClaimDigest::new(&claim, ZiskKeccak).to_public_values());
    }
}
