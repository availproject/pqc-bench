use crate::sp1_guest_input::Sp1GuestInput;
use crate::sp1_guest_instance::Sp1GuestInstance;
use crate::sp1_host_error::Sp1HostError;
use crate::sp1_verification_batch::Sp1VerificationBatch;
use core::marker::PhantomData;
use slh_dsa_circuit::BatchVerificationClaim;
use sp1_sdk::ProvingKey;
use sp1_sdk::SP1ProofWithPublicValues;
use sp1_sdk::blocking::{ProveRequest, Prover, ProverClient};

#[cfg(not(feature = "cuda"))]
type Sp1Backend = sp1_sdk::blocking::CpuProver;
#[cfg(feature = "cuda")]
type Sp1Backend = sp1_sdk::blocking::CudaProver;

type Sp1BackendProvingKey = <Sp1Backend as Prover>::ProvingKey;

pub struct Sp1Prover<Parameters> {
    client: Sp1Backend,
    proving_key: Sp1BackendProvingKey,
    parameters: PhantomData<Parameters>,
}

pub struct Sp1Proof {
    proof: SP1ProofWithPublicValues,
}

impl<Parameters: Sp1GuestInstance> Sp1Prover<Parameters> {
    pub fn new() -> Result<Self, Sp1HostError> {
        #[cfg(not(feature = "cuda"))]
        let client = ProverClient::builder().cpu().build();
        #[cfg(feature = "cuda")]
        let client = ProverClient::builder().cuda().build();
        let proving_key = client
            .setup(Parameters::BATCH_GUEST_ELF)
            .map_err(|source| Sp1HostError::Setup { reason: source.to_string() })?;
        Ok(Self {
            client,
            proving_key,
            parameters: PhantomData,
        })
    }

    pub fn prove(&self, batch: &Sp1VerificationBatch) -> Result<Sp1Proof, Sp1HostError> {
        let stdin = Sp1GuestInput::from_batch(batch).into_stdin();
        let proof = self
            .client
            .prove(&self.proving_key, stdin)
            .compressed()
            .run()
            .map_err(|source| Sp1HostError::Proving { reason: source.to_string() })?;
        Ok(Sp1Proof { proof })
    }

    pub fn verify(&self, proof: &Sp1Proof) -> Result<BatchVerificationClaim, Sp1HostError> {
        self.client
            .verify(&proof.proof, ProvingKey::verifying_key(&self.proving_key), None)
            .map_err(|source| Sp1HostError::ProofVerification { reason: source.to_string() })?;
        Ok(BatchVerificationClaim::from_public_values(proof.proof.public_values.as_slice())?)
    }
}
