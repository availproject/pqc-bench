use crate::sp1_guest_input::Sp1GuestInput;
use crate::sp1_host_error::Sp1HostError;
use crate::statement_digest;
use core::marker::PhantomData;
use sp1_sdk::blocking::{ProveRequest, Prover, ProverClient};
use sp1_sdk::{ProvingKey, SP1ProofWithPublicValues};

#[cfg(not(feature = "cuda"))]
type Sp1Backend = sp1_sdk::blocking::CpuProver;
#[cfg(feature = "cuda")]
type Sp1Backend = sp1_sdk::blocking::CudaProver;

type Sp1BackendProvingKey = <Sp1Backend as Prover>::ProvingKey;

/// Makes and checks compressed STARK proofs of one guest.
pub struct Sp1Prover<Input> {
    client: Sp1Backend,
    proving_key: Sp1BackendProvingKey,
    input: PhantomData<Input>,
}

pub struct Sp1Proof {
    proof: SP1ProofWithPublicValues,
}

impl<Input: Sp1GuestInput> Sp1Prover<Input> {
    pub fn new() -> Result<Self, Sp1HostError> {
        #[cfg(not(feature = "cuda"))]
        let client = ProverClient::builder().cpu().build();
        #[cfg(feature = "cuda")]
        let client = ProverClient::builder().cuda().build();
        let proving_key = client
            .setup(Input::GUEST_ELF)
            .map_err(|source| Sp1HostError::Setup { reason: source.to_string() })?;
        Ok(Self {
            client,
            proving_key,
            input: PhantomData,
        })
    }

    pub fn prove(&self, input: &Input) -> Result<Sp1Proof, Sp1HostError> {
        let proof = self
            .client
            .prove(&self.proving_key, input.stdin())
            .compressed()
            .run()
            .map_err(|source| Sp1HostError::Proving { reason: source.to_string() })?;
        Ok(Sp1Proof::new(proof))
    }

    /// Checks `proof` and returns the statement digest it attests, or `None` if it attests an input that did not
    /// verify.
    pub fn verify(&self, proof: &Sp1Proof) -> Result<Option<[u8; 32]>, Sp1HostError> {
        self.client
            .verify(&proof.proof, ProvingKey::verifying_key(&self.proving_key), None)
            .map_err(|source| Sp1HostError::ProofVerification { reason: source.to_string() })?;
        statement_digest::from_public_values(proof.proof.public_values.as_slice())
    }
}

impl Sp1Proof {
    pub(crate) fn new(proof: SP1ProofWithPublicValues) -> Self {
        Self { proof }
    }

    #[cfg(feature = "network")]
    pub(crate) fn as_sp1(&self) -> &SP1ProofWithPublicValues {
        &self.proof
    }

    /// The proof's size as `SP1ProofWithPublicValues::save` writes it: the proof, its public values and the SP1
    /// version.
    pub fn byte_length(&self) -> Result<usize, Sp1HostError> {
        bincode::serialized_size(&self.proof)
            .map_err(|source| Sp1HostError::ProofEncoding { reason: source.to_string() })
            .and_then(|size| usize::try_from(size).map_err(|source| Sp1HostError::ProofEncoding { reason: source.to_string() }))
    }
}
