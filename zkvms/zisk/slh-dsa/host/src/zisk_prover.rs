use crate::zisk_guest_input::ZiskGuestInput;
use crate::zisk_guest_instance::ZiskGuestInstance;
use crate::zisk_host_error::ZiskHostError;
use core::marker::PhantomData;
use slh_dsa_circuit::{CLAIM_DIGEST_PUBLIC_VALUES_BYTE_LENGTH, VerificationClaimDigest, VerificationRequest};
use zisk_sdk::{EmbeddedClient, ProofKind, ProveResult, ProverClient};

pub struct ZiskProver<Parameters> {
    client: EmbeddedClient,
    parameters: PhantomData<Parameters>,
}

pub struct ZiskProof {
    result: ProveResult,
}

impl<Parameters: ZiskGuestInstance> ZiskProver<Parameters> {
    pub fn new() -> Result<Self, ZiskHostError> {
        let builder = ProverClient::embedded();
        #[cfg(feature = "gpu")]
        let builder = builder.gpu();
        let client = builder.build().map_err(|source| ZiskHostError::Client { reason: source.to_string() })?;
        client
            .setup(&Parameters::GUEST_PROGRAM)
            .run_sync()
            .map_err(|source| ZiskHostError::Setup { reason: source.to_string() })?;
        Ok(Self {
            client,
            parameters: PhantomData,
        })
    }

    pub fn prove(&self, requests: &[VerificationRequest]) -> Result<ZiskProof, ZiskHostError> {
        let stdin = ZiskGuestInput::from_requests(requests).into_stdin();
        let result = self
            .client
            .prove(&Parameters::GUEST_PROGRAM, stdin)
            .wrap(ProofKind::VadcopFinal)
            .run_sync()
            .map_err(|source| ZiskHostError::Proving { reason: source.to_string() })?;
        Ok(ZiskProof { result })
    }

    pub fn verify(&self, proof: &ZiskProof) -> Result<VerificationClaimDigest, ZiskHostError> {
        proof
            .result
            .verify()
            .map_err(|source| ZiskHostError::ProofVerification { reason: source.to_string() })?;
        let mut public_values = [0; CLAIM_DIGEST_PUBLIC_VALUES_BYTE_LENGTH];
        proof.result.get_public_values_slice(&mut public_values);
        Ok(VerificationClaimDigest::from_public_values(&public_values)?)
    }
}

impl ZiskProof {
    /// The size of the proof's flat layout, without the random seed trailer that `ProveResult::save_proof` adds.
    pub fn byte_length(&self) -> Result<usize, ZiskHostError> {
        self.result
            .get_proof_bytes()
            .map(|bytes| bytes.len())
            .map_err(|source| ZiskHostError::ProofEncoding { reason: source.to_string() })
    }
}
