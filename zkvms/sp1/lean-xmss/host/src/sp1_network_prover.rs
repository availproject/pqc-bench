use crate::sp1_guest_input::Sp1GuestInput;
use crate::sp1_host_error::Sp1HostError;
use crate::sp1_prover::Sp1Proof;
use crate::statement_digest;
use core::marker::PhantomData;
use slh_dsa_sp1_host::NetworkPrivateKey;
use sp1_sdk::blocking::{NetworkProver, ProveRequest, Prover, ProverClient};
use sp1_sdk::network::{B256, NetworkMode, get_default_rpc_url_for_mode, get_explorer_url_for_mode};
use sp1_sdk::{ProvingKey, SP1ProvingKey};

const NETWORK_MODE: NetworkMode = NetworkMode::Mainnet;

/// Requests compressed STARK proofs of one guest from the Succinct Prover Network, and checks them.
pub struct Sp1NetworkProver<Input> {
    client: NetworkProver,
    proving_key: SP1ProvingKey,
    input: PhantomData<Input>,
}

impl<Input: Sp1GuestInput> Sp1NetworkProver<Input> {
    pub fn new(private_key: &NetworkPrivateKey) -> Result<Self, Sp1HostError> {
        let client = ProverClient::builder()
            .network_for(NETWORK_MODE)
            .rpc_url(&get_default_rpc_url_for_mode(NETWORK_MODE))
            .private_key(private_key.as_hex())
            .build();
        let proving_key = client
            .setup(Input::GUEST_ELF)
            .map_err(|source| Sp1HostError::Setup { reason: source.to_string() })?;
        Ok(Self {
            client,
            proving_key,
            input: PhantomData,
        })
    }

    /// Sends the proof request and returns its id, without waiting for the proof.
    pub fn request_proof(&self, input: &Input) -> Result<B256, Sp1HostError> {
        self.client
            .prove(&self.proving_key, input.stdin())
            .compressed()
            .request()
            .map_err(|source| Sp1HostError::NetworkProofRequest { reason: source.to_string() })
    }

    pub fn wait_for_proof(&self, request_id: B256) -> Result<Sp1Proof, Sp1HostError> {
        self.client
            .wait_proof(request_id, None, None)
            .map(Sp1Proof::new)
            .map_err(|source| Sp1HostError::NetworkProofFulfillment {
                request_id: request_id.to_string(),
                reason: source.to_string(),
            })
    }

    /// Checks `proof` and returns the statement digest it attests, or `None` if it attests an input that did not
    /// verify.
    pub fn verify(&self, proof: &Sp1Proof) -> Result<Option<[u8; 32]>, Sp1HostError> {
        self.client
            .verify(proof.as_sp1(), ProvingKey::verifying_key(&self.proving_key), None)
            .map_err(|source| Sp1HostError::ProofVerification { reason: source.to_string() })?;
        statement_digest::from_public_values(proof.as_sp1().public_values.as_slice())
    }
}

/// The explorer page of a proof request.
#[must_use]
pub fn explorer_url(request_id: B256) -> String {
    format!("{}/request/{request_id}", get_explorer_url_for_mode(NETWORK_MODE))
}
