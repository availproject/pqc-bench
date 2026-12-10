use crate::sp1_guest_input::Sp1GuestInput;
use crate::sp1_guest_instance::Sp1GuestInstance;
use crate::sp1_host_error::Sp1HostError;
use crate::sp1_network_private_key::NetworkPrivateKey;
use crate::sp1_verification_batch::Sp1VerificationBatch;
use core::fmt;
use core::marker::PhantomData;
use slh_dsa_circuit::BatchVerificationClaim;
use sp1_sdk::blocking::{NetworkProver, ProveRequest, Prover, ProverClient};
use sp1_sdk::network::{B256, NetworkMode, get_default_rpc_url_for_mode, get_explorer_url_for_mode};
use sp1_sdk::{ProvingKey, SP1ProvingKey};

const NETWORK_MODE: NetworkMode = NetworkMode::Mainnet;

pub struct Sp1NetworkProver<Parameters> {
    client: NetworkProver,
    proving_key: SP1ProvingKey,
    parameters: PhantomData<Parameters>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sp1NetworkProofRequest {
    request_id: B256,
}

impl<Parameters: Sp1GuestInstance> Sp1NetworkProver<Parameters> {
    pub fn new(private_key: &NetworkPrivateKey) -> Result<Self, Sp1HostError> {
        let client = ProverClient::builder()
            .network_for(NETWORK_MODE)
            .rpc_url(&get_default_rpc_url_for_mode(NETWORK_MODE))
            .private_key(private_key.as_hex())
            .build();
        let proving_key = client
            .setup(Parameters::BATCH_GUEST_ELF)
            .map_err(|source| Sp1HostError::Setup { reason: source.to_string() })?;
        Ok(Self {
            client,
            proving_key,
            parameters: PhantomData,
        })
    }

    pub fn request_proof(&self, batch: &Sp1VerificationBatch) -> Result<Sp1NetworkProofRequest, Sp1HostError> {
        let stdin = Sp1GuestInput::from_batch(batch).into_stdin();
        let request_id = self
            .client
            .prove(&self.proving_key, stdin)
            .compressed()
            .request()
            .map_err(|source| Sp1HostError::NetworkProofRequest { reason: source.to_string() })?;
        Ok(Sp1NetworkProofRequest { request_id })
    }

    pub fn wait_for_proof(&self, proof_request: Sp1NetworkProofRequest) -> Result<BatchVerificationClaim, Sp1HostError> {
        let proof = self
            .client
            .wait_proof(proof_request.request_id, None, None)
            .map_err(|source| Sp1HostError::NetworkProofFulfillment {
                request_id: proof_request.to_string(),
                reason: source.to_string(),
            })?;
        self.client
            .verify(&proof, ProvingKey::verifying_key(&self.proving_key), None)
            .map_err(|source| Sp1HostError::ProofVerification { reason: source.to_string() })?;
        Ok(BatchVerificationClaim::from_public_values(proof.public_values.as_slice())?)
    }
}

impl Sp1NetworkProofRequest {
    #[must_use]
    pub fn request_id(&self) -> B256 {
        self.request_id
    }

    #[must_use]
    pub fn explorer_url(&self) -> String {
        format!("{}/request/{}", get_explorer_url_for_mode(NETWORK_MODE), self.request_id)
    }
}

impl fmt::Display for Sp1NetworkProofRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.request_id)
    }
}

#[cfg(test)]
mod tests {
    use super::Sp1NetworkProofRequest;
    use sp1_sdk::network::B256;

    #[test]
    fn explorer_url_points_to_the_request_on_the_mainnet_explorer() {
        let proof_request = Sp1NetworkProofRequest {
            request_id: B256::repeat_byte(0xab),
        };
        assert_eq!(
            proof_request.explorer_url(),
            "https://explorer.succinct.xyz/request/0xabababababababababababababababababababababababababababababababab"
        );
    }
}
