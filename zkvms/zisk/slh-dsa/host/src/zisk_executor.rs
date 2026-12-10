use crate::zisk_execution::ZiskExecution;
use crate::zisk_guest_input::ZiskGuestInput;
use crate::zisk_guest_instance::ZiskGuestInstance;
use crate::zisk_host_error::ZiskHostError;
use core::marker::PhantomData;
use slh_dsa_circuit::{CLAIM_DIGEST_PUBLIC_VALUES_BYTE_LENGTH, VerificationClaimDigest, VerificationRequest};
use zisk_sdk::{EmbeddedExecuteOnlyClient, ProverClient};

// Executes the guest in the ZisK emulator, which needs no proving key.
pub struct ZiskExecutor<Parameters> {
    client: EmbeddedExecuteOnlyClient,
    parameters: PhantomData<Parameters>,
}

impl<Parameters: ZiskGuestInstance> ZiskExecutor<Parameters> {
    // ZisK allows one embedded client in a process, so make one `ZiskExecutor` or one `ZiskProver` a process.
    pub fn new() -> Result<Self, ZiskHostError> {
        let client = ProverClient::embedded()
            .execute_only()
            .build()
            .map_err(|source| ZiskHostError::Client { reason: source.to_string() })?;
        client
            .setup(&Parameters::GUEST_PROGRAM, false)
            .map_err(|source| ZiskHostError::Setup { reason: source.to_string() })?;
        Ok(Self {
            client,
            parameters: PhantomData,
        })
    }

    pub fn execute(&self, request: &VerificationRequest) -> Result<ZiskExecution, ZiskHostError> {
        let stdin = ZiskGuestInput::from_request(request).into_stdin();
        let output = self
            .client
            .execute(&Parameters::GUEST_PROGRAM, stdin, None, None)
            .map_err(|source| ZiskHostError::Execution { reason: source.to_string() })?;
        let mut public_values = [0; CLAIM_DIGEST_PUBLIC_VALUES_BYTE_LENGTH];
        output.get_public_values_slice(&mut public_values);
        let claim = VerificationClaimDigest::from_public_values(&public_values)?;
        Ok(ZiskExecution::new(claim, output.get_execution_steps()))
    }
}
