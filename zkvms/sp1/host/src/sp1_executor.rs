use crate::sp1_execution::Sp1Execution;
use crate::sp1_guest_input::Sp1GuestInput;
use crate::sp1_guest_instance::Sp1GuestInstance;
use crate::sp1_host_error::Sp1HostError;
use core::marker::PhantomData;
use slh_dsa_circuit::{VerificationClaim, VerificationRequest};
use sp1_sdk::blocking::{LightProver, Prover, ProverClient};

pub struct Sp1Executor<Parameters> {
    client: LightProver,
    parameters: PhantomData<Parameters>,
}

impl<Parameters: Sp1GuestInstance> Sp1Executor<Parameters> {
    #[must_use]
    pub fn new() -> Self {
        Self {
            client: ProverClient::builder().light().build(),
            parameters: PhantomData,
        }
    }

    pub fn execute(&self, request: &VerificationRequest) -> Result<Sp1Execution, Sp1HostError> {
        let stdin = Sp1GuestInput::from_request(request).into_stdin();
        let (public_values, report) = self
            .client
            .execute(Parameters::GUEST_ELF, stdin)
            .calculate_gas(true)
            .run()
            .map_err(|source| Sp1HostError::Execution { reason: source.to_string() })?;
        let claim = VerificationClaim::from_public_values::<Parameters>(public_values.as_slice())?;
        Ok(Sp1Execution::new(claim, report))
    }
}

impl<Parameters: Sp1GuestInstance> Default for Sp1Executor<Parameters> {
    fn default() -> Self {
        Self::new()
    }
}
