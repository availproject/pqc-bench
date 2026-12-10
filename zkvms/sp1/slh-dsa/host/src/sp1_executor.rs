use crate::sp1_execution::Sp1Execution;
use crate::sp1_guest_input::Sp1GuestInput;
use crate::sp1_guest_instance::Sp1GuestInstance;
use crate::sp1_host_error::Sp1HostError;
use crate::sp1_verification_batch::Sp1VerificationBatch;
use core::marker::PhantomData;
use slh_dsa_circuit::{BatchVerificationClaim, VerificationClaim, VerificationRequest};
use sp1_sdk::blocking::{LightProver, Prover, ProverClient};
use sp1_sdk::{Elf, ExecutionReport, SP1PublicValues};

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
        let (public_values, report) = self.run_guest(Parameters::GUEST_ELF, Sp1GuestInput::from_request(request))?;
        let claim = VerificationClaim::from_public_values::<Parameters>(public_values.as_slice())?;
        Ok(Sp1Execution::new(claim, report))
    }

    pub fn execute_batch(&self, batch: &Sp1VerificationBatch) -> Result<Sp1Execution<BatchVerificationClaim>, Sp1HostError> {
        let (public_values, report) = self.run_guest(Parameters::BATCH_GUEST_ELF, Sp1GuestInput::from_batch(batch))?;
        let claim = BatchVerificationClaim::from_public_values(public_values.as_slice())?;
        Ok(Sp1Execution::new(claim, report))
    }

    fn run_guest(&self, guest_elf: Elf, input: Sp1GuestInput) -> Result<(SP1PublicValues, ExecutionReport), Sp1HostError> {
        self.client
            .execute(guest_elf, input.into_stdin())
            .calculate_gas(true)
            .run()
            .map_err(|source| Sp1HostError::Execution { reason: source.to_string() })
    }
}

impl<Parameters: Sp1GuestInstance> Default for Sp1Executor<Parameters> {
    fn default() -> Self {
        Self::new()
    }
}
