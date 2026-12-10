use crate::sp1_execution::Sp1Execution;
use crate::sp1_guest_input::Sp1GuestInput;
use crate::sp1_host_error::Sp1HostError;
use crate::statement_digest;
use sp1_sdk::blocking::{LightProver, Prover, ProverClient};

/// Executes guests without proving them.
pub struct Sp1Executor {
    client: LightProver,
}

impl Sp1Executor {
    #[must_use]
    pub fn new() -> Self {
        Self {
            client: ProverClient::builder().light().build(),
        }
    }

    pub fn execute<Input: Sp1GuestInput>(&self, input: &Input) -> Result<Sp1Execution, Sp1HostError> {
        let (public_values, report) = self
            .client
            .execute(Input::GUEST_ELF, input.stdin())
            .calculate_gas(true)
            .run()
            .map_err(|source| Sp1HostError::Execution { reason: source.to_string() })?;
        Ok(Sp1Execution::new(statement_digest::from_public_values(public_values.as_slice())?, report))
    }
}

impl Default for Sp1Executor {
    fn default() -> Self {
        Self::new()
    }
}
