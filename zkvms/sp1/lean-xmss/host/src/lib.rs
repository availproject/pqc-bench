//! Executes and proves the SP1 leanXMSS guests: a GRANDPA justification ([`JustificationInput`]) or a BABE header
//! range ([`BabeRangeInput`]), each committing the statement digest that the leanVM proof of the same statement
//! attests.

#[cfg(feature = "fixtures")]
pub mod avail_fixtures;
mod sp1_execution;
mod sp1_executor;
mod sp1_guest_input;
mod sp1_host_error;
#[cfg(feature = "network")]
mod sp1_network_prover;
mod sp1_prover;
mod statement_digest;

pub use lean_xmss_sp1_input::{BabeRangeInput, JustificationInput};
#[cfg(feature = "network")]
pub use slh_dsa_sp1_host::NetworkPrivateKey;
pub use sp1_execution::Sp1Execution;
pub use sp1_executor::Sp1Executor;
pub use sp1_guest_input::Sp1GuestInput;
pub use sp1_host_error::Sp1HostError;
#[cfg(feature = "network")]
pub use sp1_network_prover::{Sp1NetworkProver, explorer_url};
pub use sp1_prover::{Sp1Proof, Sp1Prover};
