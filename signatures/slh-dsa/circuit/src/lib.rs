#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod batch_verification_claim;
mod committed_context;
mod verification_claim;
mod verification_claim_digest;
mod verification_request;

pub use batch_verification_claim::BatchVerificationClaim;
pub use verification_claim::{PublicValuesDecodingError, Verdict, VerificationClaim};
pub use verification_claim_digest::{CLAIM_DIGEST_PUBLIC_VALUES_BYTE_LENGTH, INPUTS_DIGEST_BYTE_LENGTH, VerificationClaimDigest};
pub use verification_request::VerificationRequest;
