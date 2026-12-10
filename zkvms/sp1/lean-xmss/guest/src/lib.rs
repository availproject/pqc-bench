//! The SP1 leanXMSS guest programs: each reads one input, verifies it, and commits its statement digest, the digest
//! the leanVM proof of the same statement attests. An input that does not decode or verify commits nothing.

#![no_std]

use lean_xmss_sp1_input::{BabeRangeInput, JustificationInput};

/// Verifies a GRANDPA justification against its authority set.
pub fn run_vectorx_justification() {
    let bytes = sp1_zkvm::io::read_vec();
    if let Some(digest) = JustificationInput::from_bytes(&bytes).ok().and_then(|input| input.statement_digest()) {
        sp1_zkvm::io::commit_slice(&digest);
    }
}

/// Verifies a range of Avail headers against their BABE epoch.
pub fn run_babe_header_range() {
    let bytes = sp1_zkvm::io::read_vec();
    if let Some(digest) = BabeRangeInput::from_bytes(&bytes).ok().and_then(|input| input.statement_digest()) {
        sp1_zkvm::io::commit_slice(&digest);
    }
}
