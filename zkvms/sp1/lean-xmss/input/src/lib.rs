//! The inputs of the SP1 leanXMSS guests, as the host writes them and the guest reads them back: SCALE-encoded
//! tuples of the statement's parts.
//!
//! Each input's [`statement_digest`](JustificationInput::statement_digest) is what its guest commits: the digest the
//! leanVM proof of the same statement attests, if the statement verifies, and nothing if it does not.

#![no_std]

extern crate alloc;

mod babe_range_input;
mod input_error;
mod justification_input;

pub use babe_range_input::BabeRangeInput;
pub use input_error::InputError;
pub use justification_input::JustificationInput;
