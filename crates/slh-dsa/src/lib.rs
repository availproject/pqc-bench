#![no_std]

#[cfg(test)]
extern crate std;

mod address;
mod authentication_path;
mod context;
mod fors;
mod hashed_message;
mod hypertree;
mod keccak;
mod message_digest;
#[cfg(feature = "native-keccak")]
mod native_keccak;
mod parameter_set;
mod public_key;
mod shake256;
mod shake_128s_simple;
mod signature;
mod tweakable_hash;
mod verification;
mod wots;
mod xmss;

pub use context::{Context, ContextLengthError};
pub use keccak::{KECCAK_LANE_COUNT, KeccakPermutation, KeccakState};
#[cfg(feature = "native-keccak")]
pub use native_keccak::NativeKeccak;
pub use parameter_set::{HashNode, ParameterSet};
pub use public_key::{PublicKey, PublicKeyLengthError};
pub use shake_128s_simple::Shake128sSimple;
pub use shake256::{Shake256Absorber, Shake256Squeezer};
pub use signature::{Signature, SignatureLengthError};
