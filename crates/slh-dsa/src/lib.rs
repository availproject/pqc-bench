#![no_std]

#[cfg(test)]
extern crate std;

mod address;
mod keccak;
#[cfg(feature = "native-keccak")]
mod native_keccak;
mod parameter_set;
mod shake256;
mod shake_128s_simple;

pub use keccak::{KECCAK_LANE_COUNT, KeccakPermutation, KeccakState};
#[cfg(feature = "native-keccak")]
pub use native_keccak::NativeKeccak;
pub use parameter_set::ParameterSet;
pub use shake_128s_simple::Shake128sSimple;
pub use shake256::{Shake256Absorber, Shake256Squeezer};
