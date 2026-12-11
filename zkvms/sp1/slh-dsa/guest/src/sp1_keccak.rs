use slh_dsa::{KeccakPermutation, KeccakState};

#[derive(Clone, Copy, Debug, Default)]
pub struct Sp1Keccak;

impl KeccakPermutation for Sp1Keccak {
    fn permute(self, state: &mut KeccakState) {
        sp1_zkvm::syscalls::syscall_keccak_permute(state.lanes_mut());
    }
}

#[cfg(feature = "turboshake")]
#[derive(Clone, Copy, Debug, Default)]
pub struct Sp1KeccakP12;

#[cfg(feature = "turboshake")]
impl KeccakPermutation for Sp1KeccakP12 {
    fn permute(self, state: &mut KeccakState) {
        sp1_zkvm::syscalls::syscall_keccak_permute_12(state.lanes_mut());
    }
}
