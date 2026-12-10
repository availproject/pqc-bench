#![no_std]

use slh_dsa::{KeccakPermutation, KeccakState};

#[derive(Clone, Copy, Debug, Default)]
pub struct ZiskKeccak;

impl KeccakPermutation for ZiskKeccak {
    fn permute(self, state: &mut KeccakState) {
        unsafe {
            ziskos::syscalls::syscall_keccak_f(state.lanes_mut());
        }
    }
}
