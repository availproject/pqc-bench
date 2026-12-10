use slh_dsa::{KeccakPermutation, KeccakState};

#[derive(Clone, Copy, Debug, Default)]
pub struct ZiskKeccak;

impl KeccakPermutation for ZiskKeccak {
    fn permute(self, state: &mut KeccakState) {
        // SAFETY: `lanes_mut` gives an exclusive borrow of a `[u64; 25]`, so the pointer is valid, aligned to 64 bits, and not aliased while the precompile permutes it in place.
        #[expect(unsafe_code, reason = "ZisK exposes its Keccak-f precompile only as an unsafe extern \"C\" function")]
        unsafe {
            ziskos::syscalls::syscall_keccak_f(state.lanes_mut());
        }
    }
}
