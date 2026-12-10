use slh_dsa::{KeccakPermutation, KeccakState};

#[derive(Clone, Copy, Debug, Default)]
pub struct ZiskKeccak;

impl KeccakPermutation for ZiskKeccak {
    fn permute(self, state: &mut KeccakState) {
        #[expect(unsafe_code, reason = "ZisK exposes its Keccak-f precompile only as an unsafe extern \"C\" function")]
        unsafe {
            ziskos::syscalls::syscall_keccak_f(state.lanes_mut());
        }
    }
}
