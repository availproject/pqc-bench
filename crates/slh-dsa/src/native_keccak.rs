use crate::keccak::{KeccakPermutation, KeccakState};

#[derive(Clone, Copy, Debug, Default)]
pub struct NativeKeccak {
    backend: keccak::Keccak,
}

impl NativeKeccak {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl KeccakPermutation for NativeKeccak {
    fn permute(self, state: &mut KeccakState) {
        self.backend
            .with_f1600(|keccak_f1600| keccak_f1600(state.lanes_mut()));
    }
}
