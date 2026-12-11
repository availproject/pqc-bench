use crate::keccak::{KeccakPermutation, KeccakState};

const TURBOSHAKE_ROUND_COUNT: usize = 12;

#[derive(Clone, Copy, Debug, Default)]
pub struct NativeKeccak {
    backend: keccak::Keccak,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NativeKeccakP12 {
    backend: keccak::Keccak,
}

impl NativeKeccak {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl NativeKeccakP12 {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl KeccakPermutation for NativeKeccak {
    fn permute(self, state: &mut KeccakState) {
        self.backend.with_f1600(|keccak_f1600| keccak_f1600(state.lanes_mut()));
    }
}

impl KeccakPermutation for NativeKeccakP12 {
    fn permute(self, state: &mut KeccakState) {
        self.backend
            .with_p1600::<TURBOSHAKE_ROUND_COUNT>(|keccak_p1600| keccak_p1600(state.lanes_mut()));
    }
}
