use crate::keccak::{KeccakPermutation, KeccakState};

const SHAKE256_RATE_BYTE_LENGTH: usize = 136;
const SHAKE_DOMAIN_SEPARATION_BYTE: u8 = 0x1f;
const FINAL_PADDING_BYTE: u8 = 0x80;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RateOffset {
    byte_offset: usize,
}

impl RateOffset {
    const LAST_BYTE: Self = Self {
        byte_offset: SHAKE256_RATE_BYTE_LENGTH - 1,
    };

    pub(crate) fn byte_offset(self) -> usize {
        self.byte_offset
    }

    fn remaining_byte_count(self) -> usize {
        SHAKE256_RATE_BYTE_LENGTH - self.byte_offset
    }

    fn is_end_of_block(self) -> bool {
        self.byte_offset == SHAKE256_RATE_BYTE_LENGTH
    }

    fn advanced_by(self, byte_count: usize) -> Self {
        Self {
            byte_offset: self.byte_offset.saturating_add(byte_count).min(SHAKE256_RATE_BYTE_LENGTH),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Shake256Absorber<Permutation> {
    state: KeccakState,
    rate_offset: RateOffset,
    permutation: Permutation,
}

#[derive(Clone, Copy, Debug)]
pub struct Shake256Squeezer<Permutation> {
    state: KeccakState,
    rate_offset: RateOffset,
    permutation: Permutation,
}

impl<Permutation: KeccakPermutation> Shake256Absorber<Permutation> {
    #[must_use]
    pub fn new(permutation: Permutation) -> Self {
        Self {
            state: KeccakState::default(),
            rate_offset: RateOffset::default(),
            permutation,
        }
    }

    pub fn absorb(&mut self, input: &[u8]) {
        let mut unabsorbed = input;
        while !unabsorbed.is_empty() {
            self.permute_when_block_is_full();
            let chunk_length = self.rate_offset.remaining_byte_count().min(unabsorbed.len());
            let (chunk, rest) = unabsorbed.split_at(chunk_length);
            self.state.xor_bytes_at(self.rate_offset, chunk);
            self.rate_offset = self.rate_offset.advanced_by(chunk_length);
            unabsorbed = rest;
        }
    }

    #[must_use]
    pub fn finalize(mut self) -> Shake256Squeezer<Permutation> {
        self.permute_when_block_is_full();
        self.state.xor_bytes_at(self.rate_offset, &[SHAKE_DOMAIN_SEPARATION_BYTE]);
        self.state.xor_bytes_at(RateOffset::LAST_BYTE, &[FINAL_PADDING_BYTE]);
        self.permutation.permute(&mut self.state);
        Shake256Squeezer {
            state: self.state,
            rate_offset: RateOffset::default(),
            permutation: self.permutation,
        }
    }

    pub(crate) fn finalize_into<Output: Default + AsMut<[u8]>>(self) -> Output {
        let mut output = Output::default();
        self.finalize().squeeze(output.as_mut());
        output
    }

    fn permute_when_block_is_full(&mut self) {
        if self.rate_offset.is_end_of_block() {
            self.permutation.permute(&mut self.state);
            self.rate_offset = RateOffset::default();
        }
    }
}

impl<Permutation: KeccakPermutation> Shake256Squeezer<Permutation> {
    pub fn squeeze(&mut self, output: &mut [u8]) {
        let mut unfilled = output;
        while !unfilled.is_empty() {
            if self.rate_offset.is_end_of_block() {
                self.permutation.permute(&mut self.state);
                self.rate_offset = RateOffset::default();
            }
            let chunk_length = self.rate_offset.remaining_byte_count().min(unfilled.len());
            let (chunk, rest) = unfilled.split_at_mut(chunk_length);
            self.state.copy_bytes_from(self.rate_offset, chunk);
            self.rate_offset = self.rate_offset.advanced_by(chunk_length);
            unfilled = rest;
        }
    }
}

#[cfg(all(test, feature = "native-keccak"))]
mod tests {
    use super::{SHAKE256_RATE_BYTE_LENGTH, Shake256Absorber};
    use crate::native_keccak::NativeKeccak;
    use sha3::Shake256;
    use sha3::digest::{ExtendableOutput, Update, XofReader};

    const LONGEST_INPUT_BYTE_LENGTH: usize = 3 * SHAKE256_RATE_BYTE_LENGTH + 1;
    const OUTPUT_BYTE_LENGTH: usize = 2 * SHAKE256_RATE_BYTE_LENGTH + 7;

    struct PatternedInput {
        bytes: [u8; LONGEST_INPUT_BYTE_LENGTH],
    }

    impl PatternedInput {
        fn new() -> Self {
            let mut bytes = [0u8; LONGEST_INPUT_BYTE_LENGTH];
            for (byte, value) in bytes.iter_mut().zip((0u8..=250).cycle()) {
                *byte = value.wrapping_mul(31);
            }
            Self { bytes }
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    struct SqueezedOutput {
        bytes: [u8; OUTPUT_BYTE_LENGTH],
    }

    impl SqueezedOutput {
        fn from_sha3(input: &[u8]) -> Self {
            let mut hasher = Shake256::default();
            hasher.update(input);
            let mut bytes = [0u8; OUTPUT_BYTE_LENGTH];
            hasher.finalize_xof().read(&mut bytes);
            Self { bytes }
        }

        fn from_sponge(input_parts: &[&[u8]]) -> Self {
            let mut absorber = Shake256Absorber::new(NativeKeccak::new());
            for part in input_parts {
                absorber.absorb(part);
            }
            let mut bytes = [0u8; OUTPUT_BYTE_LENGTH];
            absorber.finalize().squeeze(&mut bytes);
            Self { bytes }
        }
    }

    #[test]
    fn single_absorb_matches_sha3_for_every_input_length() {
        let input = PatternedInput::new();
        for input_length in 0..=LONGEST_INPUT_BYTE_LENGTH {
            let (message, _) = input.bytes.split_at(input_length);
            assert_eq!(
                SqueezedOutput::from_sponge(&[message]),
                SqueezedOutput::from_sha3(message),
                "length {input_length}"
            );
        }
    }

    #[test]
    fn split_absorb_at_unaligned_offsets_matches_sha3() {
        let input = PatternedInput::new();
        let expected = SqueezedOutput::from_sha3(&input.bytes);
        for split_position in 0..=LONGEST_INPUT_BYTE_LENGTH {
            let (head, tail) = input.bytes.split_at(split_position);
            assert_eq!(SqueezedOutput::from_sponge(&[head, tail]), expected, "split {split_position}");
        }
    }

    #[test]
    fn split_squeeze_at_unaligned_offsets_matches_single_squeeze() {
        let input = PatternedInput::new();
        let expected = SqueezedOutput::from_sha3(&input.bytes);
        for split_position in 0..=OUTPUT_BYTE_LENGTH {
            let mut absorber = Shake256Absorber::new(NativeKeccak::new());
            absorber.absorb(&input.bytes);
            let mut squeezer = absorber.finalize();
            let mut bytes = [0u8; OUTPUT_BYTE_LENGTH];
            let (head, tail) = bytes.split_at_mut(split_position);
            squeezer.squeeze(head);
            squeezer.squeeze(tail);
            assert_eq!(SqueezedOutput { bytes }, expected, "split {split_position}");
        }
    }
}
