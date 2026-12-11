use crate::keccak::{KeccakPermutation, KeccakState, LANE_BYTE_LENGTH};

pub(crate) const SHAKE256_RATE_BYTE_LENGTH: usize = 136;
pub(crate) const SHAKE_DOMAIN_SEPARATION_BYTE: u8 = 0x1f;
pub(crate) const FINAL_PADDING_BYTE: u8 = 0x80;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RateOffset {
    byte_offset: usize,
}

impl RateOffset {
    pub(crate) const LAST_BYTE: Self = Self {
        byte_offset: SHAKE256_RATE_BYTE_LENGTH - 1,
    };

    pub(crate) fn byte_offset(self) -> usize {
        self.byte_offset
    }

    fn remaining_byte_count(self) -> usize {
        SHAKE256_RATE_BYTE_LENGTH - self.byte_offset
    }

    fn is_lane_aligned(self) -> bool {
        self.byte_offset.is_multiple_of(LANE_BYTE_LENGTH)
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

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SingleBlockShake256 {
    state: KeccakState,
    rate_offset: RateOffset,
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

impl SingleBlockShake256 {
    pub(crate) fn write_lanes(&mut self, input_lanes: &[u64]) {
        self.state.xor_lanes_at(self.rate_offset, input_lanes);
        self.rate_offset = self.rate_offset.advanced_by(input_lanes.len() * LANE_BYTE_LENGTH);
    }

    pub(crate) fn finalize_into<Output: Default + AsMut<[u64]>, Permutation: KeccakPermutation>(mut self, permutation: Permutation) -> Output {
        self.state.xor_shake_padding(self.rate_offset);
        permutation.permute(&mut self.state);
        let mut output = Output::default();
        self.state.copy_lanes_from(RateOffset::default(), output.as_mut());
        output
    }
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

    pub(crate) fn absorb_lanes(&mut self, input_lanes: &[u64]) {
        self.permute_when_block_is_full();
        let input_byte_length = input_lanes.len() * LANE_BYTE_LENGTH;
        if self.rate_offset.is_lane_aligned() && input_byte_length <= self.rate_offset.remaining_byte_count() {
            self.state.xor_lanes_at(self.rate_offset, input_lanes);
            self.rate_offset = self.rate_offset.advanced_by(input_byte_length);
        } else {
            for input_lane in input_lanes {
                self.absorb(&input_lane.to_le_bytes());
            }
        }
    }

    #[must_use]
    pub fn finalize(mut self) -> Shake256Squeezer<Permutation> {
        self.permute_when_block_is_full();
        self.state.xor_shake_padding(self.rate_offset);
        self.permutation.permute(&mut self.state);
        Shake256Squeezer {
            state: self.state,
            rate_offset: RateOffset::default(),
            permutation: self.permutation,
        }
    }

    pub(crate) fn finalize_into<Output: Default + AsMut<[u64]>>(self) -> Output {
        let mut output = Output::default();
        self.finalize().squeeze_lanes(output.as_mut());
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
    pub(crate) fn squeeze_lanes(&mut self, output_lanes: &mut [u64]) {
        let output_byte_length = output_lanes.len() * LANE_BYTE_LENGTH;
        if self.rate_offset.is_lane_aligned() && output_byte_length <= self.rate_offset.remaining_byte_count() {
            self.state.copy_lanes_from(self.rate_offset, output_lanes);
            self.rate_offset = self.rate_offset.advanced_by(output_byte_length);
        } else {
            for output_lane in output_lanes {
                let mut lane_bytes = [0u8; LANE_BYTE_LENGTH];
                self.squeeze(&mut lane_bytes);
                *output_lane = u64::from_le_bytes(lane_bytes);
            }
        }
    }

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
    use crate::native_keccak::{NativeKeccak, NativeKeccakP12};
    use sha3::Shake256;
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    use std::boxed::Box;
    use std::error::Error;
    use std::vec;
    use std::vec::Vec;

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

    fn turboshake256(message: &[u8], output: &mut [u8]) {
        let mut absorber = Shake256Absorber::new(NativeKeccakP12::new());
        absorber.absorb(message);
        absorber.finalize().squeeze(output);
    }

    #[test]
    fn sponge_with_twelve_rounds_matches_rfc_9861_turboshake256_vectors() -> Result<(), Box<dyn Error>> {
        let mut output = [0u8; 64];
        turboshake256(&[], &mut output);
        assert_eq!(
            const_hex::encode(output),
            "367a329dafea871c7802ec67f905ae13c57695dc2c6663c61035f59a18f8e7db11edc0e12e91ea60eb6b32df06dd7f002fbafabb6e13ec1cc20d995547600db0"
        );

        let pattern: Vec<u8> = (0u8..=0xfa).cycle().take(17 * 17 * 17).collect();
        turboshake256(&pattern, &mut output);
        assert_eq!(
            const_hex::encode(output),
            "c74ebc919a5b3b0dd1228185ba02d29ef442d69d3d4276a93efe0bf9a16a7dc0cd4eabadab8cd7a5edd96695f5d360abe09e2c6511a3ec397da3b76b9e1674fb"
        );

        let mut long_output = vec![0u8; 10032];
        turboshake256(&[], &mut long_output);
        let last_bytes = long_output.get(10000..).ok_or("short output")?;
        assert_eq!(
            const_hex::encode(last_bytes),
            "abefa11630c661269249742685ec082f207265dccf2f43534e9c61ba0c9d1d75"
        );
        Ok(())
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

    #[test]
    fn lane_absorb_matches_byte_absorb_at_aligned_unaligned_and_block_crossing_offsets() {
        let lanes: [u64; 4] = [0x0102_0304_0506_0708, 0x1112_1314_1516_1718, 0x2122_2324_2526_2728, 0x3132_3334_3536_3738];
        let lane_bytes: std::vec::Vec<u8> = lanes.iter().flat_map(|lane| lane.to_le_bytes()).collect();
        let input = PatternedInput::new();
        for prefix_length in [0, 3, 8, 120, 128, 133] {
            let (prefix, _) = input.bytes.split_at(prefix_length);
            let mut lane_absorber = Shake256Absorber::new(NativeKeccak::new());
            lane_absorber.absorb(prefix);
            lane_absorber.absorb_lanes(&lanes);
            let mut lane_output = [0u8; OUTPUT_BYTE_LENGTH];
            lane_absorber.finalize().squeeze(&mut lane_output);
            assert_eq!(
                SqueezedOutput { bytes: lane_output },
                SqueezedOutput::from_sponge(&[prefix, &lane_bytes]),
                "prefix {prefix_length}"
            );
        }
    }

    #[test]
    fn lane_squeeze_matches_byte_squeeze_at_aligned_unaligned_and_block_crossing_offsets() {
        let input = PatternedInput::new();
        let expected = SqueezedOutput::from_sha3(&input.bytes);
        for skipped_length in [0, 3, 8, 125, 128, 133] {
            let mut absorber = Shake256Absorber::new(NativeKeccak::new());
            absorber.absorb(&input.bytes);
            let mut squeezer = absorber.finalize();
            let mut skipped = [0u8; 133];
            let (skipped_part, _) = skipped.split_at_mut(skipped_length);
            squeezer.squeeze(skipped_part);
            let mut lanes = [0u64; 3];
            squeezer.squeeze_lanes(&mut lanes);
            let lane_bytes: std::vec::Vec<u8> = lanes.iter().flat_map(|lane| lane.to_le_bytes()).collect();
            let expected_part = expected.bytes.get(skipped_length..skipped_length + 24);
            assert_eq!(Some(lane_bytes.as_slice()), expected_part, "skipped {skipped_length}");
        }
    }
}
