use crate::shake256::{FINAL_PADDING_BYTE, RateOffset, SHAKE_DOMAIN_SEPARATION_BYTE};

pub const KECCAK_LANE_COUNT: usize = 25;
pub(crate) const LANE_BYTE_LENGTH: usize = 8;
const BITS_PER_BYTE: usize = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeccakState {
    lanes: [u64; KECCAK_LANE_COUNT],
}

pub trait KeccakPermutation: Copy {
    fn permute(self, state: &mut KeccakState);
}

impl KeccakState {
    #[must_use]
    pub fn lanes_mut(&mut self) -> &mut [u64; KECCAK_LANE_COUNT] {
        &mut self.lanes
    }

    pub(crate) fn xor_bytes_at(&mut self, rate_offset: RateOffset, input: &[u8]) {
        let byte_offset = rate_offset.byte_offset();
        if byte_offset.is_multiple_of(LANE_BYTE_LENGTH) {
            let (words, tail) = input.as_chunks::<LANE_BYTE_LENGTH>();
            let first_lane = byte_offset / LANE_BYTE_LENGTH;
            for (lane, word) in self.lanes.iter_mut().skip(first_lane).zip(words) {
                *lane ^= u64::from_le_bytes(*word);
            }
            self.xor_bytes_one_by_one(byte_offset + words.len() * LANE_BYTE_LENGTH, tail);
        } else {
            self.xor_bytes_one_by_one(byte_offset, input);
        }
    }

    pub(crate) fn xor_lanes_at(&mut self, rate_offset: RateOffset, input_lanes: &[u64]) {
        let first_lane = rate_offset.byte_offset() / LANE_BYTE_LENGTH;
        for (lane, input_lane) in self.lanes.iter_mut().skip(first_lane).zip(input_lanes) {
            *lane ^= *input_lane;
        }
    }

    pub(crate) fn copy_lanes_from(&self, rate_offset: RateOffset, output_lanes: &mut [u64]) {
        let first_lane = rate_offset.byte_offset() / LANE_BYTE_LENGTH;
        for (output_lane, lane) in output_lanes.iter_mut().zip(self.lanes.iter().skip(first_lane)) {
            *output_lane = *lane;
        }
    }

    pub(crate) fn xor_shake_padding(&mut self, message_end: RateOffset) {
        self.xor_byte_into_lane(message_end.byte_offset(), SHAKE_DOMAIN_SEPARATION_BYTE);
        self.xor_byte_into_lane(RateOffset::LAST_BYTE.byte_offset(), FINAL_PADDING_BYTE);
    }

    fn xor_byte_into_lane(&mut self, byte_offset: usize, byte: u8) {
        if let Some(lane) = self.lanes.get_mut(byte_offset / LANE_BYTE_LENGTH) {
            *lane ^= u64::from(byte) << (BITS_PER_BYTE * (byte_offset % LANE_BYTE_LENGTH));
        }
    }

    pub(crate) fn copy_bytes_from(&self, rate_offset: RateOffset, output: &mut [u8]) {
        let byte_offset = rate_offset.byte_offset();
        if byte_offset.is_multiple_of(LANE_BYTE_LENGTH) {
            let (words, tail) = output.as_chunks_mut::<LANE_BYTE_LENGTH>();
            let first_lane = byte_offset / LANE_BYTE_LENGTH;
            let word_count = words.len();
            for (word, lane) in words.iter_mut().zip(self.lanes.iter().skip(first_lane)) {
                *word = lane.to_le_bytes();
            }
            self.copy_bytes_one_by_one(byte_offset + word_count * LANE_BYTE_LENGTH, tail);
        } else {
            self.copy_bytes_one_by_one(byte_offset, output);
        }
    }

    fn xor_bytes_one_by_one(&mut self, byte_offset: usize, input: &[u8]) {
        for (position, byte) in (byte_offset..).zip(input) {
            if let Some(lane) = self.lanes.get_mut(position / LANE_BYTE_LENGTH) {
                *lane ^= u64::from(*byte) << (BITS_PER_BYTE * (position % LANE_BYTE_LENGTH));
            }
        }
    }

    fn copy_bytes_one_by_one(&self, byte_offset: usize, output: &mut [u8]) {
        for (position, byte) in (byte_offset..).zip(output) {
            if let Some(lane) = self.lanes.get(position / LANE_BYTE_LENGTH) {
                *byte = lane.to_le_bytes().get(position % LANE_BYTE_LENGTH).copied().unwrap_or_default();
            }
        }
    }
}
