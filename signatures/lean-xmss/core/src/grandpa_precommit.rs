use core::iter;
use leanvm_lean_xmss::Message;
use sha3::{Digest, Keccak256};

/// SCALE tag of `finality_grandpa::Message::Precommit`.
const PRECOMMIT_MESSAGE_TAG: u8 = 1;

/// Byte length of `(Message::Precommit(precommit), round, set_id).encode()`: tag, hash, `u32` number, `u64` round, `u64` set id.
pub const GRANDPA_PRECOMMIT_PAYLOAD_BYTE_LENGTH: usize = 1 + 32 + 4 + 8 + 8;

/// A GRANDPA precommit of an Avail validator, in the round and authority set it is signed in.
///
/// Avail finalizes with `pallet_grandpa`, and its block number is a `u32`.
/// A validator signs the localized payload `(Message::Precommit(precommit), round, set_id).encode()` of `sp_consensus_grandpa`.
/// A `leanXMSS` key signs 32 bytes, so the signed message is Keccak-256 of that payload.
/// Substrate hashes with `blake2_256`, but leanVM proves Keccak-256 natively, so the in-proof message uses Keccak-256.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrandpaPrecommit {
    target_hash: [u8; 32],
    target_number: u32,
    round: u64,
    set_id: u64,
}

impl GrandpaPrecommit {
    #[must_use]
    pub fn new(target_hash: [u8; 32], target_number: u32, round: u64, set_id: u64) -> Self {
        Self {
            target_hash,
            target_number,
            round,
            set_id,
        }
    }

    #[must_use]
    pub fn localized_payload(&self) -> [u8; GRANDPA_PRECOMMIT_PAYLOAD_BYTE_LENGTH] {
        let encoded = iter::once(PRECOMMIT_MESSAGE_TAG)
            .chain(self.target_hash)
            .chain(self.target_number.to_le_bytes())
            .chain(self.round.to_le_bytes())
            .chain(self.set_id.to_le_bytes());
        let mut payload = [0; GRANDPA_PRECOMMIT_PAYLOAD_BYTE_LENGTH];
        for (slot, byte) in payload.iter_mut().zip(encoded) {
            *slot = byte;
        }
        payload
    }

    #[must_use]
    pub fn message(&self) -> Message {
        Keccak256::digest(self.localized_payload()).into()
    }

    #[must_use]
    pub fn target_hash(&self) -> [u8; 32] {
        self.target_hash
    }

    #[must_use]
    pub fn target_number(&self) -> u32 {
        self.target_number
    }

    #[must_use]
    pub fn round(&self) -> u64 {
        self.round
    }

    #[must_use]
    pub fn set_id(&self) -> u64 {
        self.set_id
    }
}

#[cfg(test)]
mod tests {
    use super::GrandpaPrecommit;
    use sha3::{Digest, Keccak256};
    use std::boxed::Box;
    use std::error::Error;
    use std::vec::Vec;

    const KECCAK_256_OF_EMPTY_INPUT_HEX: &str = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470";

    #[test]
    fn localized_payload_is_tag_then_hash_then_little_endian_number_round_and_set_id() -> Result<(), Box<dyn Error>> {
        let precommit = GrandpaPrecommit::new([0xab; 32], 0x0102_0304, 7, 9);
        let expected: Vec<u8> = const_hex::decode(
            [
                "01",
                "abababababababababababababababababababababababababababababababab",
                "04030201",
                "0700000000000000",
                "0900000000000000",
            ]
            .concat(),
        )?;
        assert_eq!(precommit.localized_payload().as_slice(), expected.as_slice());
        Ok(())
    }

    #[test]
    fn keccak_256_matches_the_ethereum_hash_of_the_empty_input() -> Result<(), Box<dyn Error>> {
        let digest: [u8; 32] = Keccak256::digest([]).into();
        assert_eq!(digest.as_slice(), const_hex::decode(KECCAK_256_OF_EMPTY_INPUT_HEX)?.as_slice());
        Ok(())
    }

    #[test]
    fn message_is_keccak_256_of_the_localized_payload() {
        let precommit = GrandpaPrecommit::new([0xab; 32], 0x0102_0304, 7, 9);
        let expected: [u8; 32] = Keccak256::digest(precommit.localized_payload()).into();
        assert_eq!(precommit.message(), expected);
    }

    #[test]
    fn precommits_in_different_rounds_give_different_messages() {
        let first_round = GrandpaPrecommit::new([1; 32], 10, 1, 0);
        let second_round = GrandpaPrecommit::new([1; 32], 10, 2, 0);
        assert_ne!(first_round.message(), second_round.message());
    }
}
