use crate::address::{ChainIndex, ChainStep, WotsHashAddress};
use crate::keccak::KeccakPermutation;
use crate::parameter_set::{HashNode, ParameterSet};
use crate::tweakable_hash::TweakableHasher;
use core::marker::PhantomData;

const WINTERNITZ_DIGIT_BIT_LENGTH: usize = 4;
const WINTERNITZ_DIGIT_MASK: u32 = 0x0f;
const WINTERNITZ_MAXIMUM_DIGIT: u32 = 15;

pub(crate) struct WotsMessage<'node, Parameters: ParameterSet> {
    node: &'node Parameters::Node,
}

pub(crate) struct WotsSignature<'signature, Parameters> {
    chain_nodes: &'signature [u8],
    parameters: PhantomData<Parameters>,
}

impl<'node, Parameters: ParameterSet> WotsMessage<'node, Parameters> {
    pub(crate) fn new(node: &'node Parameters::Node) -> Self {
        Self { node }
    }

    pub(crate) fn chain_start_digits(&self) -> impl Iterator<Item = u32> + use<'node, Parameters> {
        let message_digits = self
            .node
            .as_ref()
            .iter()
            .flat_map(|lane| lane.to_le_bytes())
            .flat_map(|byte| [u32::from(byte >> WINTERNITZ_DIGIT_BIT_LENGTH), u32::from(byte) & WINTERNITZ_DIGIT_MASK]);
        let checksum: u32 = message_digits.clone().map(|digit| WINTERNITZ_MAXIMUM_DIGIT - digit).sum();
        let checksum_digits = (0..Parameters::WOTS_CHECKSUM_CHAIN_COUNT)
            .rev()
            .map(move |digit_position| (checksum >> (WINTERNITZ_DIGIT_BIT_LENGTH * digit_position)) & WINTERNITZ_DIGIT_MASK);
        message_digits.chain(checksum_digits)
    }
}

impl<'signature, Parameters: ParameterSet> WotsSignature<'signature, Parameters> {
    pub(crate) fn new(chain_nodes: &'signature [u8]) -> Option<Self> {
        (chain_nodes.len() == Parameters::WOTS_CHAIN_COUNT * Parameters::NODE_BYTE_LENGTH).then_some(Self {
            chain_nodes,
            parameters: PhantomData,
        })
    }

    pub(crate) fn public_key<Permutation: KeccakPermutation>(
        &self,
        message: &WotsMessage<'_, Parameters>,
        mut address: WotsHashAddress,
        hasher: &TweakableHasher<Parameters, Permutation>,
    ) -> Parameters::Node {
        let mut compressor = hasher.node_sequence_compressor(&address.public_key_address());
        let chains = self.chain_nodes.chunks_exact(Parameters::NODE_BYTE_LENGTH).zip(message.chain_start_digits());
        for ((chain_node_bytes, start_digit), chain_index) in chains.zip(0u32..) {
            address.set_chain(ChainIndex::new(chain_index));
            let mut chain_node = Parameters::Node::from_le_bytes(chain_node_bytes);
            for step in start_digit..WINTERNITZ_MAXIMUM_DIGIT {
                address.set_step(ChainStep::new(step));
                chain_node = hasher.hash_node(&address, &chain_node);
            }
            compressor.absorb_node(&chain_node);
        }
        compressor.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::WotsMessage;
    use crate::parameter_set::HashNode;
    use crate::shake_128s_simple::Shake128sSimple;
    use std::boxed::Box;
    use std::error::Error;
    use std::vec::Vec;

    struct DigitExpectation {
        message: [u64; 2],
    }

    impl DigitExpectation {
        fn new(message_hex: &str) -> Result<Self, Box<dyn Error>> {
            Ok(Self {
                message: HashNode::from_le_bytes(&const_hex::decode(message_hex)?),
            })
        }

        fn digits(&self) -> Vec<u32> {
            WotsMessage::<Shake128sSimple>::new(&self.message).chain_start_digits().collect()
        }
    }

    #[test]
    fn all_zero_message_has_maximum_checksum() -> Result<(), Box<dyn Error>> {
        let digits = DigitExpectation::new("00000000000000000000000000000000")?.digits();
        let (message_digits, checksum_digits) = digits.split_at(32);
        assert!(message_digits.iter().all(|digit| *digit == 0));
        assert_eq!(checksum_digits, [0x1, 0xe, 0x0]);
        Ok(())
    }

    #[test]
    fn all_fifteen_message_has_zero_checksum() -> Result<(), Box<dyn Error>> {
        let digits = DigitExpectation::new("ffffffffffffffffffffffffffffffff")?.digits();
        let (message_digits, checksum_digits) = digits.split_at(32);
        assert!(message_digits.iter().all(|digit| *digit == 15));
        assert_eq!(checksum_digits, [0, 0, 0]);
        Ok(())
    }

    #[test]
    fn message_digits_take_high_nibble_before_low_nibble() -> Result<(), Box<dyn Error>> {
        let digits = DigitExpectation::new("1f000000000000000000000000000000")?.digits();
        let (leading_digits, _) = digits.split_at(2);
        assert_eq!(leading_digits, [0x1, 0xf]);
        assert_eq!(digits.len(), 35);
        Ok(())
    }
}
