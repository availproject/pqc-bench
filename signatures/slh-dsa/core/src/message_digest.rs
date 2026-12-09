use crate::address::{KeypairIndex, TreeIndex};
use crate::fors::ForsMessage;
use crate::hashed_message::HashedMessage;
use crate::keccak::KeccakPermutation;
use crate::parameter_set::{MAXIMUM_MESSAGE_DIGEST_BYTE_LENGTH, ParameterSet};
use crate::public_key::PublicKey;
use crate::shake256::Shake256Absorber;
use core::marker::PhantomData;

const BITS_PER_BYTE: usize = 8;
const TREE_INDEX_WORD_BIT_LENGTH: usize = 64;

pub(crate) struct MessageDigest<Parameters> {
    digest_bytes: [u8; MAXIMUM_MESSAGE_DIGEST_BYTE_LENGTH],
    parameters: PhantomData<Parameters>,
}

impl<Parameters: ParameterSet> MessageDigest<Parameters> {
    pub(crate) fn new<Permutation: KeccakPermutation>(
        randomizer: &Parameters::Node,
        public_key: &PublicKey<Parameters>,
        message: &HashedMessage<'_>,
        permutation: Permutation,
    ) -> Self {
        let mut absorber = Shake256Absorber::new(permutation);
        absorber.absorb_lanes(randomizer.as_ref());
        absorber.absorb_lanes(public_key.seed().as_ref());
        absorber.absorb_lanes(public_key.root().as_ref());
        message.absorb_into(&mut absorber);
        let mut digest_bytes = [0u8; MAXIMUM_MESSAGE_DIGEST_BYTE_LENGTH];
        let (used_digest_bytes, _) = digest_bytes.split_at_mut(Parameters::MESSAGE_DIGEST_BYTE_LENGTH);
        absorber.finalize().squeeze(used_digest_bytes);
        Self {
            digest_bytes,
            parameters: PhantomData,
        }
    }

    pub(crate) fn fors_message(&self) -> Option<ForsMessage<'_, Parameters>> {
        let (fors_bytes, _) = self.digest_bytes.split_at_checked(Parameters::FORS_MESSAGE_BYTE_LENGTH)?;
        ForsMessage::new(fors_bytes)
    }

    pub(crate) fn tree(&self) -> Option<TreeIndex> {
        let tree_bytes = self
            .digest_bytes
            .get(Parameters::FORS_MESSAGE_BYTE_LENGTH..Parameters::FORS_MESSAGE_BYTE_LENGTH + Parameters::TREE_INDEX_BYTE_LENGTH)?;
        let tree = tree_bytes.iter().fold(0u64, |tree, byte| (tree << BITS_PER_BYTE) | u64::from(*byte));
        let tree_mask = u64::MAX >> (TREE_INDEX_WORD_BIT_LENGTH - Parameters::TREE_INDEX_BIT_LENGTH);
        Some(TreeIndex::new(tree & tree_mask))
    }

    pub(crate) fn leaf(&self) -> Option<KeypairIndex> {
        let leaf_offset = Parameters::FORS_MESSAGE_BYTE_LENGTH + Parameters::TREE_INDEX_BYTE_LENGTH;
        let leaf_bytes = self.digest_bytes.get(leaf_offset..leaf_offset + Parameters::LEAF_INDEX_BYTE_LENGTH)?;
        let leaf = leaf_bytes.iter().fold(0u32, |leaf, byte| (leaf << BITS_PER_BYTE) | u32::from(*byte));
        let leaf_mask = (1u32 << Parameters::XMSS_TREE_HEIGHT) - 1;
        Some(KeypairIndex::new(leaf & leaf_mask))
    }
}
