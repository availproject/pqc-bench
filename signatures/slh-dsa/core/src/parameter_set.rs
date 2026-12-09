use crate::address::ADDRESS_LANE_COUNT;
use crate::keccak::LANE_BYTE_LENGTH;
use crate::shake256::SHAKE256_RATE_BYTE_LENGTH;
use core::mem::size_of;

const WINTERNITZ_PARAMETER: usize = 16;
const WINTERNITZ_LOG2: usize = 4;
const BITS_PER_BYTE: usize = 8;
const PUBLIC_KEY_NODE_COUNT: usize = 2;
const RANDOMIZER_NODE_COUNT: usize = 1;
const LARGEST_SINGLE_BLOCK_NODE_COUNT: usize = 3;
const MAXIMUM_TREE_INDEX_BIT_LENGTH: usize = 64;
const MAXIMUM_TREE_NODE_INDEX_BIT_LENGTH: usize = 32;
pub(crate) const MAXIMUM_MESSAGE_DIGEST_BYTE_LENGTH: usize = 64;

pub trait HashNode: Copy + Default + Eq + AsRef<[u64]> + AsMut<[u64]> {
    #[must_use]
    fn from_le_bytes(encoded: &[u8]) -> Self {
        let mut node = Self::default();
        let (lane_bytes, _) = encoded.as_chunks::<LANE_BYTE_LENGTH>();
        for (lane, bytes) in node.as_mut().iter_mut().zip(lane_bytes) {
            *lane = u64::from_le_bytes(*bytes);
        }
        node
    }
}

impl<Lanes: Copy + Default + Eq + AsRef<[u64]> + AsMut<[u64]>> HashNode for Lanes {}

pub trait ParameterSet {
    type Node: HashNode;

    const HYPERTREE_HEIGHT: usize;
    const HYPERTREE_LAYER_COUNT: usize;
    const FORS_TREE_HEIGHT: usize;
    const FORS_TREE_COUNT: usize;

    const NODE_BYTE_LENGTH: usize = size_of::<Self::Node>();
    const XMSS_TREE_HEIGHT: usize = Self::HYPERTREE_HEIGHT / Self::HYPERTREE_LAYER_COUNT;
    const TREE_INDEX_BIT_LENGTH: usize = Self::HYPERTREE_HEIGHT - Self::XMSS_TREE_HEIGHT;

    const WOTS_MAXIMUM_CHAIN_STEP: usize = WINTERNITZ_PARAMETER - 1;
    const WOTS_MESSAGE_CHAIN_COUNT: usize = Self::NODE_BYTE_LENGTH * BITS_PER_BYTE / WINTERNITZ_LOG2;
    const WOTS_CHECKSUM_CHAIN_COUNT: usize = {
        let maximum_checksum = Self::WOTS_MESSAGE_CHAIN_COUNT * Self::WOTS_MAXIMUM_CHAIN_STEP;
        let mut checksum_bit_length = 0;
        while (maximum_checksum >> checksum_bit_length) > 1 {
            checksum_bit_length += 1;
        }
        checksum_bit_length / WINTERNITZ_LOG2 + 1
    };
    const WOTS_CHAIN_COUNT: usize = Self::WOTS_MESSAGE_CHAIN_COUNT + Self::WOTS_CHECKSUM_CHAIN_COUNT;

    const FORS_MESSAGE_BYTE_LENGTH: usize = (Self::FORS_TREE_COUNT * Self::FORS_TREE_HEIGHT).div_ceil(BITS_PER_BYTE);
    const TREE_INDEX_BYTE_LENGTH: usize = Self::TREE_INDEX_BIT_LENGTH.div_ceil(BITS_PER_BYTE);
    const LEAF_INDEX_BYTE_LENGTH: usize = Self::XMSS_TREE_HEIGHT.div_ceil(BITS_PER_BYTE);
    const MESSAGE_DIGEST_BYTE_LENGTH: usize = Self::FORS_MESSAGE_BYTE_LENGTH + Self::TREE_INDEX_BYTE_LENGTH + Self::LEAF_INDEX_BYTE_LENGTH;

    const PUBLIC_KEY_BYTE_LENGTH: usize = PUBLIC_KEY_NODE_COUNT * Self::NODE_BYTE_LENGTH;
    const FORS_SIGNATURE_BYTE_LENGTH: usize = Self::FORS_TREE_COUNT * (Self::FORS_TREE_HEIGHT + 1) * Self::NODE_BYTE_LENGTH;
    const XMSS_SIGNATURE_BYTE_LENGTH: usize = (Self::WOTS_CHAIN_COUNT + Self::XMSS_TREE_HEIGHT) * Self::NODE_BYTE_LENGTH;
    const HYPERTREE_SIGNATURE_BYTE_LENGTH: usize = Self::HYPERTREE_LAYER_COUNT * Self::XMSS_SIGNATURE_BYTE_LENGTH;
    const SIGNATURE_BYTE_LENGTH: usize =
        RANDOMIZER_NODE_COUNT * Self::NODE_BYTE_LENGTH + Self::FORS_SIGNATURE_BYTE_LENGTH + Self::HYPERTREE_SIGNATURE_BYTE_LENGTH;

    const PARAMETERS_ARE_CONSISTENT: () = {
        assert!(Self::HYPERTREE_HEIGHT % Self::HYPERTREE_LAYER_COUNT == 0);
        assert!(Self::TREE_INDEX_BIT_LENGTH <= MAXIMUM_TREE_INDEX_BIT_LENGTH);
        assert!(Self::XMSS_TREE_HEIGHT < MAXIMUM_TREE_NODE_INDEX_BIT_LENGTH);
        assert!(Self::FORS_TREE_HEIGHT < MAXIMUM_TREE_NODE_INDEX_BIT_LENGTH);
        assert!(Self::MESSAGE_DIGEST_BYTE_LENGTH <= MAXIMUM_MESSAGE_DIGEST_BYTE_LENGTH);
        assert!(Self::NODE_BYTE_LENGTH.is_multiple_of(LANE_BYTE_LENGTH));
        assert!(LARGEST_SINGLE_BLOCK_NODE_COUNT * Self::NODE_BYTE_LENGTH + ADDRESS_LANE_COUNT * LANE_BYTE_LENGTH < SHAKE256_RATE_BYTE_LENGTH);
    };
}
