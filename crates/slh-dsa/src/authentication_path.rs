use crate::address::{ForsTreeAddress, NodeHeight, NodeIndex, TreeNodeAddress};
use crate::keccak::KeccakPermutation;
use crate::parameter_set::{HashNode, ParameterSet};
use crate::tweakable_hash::{NodePairAddress, TweakableHasher};
use core::marker::PhantomData;

pub(crate) trait MerkleNodeAddress: NodePairAddress {
    fn set_node(&mut self, height: NodeHeight, index: NodeIndex);
}

impl MerkleNodeAddress for TreeNodeAddress {
    fn set_node(&mut self, height: NodeHeight, index: NodeIndex) {
        TreeNodeAddress::set_node(self, height, index);
    }
}

impl MerkleNodeAddress for ForsTreeAddress {
    fn set_node(&mut self, height: NodeHeight, index: NodeIndex) {
        ForsTreeAddress::set_node(self, height, index);
    }
}

pub(crate) struct AuthenticationPath<'signature, Parameters> {
    sibling_nodes: &'signature [u8],
    parameters: PhantomData<Parameters>,
}

impl<'signature, Parameters: ParameterSet> AuthenticationPath<'signature, Parameters> {
    pub(crate) fn new(sibling_nodes: &'signature [u8], tree_height: usize) -> Option<Self> {
        (sibling_nodes.len() == tree_height * Parameters::NODE_BYTE_LENGTH).then_some(Self {
            sibling_nodes,
            parameters: PhantomData,
        })
    }

    pub(crate) fn root<Address: MerkleNodeAddress, Permutation: KeccakPermutation>(
        &self,
        leaf: Parameters::Node,
        leaf_index: NodeIndex,
        mut address: Address,
        hasher: &TweakableHasher<Parameters, Permutation>,
    ) -> Parameters::Node {
        let mut node = leaf;
        let mut node_index = leaf_index.value();
        for (sibling_bytes, height) in self.sibling_nodes.chunks_exact(Parameters::NODE_BYTE_LENGTH).zip(1u32..) {
            let sibling = Parameters::Node::from_le_bytes(sibling_bytes);
            let node_is_right_child = node_index & 1 == 1;
            node_index >>= 1;
            address.set_node(NodeHeight::new(height), NodeIndex::new(node_index));
            node = if node_is_right_child {
                hasher.hash_node_pair(&address, &sibling, &node)
            } else {
                hasher.hash_node_pair(&address, &node, &sibling)
            };
        }
        node
    }
}

#[cfg(all(test, feature = "native-keccak"))]
mod tests {
    use super::AuthenticationPath;
    use crate::address::{HypertreeAddress, LayerIndex, NodeHeight, NodeIndex, TreeIndex};
    use crate::native_keccak::NativeKeccak;
    use crate::parameter_set::HashNode;
    use crate::public_key::PublicKey;
    use crate::shake_128s_simple::Shake128sSimple;
    use crate::tweakable_hash::TweakableHasher;
    use std::boxed::Box;
    use std::error::Error;

    const PUBLIC_KEY_HEX: &str = "b505d7cfad1b497499323c8686325e47ac524902fc81f5032bc27b17d9261ebd";
    const LEAF_HEX: &str = "7c9935a0b07694aa0c6d10e4db6b1add";
    const SIBLINGS_HEX: &str = "2fd81a25ccb148032dcd739936737f2d33b3c07507e4201748494d832b6ee2a6";

    struct PathFixture {
        hasher: TweakableHasher<Shake128sSimple, NativeKeccak>,
        leaf: [u64; 2],
        first_sibling: [u64; 2],
        second_sibling: [u64; 2],
        siblings: [u8; 32],
    }

    impl PathFixture {
        fn new() -> Result<Self, Box<dyn Error>> {
            let siblings: [u8; 32] = const_hex::decode_to_array(SIBLINGS_HEX)?;
            let (first_sibling, second_sibling) = siblings.split_at(16);
            Ok(Self {
                hasher: TweakableHasher::new(&PublicKey::from_bytes(&const_hex::decode(PUBLIC_KEY_HEX)?)?, NativeKeccak::new()),
                leaf: HashNode::from_le_bytes(&const_hex::decode(LEAF_HEX)?),
                first_sibling: HashNode::from_le_bytes(first_sibling),
                second_sibling: HashNode::from_le_bytes(second_sibling),
                siblings,
            })
        }
    }

    #[test]
    fn odd_leaf_index_puts_sibling_on_the_left_then_even_parent_puts_it_on_the_right() -> Result<(), Box<dyn Error>> {
        let fixture = PathFixture::new()?;
        let tree_address = HypertreeAddress::new(LayerIndex::new(2), TreeIndex::new(9)).tree_node();
        let path = AuthenticationPath::<Shake128sSimple>::new(&fixture.siblings, 2).ok_or("path length")?;

        let mut first_parent_address = tree_address;
        first_parent_address.set_node(NodeHeight::new(1), NodeIndex::new(2));
        let first_parent = fixture.hasher.hash_node_pair(&first_parent_address, &fixture.first_sibling, &fixture.leaf);
        let mut root_address = tree_address;
        root_address.set_node(NodeHeight::new(2), NodeIndex::new(1));
        let expected_root = fixture.hasher.hash_node_pair(&root_address, &first_parent, &fixture.second_sibling);

        assert_eq!(path.root(fixture.leaf, NodeIndex::new(5), tree_address, &fixture.hasher), expected_root);
        Ok(())
    }

    #[test]
    fn path_with_wrong_length_is_rejected() {
        assert!(AuthenticationPath::<Shake128sSimple>::new(&[0; 31], 2).is_none());
    }
}
