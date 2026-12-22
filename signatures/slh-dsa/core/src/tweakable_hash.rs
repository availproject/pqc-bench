use crate::address::{ADDRESS_LANE_COUNT, ForsRootsAddress, ForsTreeAddress, TreeNodeAddress, WotsHashAddress, WotsPublicKeyAddress};
use crate::keccak::KeccakPermutation;
use crate::parameter_set::ParameterSet;
use crate::public_key::PublicKey;
use crate::shake256::{Shake256Absorber, SingleBlockShake256};
use core::marker::PhantomData;

pub(crate) trait HashAddress {
    fn address_lanes(&self) -> &[u64; ADDRESS_LANE_COUNT];
}

pub(crate) trait SingleNodeAddress: HashAddress {}

pub(crate) trait NodePairAddress: HashAddress {}

pub(crate) trait NodeSequenceAddress: HashAddress {}

impl HashAddress for WotsHashAddress {
    fn address_lanes(&self) -> &[u64; ADDRESS_LANE_COUNT] {
        self.as_lanes()
    }
}

impl HashAddress for WotsPublicKeyAddress {
    fn address_lanes(&self) -> &[u64; ADDRESS_LANE_COUNT] {
        self.as_lanes()
    }
}

impl HashAddress for TreeNodeAddress {
    fn address_lanes(&self) -> &[u64; ADDRESS_LANE_COUNT] {
        self.as_lanes()
    }
}

impl HashAddress for ForsTreeAddress {
    fn address_lanes(&self) -> &[u64; ADDRESS_LANE_COUNT] {
        self.as_lanes()
    }
}

impl HashAddress for ForsRootsAddress {
    fn address_lanes(&self) -> &[u64; ADDRESS_LANE_COUNT] {
        self.as_lanes()
    }
}

impl SingleNodeAddress for WotsHashAddress {}

impl SingleNodeAddress for ForsTreeAddress {}

impl NodePairAddress for TreeNodeAddress {}

impl NodePairAddress for ForsTreeAddress {}

impl NodeSequenceAddress for WotsPublicKeyAddress {}

impl NodeSequenceAddress for ForsRootsAddress {}

pub(crate) struct TweakableHasher<Parameters: ParameterSet, Permutation> {
    public_seed: Parameters::Node,
    permutation: Permutation,
    seeded_absorber: Shake256Absorber<Permutation>,
}

pub(crate) struct NodeSequenceCompressor<Parameters, Permutation> {
    absorber: Shake256Absorber<Permutation>,
    parameters: PhantomData<Parameters>,
}

impl<Parameters: ParameterSet, Permutation: KeccakPermutation> TweakableHasher<Parameters, Permutation> {
    pub(crate) fn new(public_key: &PublicKey<Parameters>, permutation: Permutation) -> Self {
        let mut seeded_absorber = Shake256Absorber::new(permutation);
        seeded_absorber.absorb_lanes(public_key.seed().as_ref());
        Self {
            public_seed: *public_key.seed(),
            permutation,
            seeded_absorber,
        }
    }

    pub(crate) fn hash_node<Address: SingleNodeAddress>(&self, address: &Address, node: &Parameters::Node) -> Parameters::Node {
        let mut sponge = SingleBlockShake256::default();
        self.write_seed_and_address(&mut sponge, address);
        sponge.write_lanes(node.as_ref());
        sponge.finalize_into(self.permutation)
    }

    pub(crate) fn hash_node_pair<Address: NodePairAddress>(
        &self,
        address: &Address,
        left_node: &Parameters::Node,
        right_node: &Parameters::Node,
    ) -> Parameters::Node {
        let mut sponge = SingleBlockShake256::default();
        self.write_seed_and_address(&mut sponge, address);
        sponge.write_lanes(left_node.as_ref());
        sponge.write_lanes(right_node.as_ref());
        sponge.finalize_into(self.permutation)
    }

    pub(crate) fn node_sequence_compressor<Address: NodeSequenceAddress>(&self, address: &Address) -> NodeSequenceCompressor<Parameters, Permutation> {
        NodeSequenceCompressor {
            absorber: self.addressed_absorber(address),
            parameters: PhantomData,
        }
    }

    fn write_seed_and_address<Address: HashAddress>(&self, sponge: &mut SingleBlockShake256, address: &Address) {
        sponge.write_lanes(self.public_seed.as_ref());
        sponge.write_lanes(address.address_lanes());
    }

    fn addressed_absorber<Address: HashAddress>(&self, address: &Address) -> Shake256Absorber<Permutation> {
        let mut absorber = self.seeded_absorber;
        absorber.absorb_lanes(address.address_lanes());
        absorber
    }
}

impl<Parameters: ParameterSet, Permutation: KeccakPermutation> NodeSequenceCompressor<Parameters, Permutation> {
    pub(crate) fn absorb_node(&mut self, node: &Parameters::Node) {
        self.absorber.absorb_lanes(node.as_ref());
    }

    pub(crate) fn finish(self) -> Parameters::Node {
        self.absorber.finalize_into()
    }
}

#[cfg(all(test, feature = "native-keccak"))]
mod tests {
    use super::{HashAddress, TweakableHasher};
    use crate::address::{ChainIndex, ChainStep, HypertreeAddress, KeypairIndex, LayerIndex, NodeHeight, NodeIndex, TreeIndex};
    use crate::native_keccak::NativeKeccak;
    use crate::parameter_set::HashNode;
    use crate::public_key::PublicKey;
    use crate::shake_128s::Shake128s;
    use sha3::Shake256;
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    use std::boxed::Box;
    use std::error::Error;

    const PUBLIC_KEY_HEX: &str = "b505d7cfad1b497499323c8686325e47ac524902fc81f5032bc27b17d9261ebd";
    const LEFT_NODE_HEX: &str = "7c9935a0b07694aa0c6d10e4db6b1add";
    const RIGHT_NODE_HEX: &str = "2fd81a25ccb148032dcd739936737f2d";

    struct HashingFixture {
        public_key: PublicKey<Shake128s>,
        left_node: [u64; 2],
        right_node: [u64; 2],
    }

    impl HashingFixture {
        fn new() -> Result<Self, Box<dyn Error>> {
            Ok(Self {
                public_key: PublicKey::from_bytes(&const_hex::decode(PUBLIC_KEY_HEX)?)?,
                left_node: HashNode::from_le_bytes(&const_hex::decode(LEFT_NODE_HEX)?),
                right_node: HashNode::from_le_bytes(&const_hex::decode(RIGHT_NODE_HEX)?),
            })
        }

        fn hasher(&self) -> TweakableHasher<Shake128s, NativeKeccak> {
            TweakableHasher::new(&self.public_key, NativeKeccak::new())
        }

        fn reference_hash(&self, address: &impl HashAddress, nodes: &[&[u64; 2]]) -> [u64; 2] {
            let mut hasher = Shake256::default();
            let input_lanes = self
                .public_key
                .seed()
                .iter()
                .chain(address.address_lanes())
                .chain(nodes.iter().copied().flatten());
            for lane in input_lanes {
                hasher.update(&lane.to_le_bytes());
            }
            let mut digest = [0u8; 16];
            hasher.finalize_xof().read(&mut digest);
            HashNode::from_le_bytes(&digest)
        }
    }

    #[test]
    fn single_node_hash_is_shake256_of_seed_address_and_node() -> Result<(), Box<dyn Error>> {
        let fixture = HashingFixture::new()?;
        let mut address = HypertreeAddress::new(LayerIndex::new(3), TreeIndex::new(77)).wots_hash(KeypairIndex::new(5));
        address.set_chain(ChainIndex::new(11));
        address.set_step(ChainStep::new(4));
        let expected = fixture.reference_hash(&address, &[&fixture.left_node]);
        assert_eq!(fixture.hasher().hash_node(&address, &fixture.left_node), expected);
        Ok(())
    }

    #[test]
    fn node_pair_hash_is_shake256_of_seed_address_and_both_nodes() -> Result<(), Box<dyn Error>> {
        let fixture = HashingFixture::new()?;
        let mut address = HypertreeAddress::new(LayerIndex::new(6), TreeIndex::new(1)).tree_node();
        address.set_node(NodeHeight::new(2), NodeIndex::new(9));
        let expected = fixture.reference_hash(&address, &[&fixture.left_node, &fixture.right_node]);
        assert_eq!(fixture.hasher().hash_node_pair(&address, &fixture.left_node, &fixture.right_node), expected);
        Ok(())
    }

    #[test]
    fn node_sequence_hash_is_shake256_of_seed_address_and_all_nodes() -> Result<(), Box<dyn Error>> {
        let fixture = HashingFixture::new()?;
        let address = HypertreeAddress::new(LayerIndex::BOTTOM, TreeIndex::new(123_456))
            .fors_tree(KeypairIndex::new(8))
            .roots_address();
        let nodes = [
            &fixture.left_node,
            &fixture.right_node,
            &fixture.left_node,
            &fixture.right_node,
            &fixture.left_node,
        ];
        let expected = fixture.reference_hash(&address, &nodes);
        let hasher = fixture.hasher();
        let mut compressor = hasher.node_sequence_compressor(&address);
        for node in nodes {
            compressor.absorb_node(node);
        }
        assert_eq!(compressor.finish(), expected);
        Ok(())
    }
}
