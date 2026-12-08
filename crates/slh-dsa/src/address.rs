use crate::parameter_set::ParameterSet;

const ADDRESS_WORD_COUNT: usize = 8;
const WORD_BYTE_LENGTH: usize = 4;
const EMPTY_WORD: [u8; WORD_BYTE_LENGTH] = [0; WORD_BYTE_LENGTH];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AddressType {
    WotsHash,
    WotsPublicKey,
    TreeNode,
    ForsTree,
    ForsRoots,
}

impl AddressType {
    fn word(self) -> [u8; WORD_BYTE_LENGTH] {
        let type_code: u32 = match self {
            Self::WotsHash => 0,
            Self::WotsPublicKey => 1,
            Self::TreeNode => 2,
            Self::ForsTree => 3,
            Self::ForsRoots => 4,
        };
        type_code.to_be_bytes()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LayerIndex(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TreeIndex(u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KeypairIndex(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChainIndex(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChainStep(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NodeHeight(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NodeIndex(u32);

impl LayerIndex {
    pub(crate) const BOTTOM: Self = Self(0);

    pub(crate) fn new(layer: u32) -> Self {
        Self(layer)
    }
}

impl TreeIndex {
    pub(crate) fn new(tree: u64) -> Self {
        Self(tree)
    }

    pub(crate) fn split_into_parent_and_leaf<Parameters: ParameterSet>(self) -> (Self, KeypairIndex) {
        let leaf_bit_length = Parameters::XMSS_TREE_HEIGHT;
        let leaf_mask = (1u64 << leaf_bit_length) - 1;
        let [leaf_byte_0, leaf_byte_1, leaf_byte_2, leaf_byte_3, _, _, _, _] = (self.0 & leaf_mask).to_le_bytes();
        let leaf = KeypairIndex(u32::from_le_bytes([leaf_byte_0, leaf_byte_1, leaf_byte_2, leaf_byte_3]));
        (Self(self.0 >> leaf_bit_length), leaf)
    }

    pub(crate) fn value(self) -> u64 {
        self.0
    }
}

impl KeypairIndex {
    pub(crate) fn new(keypair: u32) -> Self {
        Self(keypair)
    }

    pub(crate) fn value(self) -> u32 {
        self.0
    }
}

impl ChainIndex {
    pub(crate) fn new(chain: u32) -> Self {
        Self(chain)
    }
}

impl ChainStep {
    pub(crate) fn new(step: u32) -> Self {
        Self(step)
    }
}

impl NodeHeight {
    pub(crate) fn new(height: u32) -> Self {
        Self(height)
    }
}

impl NodeIndex {
    pub(crate) fn new(index: u32) -> Self {
        Self(index)
    }

    pub(crate) fn value(self) -> u32 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Address {
    words: [[u8; WORD_BYTE_LENGTH]; ADDRESS_WORD_COUNT],
}

impl Address {
    fn new(layer: LayerIndex, tree: TreeIndex) -> Self {
        let [
            tree_high_byte_0,
            tree_high_byte_1,
            tree_high_byte_2,
            tree_high_byte_3,
            tree_low_byte_0,
            tree_low_byte_1,
            tree_low_byte_2,
            tree_low_byte_3,
        ] = tree.0.to_be_bytes();
        Self {
            words: [
                layer.0.to_be_bytes(),
                EMPTY_WORD,
                [tree_high_byte_0, tree_high_byte_1, tree_high_byte_2, tree_high_byte_3],
                [tree_low_byte_0, tree_low_byte_1, tree_low_byte_2, tree_low_byte_3],
                EMPTY_WORD,
                EMPTY_WORD,
                EMPTY_WORD,
                EMPTY_WORD,
            ],
        }
    }

    fn with_type(mut self, address_type: AddressType) -> Self {
        let [_, _, _, _, type_word, keypair_word, chain_word, hash_word] = &mut self.words;
        *type_word = address_type.word();
        *keypair_word = EMPTY_WORD;
        *chain_word = EMPTY_WORD;
        *hash_word = EMPTY_WORD;
        self
    }

    fn with_keypair(mut self, keypair: KeypairIndex) -> Self {
        let [_, _, _, _, _, keypair_word, _, _] = &mut self.words;
        *keypair_word = keypair.0.to_be_bytes();
        self
    }

    fn keypair(&self) -> KeypairIndex {
        let [_, _, _, _, _, keypair_word, _, _] = self.words;
        KeypairIndex(u32::from_be_bytes(keypair_word))
    }

    fn set_sixth_word(&mut self, value: u32) {
        let [_, _, _, _, _, _, sixth_word, _] = &mut self.words;
        *sixth_word = value.to_be_bytes();
    }

    fn set_seventh_word(&mut self, value: u32) {
        let [_, _, _, _, _, _, _, seventh_word] = &mut self.words;
        *seventh_word = value.to_be_bytes();
    }

    fn as_bytes(&self) -> &[u8] {
        self.words.as_flattened()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HypertreeAddress {
    address: Address,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WotsHashAddress {
    address: Address,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WotsPublicKeyAddress {
    address: Address,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TreeNodeAddress {
    address: Address,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ForsTreeAddress {
    address: Address,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ForsRootsAddress {
    address: Address,
}

impl HypertreeAddress {
    pub(crate) fn new(layer: LayerIndex, tree: TreeIndex) -> Self {
        Self {
            address: Address::new(layer, tree),
        }
    }

    pub(crate) fn wots_hash(self, keypair: KeypairIndex) -> WotsHashAddress {
        WotsHashAddress {
            address: self.address.with_type(AddressType::WotsHash).with_keypair(keypair),
        }
    }

    pub(crate) fn tree_node(self) -> TreeNodeAddress {
        TreeNodeAddress {
            address: self.address.with_type(AddressType::TreeNode),
        }
    }

    pub(crate) fn fors_tree(self, keypair: KeypairIndex) -> ForsTreeAddress {
        ForsTreeAddress {
            address: self.address.with_type(AddressType::ForsTree).with_keypair(keypair),
        }
    }
}

impl WotsHashAddress {
    pub(crate) fn set_chain(&mut self, chain: ChainIndex) {
        self.address.set_sixth_word(chain.0);
    }

    pub(crate) fn set_step(&mut self, step: ChainStep) {
        self.address.set_seventh_word(step.0);
    }

    pub(crate) fn public_key_address(self) -> WotsPublicKeyAddress {
        let keypair = self.address.keypair();
        WotsPublicKeyAddress {
            address: self.address.with_type(AddressType::WotsPublicKey).with_keypair(keypair),
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.address.as_bytes()
    }
}

impl WotsPublicKeyAddress {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.address.as_bytes()
    }
}

impl TreeNodeAddress {
    pub(crate) fn set_node(&mut self, height: NodeHeight, index: NodeIndex) {
        self.address.set_sixth_word(height.0);
        self.address.set_seventh_word(index.0);
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.address.as_bytes()
    }
}

impl ForsTreeAddress {
    pub(crate) fn set_node(&mut self, height: NodeHeight, index: NodeIndex) {
        self.address.set_sixth_word(height.0);
        self.address.set_seventh_word(index.0);
    }

    pub(crate) fn roots_address(self) -> ForsRootsAddress {
        let keypair = self.address.keypair();
        ForsRootsAddress {
            address: self.address.with_type(AddressType::ForsRoots).with_keypair(keypair),
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.address.as_bytes()
    }
}

impl ForsRootsAddress {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.address.as_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::{ChainIndex, ChainStep, HypertreeAddress, KeypairIndex, LayerIndex, NodeHeight, NodeIndex, TreeIndex};
    use crate::shake_128s_simple::Shake128sSimple;
    use std::boxed::Box;
    use std::error::Error;

    const LAYER: u32 = 0x0a0b_0c0d;
    const TREE: u64 = 0x0102_0304_0506_0708;
    const KEYPAIR: u32 = 0x1112_1314;

    #[test]
    fn tree_index_splits_into_high_bits_parent_and_low_bits_leaf() {
        let (parent, leaf) = TreeIndex::new(0b1011_0110_1110).split_into_parent_and_leaf::<Shake128sSimple>();
        assert_eq!(parent, TreeIndex::new(0b101));
        assert_eq!(leaf, KeypairIndex::new(0b1_0110_1110));
    }

    #[test]
    fn wots_hash_address_encodes_every_word_in_big_endian_order() -> Result<(), Box<dyn Error>> {
        let mut address = HypertreeAddress::new(LayerIndex::new(LAYER), TreeIndex::new(TREE)).wots_hash(KeypairIndex::new(KEYPAIR));
        address.set_chain(ChainIndex::new(0x2122_2324));
        address.set_step(ChainStep::new(0x3132_3334));
        let expected: [u8; 32] = const_hex::decode_to_array("0a0b0c0d00000000010203040506070800000000111213142122232431323334")?;
        assert_eq!(address.as_bytes(), expected);
        Ok(())
    }

    #[test]
    fn wots_public_key_address_keeps_keypair_and_clears_chain_and_step() -> Result<(), Box<dyn Error>> {
        let mut address = HypertreeAddress::new(LayerIndex::new(LAYER), TreeIndex::new(TREE)).wots_hash(KeypairIndex::new(KEYPAIR));
        address.set_chain(ChainIndex::new(7));
        address.set_step(ChainStep::new(9));
        let expected: [u8; 32] = const_hex::decode_to_array("0a0b0c0d00000000010203040506070800000001111213140000000000000000")?;
        assert_eq!(address.public_key_address().as_bytes(), expected);
        Ok(())
    }

    #[test]
    fn tree_node_address_has_empty_keypair_word() -> Result<(), Box<dyn Error>> {
        let mut address = HypertreeAddress::new(LayerIndex::new(LAYER), TreeIndex::new(TREE)).tree_node();
        address.set_node(NodeHeight::new(3), NodeIndex::new(5));
        let expected: [u8; 32] = const_hex::decode_to_array("0a0b0c0d00000000010203040506070800000002000000000000000300000005")?;
        assert_eq!(address.as_bytes(), expected);
        Ok(())
    }

    #[test]
    fn fors_roots_address_keeps_keypair_and_clears_node_words() -> Result<(), Box<dyn Error>> {
        let mut address = HypertreeAddress::new(LayerIndex::BOTTOM, TreeIndex::new(TREE)).fors_tree(KeypairIndex::new(KEYPAIR));
        address.set_node(NodeHeight::new(12), NodeIndex::new(40_000));
        let expected: [u8; 32] = const_hex::decode_to_array("0000000000000000010203040506070800000004111213140000000000000000")?;
        assert_eq!(address.roots_address().as_bytes(), expected);
        Ok(())
    }
}
