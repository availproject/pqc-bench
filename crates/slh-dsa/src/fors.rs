use crate::address::{HypertreeAddress, KeypairIndex, LayerIndex, NodeHeight, NodeIndex, TreeIndex};
use crate::authentication_path::AuthenticationPath;
use crate::keccak::KeccakPermutation;
use crate::parameter_set::ParameterSet;
use crate::tweakable_hash::TweakableHasher;
use core::marker::PhantomData;

const BITS_PER_BYTE: u32 = 8;

pub(crate) struct ForsMessage<'digest, Parameters> {
    digest_bytes: &'digest [u8],
    parameters: PhantomData<Parameters>,
}

pub(crate) struct ForsSignature<'signature, Parameters> {
    tree_signatures: &'signature [u8],
    parameters: PhantomData<Parameters>,
}

impl<'digest, Parameters: ParameterSet> ForsMessage<'digest, Parameters> {
    pub(crate) fn new(digest_bytes: &'digest [u8]) -> Option<Self> {
        (digest_bytes.len() == Parameters::FORS_MESSAGE_BYTE_LENGTH).then_some(Self {
            digest_bytes,
            parameters: PhantomData,
        })
    }

    pub(crate) fn leaf_indices(&self) -> impl Iterator<Item = u32> + use<'digest, Parameters> {
        let mut least_significant_bits_first = self
            .digest_bytes
            .iter()
            .flat_map(|byte| (0..BITS_PER_BYTE).map(move |bit_position| u32::from((byte >> bit_position) & 1)));
        (0..Parameters::FORS_TREE_COUNT).map(move |_| {
            (0..Parameters::FORS_TREE_HEIGHT).fold(0u32, |leaf_index, bit_position| {
                leaf_index | (least_significant_bits_first.next().unwrap_or_default() << bit_position)
            })
        })
    }
}

impl<'signature, Parameters: ParameterSet> ForsSignature<'signature, Parameters> {
    pub(crate) fn new(tree_signatures: &'signature [u8]) -> Option<Self> {
        (tree_signatures.len() == Parameters::FORS_SIGNATURE_BYTE_LENGTH).then_some(Self {
            tree_signatures,
            parameters: PhantomData,
        })
    }

    pub(crate) fn public_key<Permutation: KeccakPermutation>(
        &self,
        message: &ForsMessage<'_, Parameters>,
        tree: TreeIndex,
        keypair: KeypairIndex,
        hasher: &TweakableHasher<Parameters, Permutation>,
    ) -> Option<Parameters::Node> {
        let mut address = HypertreeAddress::new(LayerIndex::BOTTOM, tree).fors_tree(keypair);
        let mut compressor = hasher.node_sequence_compressor(&address.roots_address());
        let tree_signature_byte_length = (Parameters::FORS_TREE_HEIGHT + 1) * Parameters::NODE_BYTE_LENGTH;
        let trees = self.tree_signatures.chunks_exact(tree_signature_byte_length).zip(message.leaf_indices());
        for ((tree_signature, leaf_index_in_tree), tree_number) in trees.zip(0u32..) {
            let (secret_bytes, authentication_bytes) = tree_signature.split_at_checked(Parameters::NODE_BYTE_LENGTH)?;
            let mut secret = Parameters::Node::default();
            secret.as_mut().copy_from_slice(secret_bytes);
            let leaf_index = NodeIndex::new((tree_number << Parameters::FORS_TREE_HEIGHT) | leaf_index_in_tree);
            address.set_node(NodeHeight::new(0), leaf_index);
            let leaf = hasher.hash_node(&address, &secret);
            let authentication_path = AuthenticationPath::<Parameters>::new(authentication_bytes, Parameters::FORS_TREE_HEIGHT)?;
            compressor.absorb_node(&authentication_path.root(leaf, leaf_index, address, hasher));
        }
        Some(compressor.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::ForsMessage;
    use crate::shake_128s_simple::Shake128sSimple;
    use std::boxed::Box;
    use std::error::Error;
    use std::vec::Vec;

    struct LeafIndexExpectation {
        digest: [u8; 21],
    }

    impl LeafIndexExpectation {
        fn new(digest_hex: &str) -> Result<Self, Box<dyn Error>> {
            Ok(Self {
                digest: const_hex::decode_to_array(digest_hex)?,
            })
        }

        fn leaf_indices(&self) -> Result<Vec<u32>, Box<dyn Error>> {
            Ok(ForsMessage::<Shake128sSimple>::new(&self.digest)
                .ok_or("digest length")?
                .leaf_indices()
                .collect())
        }
    }

    #[test]
    fn leaf_indices_read_digest_bits_least_significant_first() -> Result<(), Box<dyn Error>> {
        let indices = LeafIndexExpectation::new("0110000000000000000000000000000000000000ff")?.leaf_indices()?;
        assert_eq!(indices.first(), Some(&1));
        assert_eq!(indices.get(1), Some(&1));
        Ok(())
    }

    #[test]
    fn leaf_indices_span_byte_boundaries() -> Result<(), Box<dyn Error>> {
        let indices = LeafIndexExpectation::new("ff0f00f0ff000000000000000000000000000000ff")?.leaf_indices()?;
        assert_eq!(indices.len(), 14);
        assert_eq!(indices.first(), Some(&0xfff));
        assert_eq!(indices.get(1), Some(&0));
        assert_eq!(indices.get(2), Some(&0xff0));
        assert_eq!(indices.get(3), Some(&0x00f));
        Ok(())
    }

    #[test]
    fn digest_with_wrong_length_is_rejected() {
        assert!(ForsMessage::<Shake128sSimple>::new(&[0; 20]).is_none());
    }
}
