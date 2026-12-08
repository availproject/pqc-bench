use crate::address::{HypertreeAddress, KeypairIndex, LayerIndex, TreeIndex};
use crate::keccak::KeccakPermutation;
use crate::parameter_set::ParameterSet;
use crate::tweakable_hash::TweakableHasher;
use crate::xmss::XmssSignature;
use core::marker::PhantomData;

pub(crate) struct HypertreeSignature<'signature, Parameters> {
    layer_signatures: &'signature [u8],
    parameters: PhantomData<Parameters>,
}

impl<'signature, Parameters: ParameterSet> HypertreeSignature<'signature, Parameters> {
    pub(crate) fn new(layer_signatures: &'signature [u8]) -> Option<Self> {
        (layer_signatures.len() == Parameters::HYPERTREE_SIGNATURE_BYTE_LENGTH).then_some(Self {
            layer_signatures,
            parameters: PhantomData,
        })
    }

    pub(crate) fn root<Permutation: KeccakPermutation>(
        &self,
        message: Parameters::Node,
        bottom_tree: TreeIndex,
        bottom_leaf: KeypairIndex,
        hasher: &TweakableHasher<Parameters, Permutation>,
    ) -> Option<Parameters::Node> {
        let mut node = message;
        let mut tree = bottom_tree;
        let mut leaf = bottom_leaf;
        for (layer_signature_bytes, layer) in self.layer_signatures.chunks_exact(Parameters::XMSS_SIGNATURE_BYTE_LENGTH).zip(0u32..) {
            let layer_signature = XmssSignature::<Parameters>::new(layer_signature_bytes)?;
            node = layer_signature.root(&node, leaf, HypertreeAddress::new(LayerIndex::new(layer), tree), hasher);
            (tree, leaf) = tree.split_into_parent_and_leaf::<Parameters>();
        }
        Some(node)
    }
}
