use crate::address::{HypertreeAddress, KeypairIndex, NodeIndex};
use crate::authentication_path::AuthenticationPath;
use crate::keccak::KeccakPermutation;
use crate::parameter_set::ParameterSet;
use crate::tweakable_hash::TweakableHasher;
use crate::wots::{WotsMessage, WotsSignature};

pub(crate) struct XmssSignature<'signature, Parameters> {
    wots_signature: WotsSignature<'signature, Parameters>,
    authentication_path: AuthenticationPath<'signature, Parameters>,
}

impl<'signature, Parameters: ParameterSet> XmssSignature<'signature, Parameters> {
    pub(crate) fn new(encoded: &'signature [u8]) -> Option<Self> {
        let (wots_bytes, authentication_bytes) = encoded.split_at_checked(Parameters::WOTS_CHAIN_COUNT * Parameters::NODE_BYTE_LENGTH)?;
        Some(Self {
            wots_signature: WotsSignature::new(wots_bytes)?,
            authentication_path: AuthenticationPath::new(authentication_bytes, Parameters::XMSS_TREE_HEIGHT)?,
        })
    }

    pub(crate) fn root<Permutation: KeccakPermutation>(
        &self,
        message: &Parameters::Node,
        leaf_index: KeypairIndex,
        address: HypertreeAddress,
        hasher: &TweakableHasher<Parameters, Permutation>,
    ) -> Parameters::Node {
        let leaf = self
            .wots_signature
            .public_key(&WotsMessage::new(message), address.wots_hash(leaf_index), hasher);
        self.authentication_path
            .root(leaf, NodeIndex::new(leaf_index.value()), address.tree_node(), hasher)
    }
}
