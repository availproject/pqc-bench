use crate::keccak::KeccakPermutation;
use crate::message_digest::MessageDigest;
use crate::parameter_set::ParameterSet;
use crate::public_key::PublicKey;
use crate::signature::Signature;
use crate::tweakable_hash::TweakableHasher;

impl<Parameters: ParameterSet> PublicKey<Parameters> {
    #[must_use]
    pub fn verify<Permutation: KeccakPermutation>(&self, message: &[u8], signature: &Signature<'_, Parameters>, permutation: Permutation) -> bool {
        let () = Parameters::PARAMETERS_ARE_CONSISTENT;
        self.recover_root(message, signature, permutation).as_ref() == Some(self.root())
    }

    fn recover_root<Permutation: KeccakPermutation>(
        &self,
        message: &[u8],
        signature: &Signature<'_, Parameters>,
        permutation: Permutation,
    ) -> Option<Parameters::Node> {
        let digest = MessageDigest::<Parameters>::new(signature.randomizer(), self, message, permutation);
        let tree = digest.tree()?;
        let leaf = digest.leaf()?;
        let hasher = TweakableHasher::new(self, permutation);
        let fors_public_key = signature.fors().public_key(&digest.fors_message()?, tree, leaf, &hasher)?;
        signature.hypertree().root(fors_public_key, tree, leaf, &hasher)
    }
}
