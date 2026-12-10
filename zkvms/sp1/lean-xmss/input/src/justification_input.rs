use crate::input_error::InputError;
use alloc::vec::Vec;
use lean_xmss::{AuthoritySet, GrandpaJustification, GrandpaPrecommit, PublicKey, Signature, Vote};
use parity_scale_codec::{DecodeAll, Encode};

/// Target hash, target number, round and set id.
type PrecommitTuple = ([u8; 32], u32, u64, u64);
/// Authority index, target hash, target number and signature.
type VoteTuple = (u32, [u8; 32], u32, Vec<u8>);
/// The authorities' public keys, the precommit, the votes and the ancestry headers.
type JustificationTuple = (Vec<Vec<u8>>, PrecommitTuple, Vec<VoteTuple>, Vec<Vec<u8>>);

/// A GRANDPA justification and the authority set it is checked against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JustificationInput {
    authorities: AuthoritySet,
    justification: GrandpaJustification,
}

impl JustificationInput {
    #[must_use]
    pub fn new(authorities: AuthoritySet, justification: GrandpaJustification) -> Self {
        Self { authorities, justification }
    }

    #[must_use]
    pub fn authorities(&self) -> &AuthoritySet {
        &self.authorities
    }

    #[must_use]
    pub fn justification(&self) -> &GrandpaJustification {
        &self.justification
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let precommit = self.justification.precommit();
        let tuple: JustificationTuple = (
            self.authorities.public_keys().iter().map(|key| key.to_bytes().to_vec()).collect(),
            (precommit.target_hash(), precommit.target_number(), precommit.round(), precommit.set_id()),
            self.justification
                .votes()
                .iter()
                .map(|vote| {
                    (
                        vote.authority_index(),
                        vote.target_hash(),
                        vote.target_number(),
                        vote.signature().to_bytes().to_vec(),
                    )
                })
                .collect(),
            self.justification.ancestry().to_vec(),
        );
        tuple.encode()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InputError> {
        let (public_keys, precommit, votes, ancestry) = JustificationTuple::decode_all(&mut &*bytes).map_err(|_| InputError::Encoding)?;
        let public_keys = public_keys
            .iter()
            .map(|key| PublicKey::from_bytes(key).map_err(|_| InputError::PublicKey))
            .collect::<Result<Vec<_>, _>>()?;
        let (target_hash, target_number, round, set_id) = precommit;
        let votes = votes
            .into_iter()
            .map(|(authority_index, vote_hash, vote_number, signature)| {
                let signature = Signature::from_bytes(&signature).map_err(|_| InputError::Signature)?;
                Ok(Vote::new(authority_index, vote_hash, vote_number, signature))
            })
            .collect::<Result<Vec<_>, InputError>>()?;
        Ok(Self::new(
            AuthoritySet::new(public_keys),
            GrandpaJustification::with_ancestry(GrandpaPrecommit::new(target_hash, target_number, round, set_id), votes, ancestry),
        ))
    }

    /// The justification's statement digest if it verifies against the authority set, and `None` if it does not.
    #[must_use]
    pub fn statement_digest(&self) -> Option<[u8; 32]> {
        self.justification
            .verify(&self.authorities)
            .ok()
            .map(|()| self.justification.statement_digest(&self.authorities))
    }
}

#[cfg(test)]
mod tests {
    use super::JustificationInput;
    use crate::input_error::InputError;
    use alloc::vec::Vec;
    use lean_xmss::{AuthoritySet, GrandpaJustification, GrandpaPrecommit, KEY_SEED_BYTE_LENGTH, Signature, SigningKey, SigningKeyError};

    fn input(signer_count: u32) -> Result<JustificationInput, SigningKeyError> {
        let precommit = GrandpaPrecommit::new([0x6f; 32], 1_500_000, 1_000, 1_500);
        let keys = (0_u8..4)
            .map(|index| SigningKey::pruned(&[index; KEY_SEED_BYTE_LENGTH], 0..=0))
            .collect::<Result<Vec<_>, _>>()?;
        let signers = (0..signer_count)
            .zip(&keys)
            .map(|(index, key)| Ok((index, key.sign(&precommit.message(), 0)?)))
            .collect::<Result<Vec<(u32, Signature)>, SigningKeyError>>()?;
        let authorities = AuthoritySet::new(keys.iter().map(SigningKey::public_key).collect());
        Ok(JustificationInput::new(authorities, GrandpaJustification::new(precommit, signers)))
    }

    #[test]
    fn bytes_decode_to_the_same_input_and_statement() -> Result<(), SigningKeyError> {
        let input = input(3)?;
        let decoded = JustificationInput::from_bytes(&input.to_bytes());
        assert_eq!(decoded.as_ref(), Ok(&input));
        let expected = input.justification().statement_digest(input.authorities());
        assert_eq!(decoded.ok().and_then(|decoded| decoded.statement_digest()), Some(expected));
        Ok(())
    }

    #[test]
    fn too_few_signers_give_no_statement() -> Result<(), SigningKeyError> {
        assert_eq!(input(2)?.statement_digest(), None);
        Ok(())
    }

    #[test]
    fn trailing_or_missing_bytes_do_not_decode() -> Result<(), SigningKeyError> {
        let mut bytes = input(3)?.to_bytes();
        bytes.push(0);
        assert_eq!(JustificationInput::from_bytes(&bytes), Err(InputError::Encoding));
        bytes.truncate(bytes.len() - 2);
        assert_eq!(JustificationInput::from_bytes(&bytes), Err(InputError::Encoding));
        assert_eq!(JustificationInput::from_bytes(&[]), Err(InputError::Encoding));
        Ok(())
    }
}
