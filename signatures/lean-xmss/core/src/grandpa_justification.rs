use crate::grandpa_precommit::GrandpaPrecommit;
use crate::public_key::PublicKey;
use crate::signature::Signature;
use alloc::vec::Vec;
use core::fmt;
use sha3::{Digest, Keccak256};

/// The GRANDPA authorities of one set, in authority order, each with weight 1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthoritySet {
    public_keys: Vec<PublicKey>,
}

/// Precommits of one target, round and set id by authorities of one set, in strictly increasing authority index.
///
/// Only precommits for the target itself count: votes for its descendants are not accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrandpaJustification {
    precommit: GrandpaPrecommit,
    signers: Vec<(u32, Signature)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JustificationError {
    NotEnoughSigners { signer_count: usize, authority_count: usize },
    SignersNotIncreasing { position: usize },
    UnknownAuthority { authority_index: u32 },
    InvalidSignature { authority_index: u32 },
}

/// Whether `signer_count` of `authority_count` equally weighted authorities is more than two thirds of them.
#[must_use]
pub fn is_supermajority(signer_count: usize, authority_count: usize) -> bool {
    signer_count <= authority_count && signer_count.saturating_mul(3) > authority_count.saturating_mul(2)
}

impl AuthoritySet {
    #[must_use]
    pub fn new(public_keys: Vec<PublicKey>) -> Self {
        Self { public_keys }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.public_keys.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.public_keys.is_empty()
    }

    #[must_use]
    pub fn public_keys(&self) -> &[PublicKey] {
        &self.public_keys
    }

    #[must_use]
    pub fn public_key(&self, authority_index: usize) -> Option<&PublicKey> {
        self.public_keys.get(authority_index)
    }

    /// Keccak-256 of the authorities' public keys, concatenated in authority order.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        self.public_keys
            .iter()
            .fold(Keccak256::new(), |hasher, public_key| hasher.chain_update(public_key.to_bytes()))
            .finalize()
            .into()
    }
}

impl GrandpaJustification {
    #[must_use]
    pub fn new(precommit: GrandpaPrecommit, signers: Vec<(u32, Signature)>) -> Self {
        Self { precommit, signers }
    }

    #[must_use]
    pub fn precommit(&self) -> &GrandpaPrecommit {
        &self.precommit
    }

    #[must_use]
    pub fn signers(&self) -> &[(u32, Signature)] {
        &self.signers
    }

    /// Checks the signer count, then the order of the signers, then that each is an authority, then each signature.
    pub fn verify(&self, authorities: &AuthoritySet) -> Result<(), JustificationError> {
        if !is_supermajority(self.signers.len(), authorities.len()) {
            return Err(JustificationError::NotEnoughSigners {
                signer_count: self.signers.len(),
                authority_count: authorities.len(),
            });
        }
        if let Some(position) = self
            .signers
            .windows(2)
            .position(|pair| matches!(pair, [(previous, _), (next, _)] if next <= previous))
        {
            return Err(JustificationError::SignersNotIncreasing {
                position: position.saturating_add(1),
            });
        }
        let message = self.precommit.message();
        for (authority_index, signature) in &self.signers {
            let public_key =
                usize::try_from(*authority_index)
                    .ok()
                    .and_then(|index| authorities.public_key(index))
                    .ok_or(JustificationError::UnknownAuthority {
                        authority_index: *authority_index,
                    })?;
            if !public_key.verify(&message, signature) {
                return Err(JustificationError::InvalidSignature {
                    authority_index: *authority_index,
                });
            }
        }
        Ok(())
    }

    /// Keccak-256 of the authority set's root and the precommit's localized payload: the statement a proof attests.
    #[must_use]
    pub fn statement_digest(&self, authorities: &AuthoritySet) -> [u8; 32] {
        Keccak256::new()
            .chain_update(authorities.root())
            .chain_update(self.precommit.localized_payload())
            .finalize()
            .into()
    }
}

impl fmt::Display for JustificationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotEnoughSigners { signer_count, authority_count } => write!(
                formatter,
                "{signer_count} signers of {authority_count} authorities are not more than two thirds"
            ),
            Self::SignersNotIncreasing { position } => {
                write!(formatter, "signer {position} does not have a higher authority index than the signer before it")
            }
            Self::UnknownAuthority { authority_index } => {
                write!(formatter, "authority index {authority_index} is outside the authority set")
            }
            Self::InvalidSignature { authority_index } => {
                write!(formatter, "the signature of authority {authority_index} does not verify on the precommit")
            }
        }
    }
}

impl core::error::Error for JustificationError {}

#[cfg(all(test, feature = "signing"))]
mod tests {
    use super::{AuthoritySet, GrandpaJustification, JustificationError, is_supermajority};
    use crate::{GrandpaPrecommit, KEY_SEED_BYTE_LENGTH, KeySeed, LeafIndex, Signature, SigningKey};
    use sha3::{Digest, Keccak256};
    use std::boxed::Box;
    use std::error::Error;
    use std::vec::Vec;

    const SIGNING_LEAF_INDEX: LeafIndex = 0;

    fn seed(authority_index: usize) -> Result<KeySeed, Box<dyn Error>> {
        let mut seed = [0; KEY_SEED_BYTE_LENGTH];
        for (slot, byte) in seed.iter_mut().zip(u64::try_from(authority_index)?.to_le_bytes()) {
            *slot = byte;
        }
        Ok(seed)
    }

    fn authorities_and_keys(authority_count: usize) -> Result<(AuthoritySet, Vec<SigningKey>), Box<dyn Error>> {
        let keys = (0..authority_count)
            .map(|authority_index| Ok(SigningKey::pruned(&seed(authority_index)?, SIGNING_LEAF_INDEX..=SIGNING_LEAF_INDEX)?))
            .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
        let authorities = AuthoritySet::new(keys.iter().map(SigningKey::public_key).collect());
        Ok((authorities, keys))
    }

    fn precommit() -> GrandpaPrecommit {
        GrandpaPrecommit::new([0x6f; 32], 1_500_000, 1_000, 1_500)
    }

    fn signers(keys: &[SigningKey], precommit: &GrandpaPrecommit, authority_indices: &[u32]) -> Result<Vec<(u32, Signature)>, Box<dyn Error>> {
        authority_indices
            .iter()
            .map(|&authority_index| {
                let key = keys.get(usize::try_from(authority_index)?).ok_or("no key at authority index")?;
                Ok((authority_index, key.sign(&precommit.message(), SIGNING_LEAF_INDEX)?))
            })
            .collect()
    }

    fn justification_of(keys: &[SigningKey], authority_indices: &[u32]) -> Result<GrandpaJustification, Box<dyn Error>> {
        Ok(GrandpaJustification::new(precommit(), signers(keys, &precommit(), authority_indices)?))
    }

    #[test]
    fn valid_justification_of_three_of_four_verifies() -> Result<(), Box<dyn Error>> {
        let (authorities, keys) = authorities_and_keys(4)?;
        assert_eq!(justification_of(&keys, &[0, 1, 3])?.verify(&authorities), Ok(()));
        Ok(())
    }

    #[test]
    fn two_of_four_is_not_a_supermajority() -> Result<(), Box<dyn Error>> {
        let (authorities, keys) = authorities_and_keys(4)?;
        assert_eq!(
            justification_of(&keys, &[0, 1])?.verify(&authorities),
            Err(JustificationError::NotEnoughSigners {
                signer_count: 2,
                authority_count: 4
            })
        );
        Ok(())
    }

    #[test]
    fn repeated_signer_is_refused() -> Result<(), Box<dyn Error>> {
        let (authorities, keys) = authorities_and_keys(4)?;
        assert_eq!(
            justification_of(&keys, &[0, 1, 1])?.verify(&authorities),
            Err(JustificationError::SignersNotIncreasing { position: 2 })
        );
        Ok(())
    }

    #[test]
    fn out_of_order_signers_are_refused() -> Result<(), Box<dyn Error>> {
        let (authorities, keys) = authorities_and_keys(4)?;
        assert_eq!(
            justification_of(&keys, &[1, 0, 3])?.verify(&authorities),
            Err(JustificationError::SignersNotIncreasing { position: 1 })
        );
        Ok(())
    }

    #[test]
    fn signer_outside_the_set_is_refused() -> Result<(), Box<dyn Error>> {
        let (_, keys) = authorities_and_keys(5)?;
        let (authorities, _) = authorities_and_keys(4)?;
        assert_eq!(
            justification_of(&keys, &[0, 1, 4])?.verify(&authorities),
            Err(JustificationError::UnknownAuthority { authority_index: 4 })
        );
        Ok(())
    }

    #[test]
    fn signature_over_another_round_is_refused() -> Result<(), Box<dyn Error>> {
        let (authorities, keys) = authorities_and_keys(4)?;
        let next_round = GrandpaPrecommit::new([0x6f; 32], 1_500_000, 1_001, 1_500);
        let mut signers = signers(&keys, &precommit(), &[0, 1])?;
        signers.extend(self::signers(&keys, &next_round, &[3])?);
        assert_eq!(
            GrandpaJustification::new(precommit(), signers).verify(&authorities),
            Err(JustificationError::InvalidSignature { authority_index: 3 })
        );
        Ok(())
    }

    #[test]
    fn statement_digest_binds_the_set_and_the_precommit() -> Result<(), Box<dyn Error>> {
        let (authorities, keys) = authorities_and_keys(4)?;
        let justification = justification_of(&keys, &[0, 1, 3])?;
        let digest = justification.statement_digest(&authorities);

        let mut hashed = Vec::new();
        for key in &keys {
            hashed.extend(key.public_key().to_bytes());
        }
        let root: [u8; 32] = Keccak256::digest(&hashed).into();
        assert_eq!(authorities.root(), root);
        let expected: [u8; 32] = Keccak256::new()
            .chain_update(root)
            .chain_update(precommit().localized_payload())
            .finalize()
            .into();
        assert_eq!(digest, expected);

        let (other_authorities, _) = authorities_and_keys(5)?;
        let mut other_keys: Vec<_> = other_authorities.public_keys().to_vec();
        other_keys.swap_remove(2);
        let changed_set = AuthoritySet::new(other_keys);
        assert_ne!(justification.statement_digest(&changed_set), digest);

        let other_set_id = GrandpaJustification::new(GrandpaPrecommit::new([0x6f; 32], 1_500_000, 1_000, 1_501), Vec::new());
        assert_ne!(other_set_id.statement_digest(&authorities), digest);
        Ok(())
    }

    #[test]
    fn supermajority_boundaries() {
        for (signer_count, authority_count) in [(3, 4), (1, 1), (67, 100), (401, 600), (801, 1200)] {
            assert!(is_supermajority(signer_count, authority_count), "{signer_count} of {authority_count}");
        }
        for (signer_count, authority_count) in [(2, 3), (5, 4), (66, 100), (400, 600), (800, 1200), (0, 0)] {
            assert!(!is_supermajority(signer_count, authority_count), "{signer_count} of {authority_count}");
        }
    }
}
