use crate::grandpa_precommit::GrandpaPrecommit;
use crate::public_key::PublicKey;
use crate::signature::Signature;
use alloc::vec::Vec;
use core::fmt;
use leanvm_keccak256::Hasher;

/// The GRANDPA authorities of one set, in authority order, each with weight 1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthoritySet {
    public_keys: Vec<PublicKey>,
}

/// The bytes of a header that hold its parent's hash: its first 32, as Avail's SCALE encoding starts.
pub const PARENT_HASH_BYTE_LENGTH: usize = 32;

/// One authority's signed precommit: for the justification's target or one of its descendants, at the
/// justification's round and set id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    authority_index: u32,
    target_hash: [u8; 32],
    target_number: u32,
    signature: Signature,
}

/// A GRANDPA justification: votes by authorities of one set, in strictly increasing authority index, for the commit's
/// target or its descendants, with the headers that link each descendant back to the target.
///
/// A header's hash is Keccak-256 of its bytes, not Avail's Blake2b: this assumes an Avail that hashes headers with
/// Keccak-256, which leanVM proves natively.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrandpaJustification {
    precommit: GrandpaPrecommit,
    votes: Vec<Vote>,
    ancestry: Vec<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JustificationError {
    NotEnoughSigners { signer_count: usize, authority_count: usize },
    SignersNotIncreasing { position: usize },
    UnknownAuthority { authority_index: u32 },
    InvalidSignature { authority_index: u32 },
    HeaderTooShort { position: usize },
    NotDescendant { authority_index: u32 },
}

/// A header's hash: Keccak-256 of its bytes.
#[must_use]
pub fn header_hash(header: &[u8]) -> [u8; 32] {
    leanvm_keccak256::hash(header)
}

/// A header's parent hash, its first [`PARENT_HASH_BYTE_LENGTH`] bytes, or `None` if it is shorter.
#[must_use]
pub fn parent_hash(header: &[u8]) -> Option<[u8; 32]> {
    header.first_chunk::<PARENT_HASH_BYTE_LENGTH>().copied()
}

impl Vote {
    #[must_use]
    pub fn new(authority_index: u32, target_hash: [u8; 32], target_number: u32, signature: Signature) -> Self {
        Self {
            authority_index,
            target_hash,
            target_number,
            signature,
        }
    }

    #[must_use]
    pub fn authority_index(&self) -> u32 {
        self.authority_index
    }

    #[must_use]
    pub fn target_hash(&self) -> [u8; 32] {
        self.target_hash
    }

    #[must_use]
    pub fn target_number(&self) -> u32 {
        self.target_number
    }

    #[must_use]
    pub fn signature(&self) -> &Signature {
        &self.signature
    }

    /// The precommit this vote signs: its own target, at the round and set id of `commit`.
    #[must_use]
    pub fn precommit(&self, commit: &GrandpaPrecommit) -> GrandpaPrecommit {
        GrandpaPrecommit::new(self.target_hash, self.target_number, commit.round(), commit.set_id())
    }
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
        let mut hasher = Hasher::new();
        for public_key in &self.public_keys {
            hasher.update(&public_key.to_bytes());
        }
        hasher.finalize()
    }
}

impl GrandpaJustification {
    /// A justification whose signers all voted for `precommit` itself, with no ancestry.
    #[must_use]
    pub fn new(precommit: GrandpaPrecommit, signers: Vec<(u32, Signature)>) -> Self {
        let votes = signers
            .into_iter()
            .map(|(authority_index, signature)| Vote::new(authority_index, precommit.target_hash(), precommit.target_number(), signature))
            .collect();
        Self::with_ancestry(precommit, votes, Vec::new())
    }

    /// A justification of `votes` for `precommit`'s target or its descendants, linked to it by the `ancestry` headers.
    #[must_use]
    pub fn with_ancestry(precommit: GrandpaPrecommit, votes: Vec<Vote>, ancestry: Vec<Vec<u8>>) -> Self {
        Self { precommit, votes, ancestry }
    }

    #[must_use]
    pub fn precommit(&self) -> &GrandpaPrecommit {
        &self.precommit
    }

    #[must_use]
    pub fn votes(&self) -> &[Vote] {
        &self.votes
    }

    #[must_use]
    pub fn ancestry(&self) -> &[Vec<u8>] {
        &self.ancestry
    }

    /// The positions in the ancestry of the headers from `target_hash` down to the commit's target, each the parent of
    /// the one before: empty for the target itself, and `None` if the ancestry does not link `target_hash` to it.
    #[must_use]
    pub fn ancestry_path(&self, target_hash: &[u8; 32]) -> Option<Vec<usize>> {
        let hashes: Vec<[u8; 32]> = self.ancestry.iter().map(|header| header_hash(header)).collect();
        let mut current = *target_hash;
        let mut path = Vec::new();
        while current != self.precommit.target_hash() {
            // A path that revisits a header is a hash cycle: no path is longer than the ancestry.
            if path.len() >= self.ancestry.len() {
                return None;
            }
            let position = hashes.iter().position(|hash| *hash == current)?;
            current = self.ancestry.get(position).and_then(|header| parent_hash(header))?;
            path.push(position);
        }
        Some(path)
    }

    /// Checks the signer count, then the order of the signers, then each header's length, then for each vote that the
    /// signer is an authority, that its target is the commit's or a descendant, and its signature.
    pub fn verify(&self, authorities: &AuthoritySet) -> Result<(), JustificationError> {
        if !is_supermajority(self.votes.len(), authorities.len()) {
            return Err(JustificationError::NotEnoughSigners {
                signer_count: self.votes.len(),
                authority_count: authorities.len(),
            });
        }
        if let Some(position) = self
            .votes
            .windows(2)
            .position(|pair| matches!(pair, [previous, next] if next.authority_index <= previous.authority_index))
        {
            return Err(JustificationError::SignersNotIncreasing {
                position: position.saturating_add(1),
            });
        }
        if let Some(position) = self.ancestry.iter().position(|header| parent_hash(header).is_none()) {
            return Err(JustificationError::HeaderTooShort { position });
        }
        for vote in &self.votes {
            let authority_index = vote.authority_index;
            let public_key = usize::try_from(authority_index)
                .ok()
                .and_then(|index| authorities.public_key(index))
                .ok_or(JustificationError::UnknownAuthority { authority_index })?;
            if self.ancestry_path(&vote.target_hash).is_none() {
                return Err(JustificationError::NotDescendant { authority_index });
            }
            if !public_key.verify(&vote.precommit(&self.precommit).message(), &vote.signature) {
                return Err(JustificationError::InvalidSignature { authority_index });
            }
        }
        Ok(())
    }

    /// Keccak-256 of the authority set's root and the precommit's localized payload: the statement a proof attests.
    #[must_use]
    pub fn statement_digest(&self, authorities: &AuthoritySet) -> [u8; 32] {
        Hasher::new().update(&authorities.root()).update(&self.precommit.localized_payload()).finalize()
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
            Self::HeaderTooShort { position } => {
                write!(formatter, "ancestry header {position} is shorter than the parent hash it starts with")
            }
            Self::NotDescendant { authority_index } => write!(
                formatter,
                "authority {authority_index} voted for a block the ancestry does not link to the target"
            ),
        }
    }
}

impl core::error::Error for JustificationError {}

#[cfg(all(test, feature = "signing"))]
mod tests {
    use super::{AuthoritySet, GrandpaJustification, JustificationError, Vote, header_hash, is_supermajority};
    use crate::{GrandpaPrecommit, KEY_SEED_BYTE_LENGTH, KeySeed, LeafIndex, Signature, SigningKey};
    use sha3::{Digest, Keccak256};
    use std::boxed::Box;
    use std::error::Error;
    use std::vec;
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

    /// A header whose parent is `parent`: the parent hash first, as Avail's SCALE encoding starts, then `filler`.
    fn header(parent: [u8; 32], filler: u8, length: usize) -> Vec<u8> {
        parent.into_iter().chain(core::iter::repeat(filler)).take(length).collect()
    }

    fn vote(keys: &[SigningKey], authority_index: u32, target_hash: [u8; 32], target_number: u32) -> Result<Vote, Box<dyn Error>> {
        let precommit = GrandpaPrecommit::new(target_hash, target_number, precommit().round(), precommit().set_id());
        let key = keys.get(usize::try_from(authority_index)?).ok_or("no key at authority index")?;
        Ok(Vote::new(
            authority_index,
            target_hash,
            target_number,
            key.sign(&precommit.message(), SIGNING_LEAF_INDEX)?,
        ))
    }

    /// The target, its child and its grandchild: two headers, the child's 40 bytes and the grandchild's 300.
    fn two_descendants() -> (Vec<Vec<u8>>, [u8; 32], [u8; 32]) {
        let child = header(precommit().target_hash(), 0xc1, 40);
        let child_hash = header_hash(&child);
        let grandchild = header(child_hash, 0xc2, 300);
        let grandchild_hash = header_hash(&grandchild);
        (vec![grandchild, child], child_hash, grandchild_hash)
    }

    #[test]
    fn votes_for_descendants_with_their_ancestry_verify() -> Result<(), Box<dyn Error>> {
        let (authorities, keys) = authorities_and_keys(4)?;
        let (ancestry, child_hash, grandchild_hash) = two_descendants();
        let target = precommit();
        let votes = vec![
            vote(&keys, 0, target.target_hash(), target.target_number())?,
            vote(&keys, 1, child_hash, target.target_number() + 1)?,
            vote(&keys, 3, grandchild_hash, target.target_number() + 2)?,
        ];
        let justification = GrandpaJustification::with_ancestry(target, votes, ancestry);
        assert_eq!(justification.verify(&authorities), Ok(()));
        assert_eq!(justification.ancestry_path(&grandchild_hash), Some(vec![0, 1]));
        assert_eq!(justification.ancestry_path(&child_hash), Some(vec![1]));
        assert_eq!(justification.ancestry_path(&target.target_hash()), Some(vec![]));
        Ok(())
    }

    #[test]
    fn vote_for_a_block_off_the_ancestry_is_refused() -> Result<(), Box<dyn Error>> {
        let (authorities, keys) = authorities_and_keys(4)?;
        let (ancestry, child_hash, _) = two_descendants();
        let target = precommit();
        let votes = vec![
            vote(&keys, 0, target.target_hash(), target.target_number())?,
            vote(&keys, 1, child_hash, target.target_number() + 1)?,
            vote(&keys, 3, [0x99; 32], target.target_number() + 1)?,
        ];
        assert_eq!(
            GrandpaJustification::with_ancestry(target, votes, ancestry).verify(&authorities),
            Err(JustificationError::NotDescendant { authority_index: 3 })
        );
        Ok(())
    }

    #[test]
    fn vote_for_a_descendant_without_its_headers_is_refused() -> Result<(), Box<dyn Error>> {
        let (authorities, keys) = authorities_and_keys(4)?;
        let (_, child_hash, _) = two_descendants();
        let target = precommit();
        let votes = vec![
            vote(&keys, 0, target.target_hash(), target.target_number())?,
            vote(&keys, 1, target.target_hash(), target.target_number())?,
            vote(&keys, 2, child_hash, target.target_number() + 1)?,
        ];
        assert_eq!(
            GrandpaJustification::with_ancestry(target, votes, Vec::new()).verify(&authorities),
            Err(JustificationError::NotDescendant { authority_index: 2 })
        );
        Ok(())
    }

    #[test]
    fn header_shorter_than_its_parent_hash_is_refused() -> Result<(), Box<dyn Error>> {
        let (authorities, keys) = authorities_and_keys(4)?;
        let ancestry = vec![header(precommit().target_hash(), 0, 40), vec![0; 31]];
        assert_eq!(
            GrandpaJustification::with_ancestry(precommit(), signers_as_votes(&keys, &[0, 1, 3])?, ancestry).verify(&authorities),
            Err(JustificationError::HeaderTooShort { position: 1 })
        );
        Ok(())
    }

    #[test]
    fn header_hash_is_keccak_256() {
        let bytes = header([7; 32], 1, 100);
        let expected: [u8; 32] = Keccak256::digest(&bytes).into();
        assert_eq!(header_hash(&bytes), expected);
    }

    fn signers_as_votes(keys: &[SigningKey], authority_indices: &[u32]) -> Result<Vec<Vote>, Box<dyn Error>> {
        let target = precommit();
        authority_indices
            .iter()
            .map(|&authority_index| vote(keys, authority_index, target.target_hash(), target.target_number()))
            .collect()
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
