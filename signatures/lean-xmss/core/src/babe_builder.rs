//! Valid BABE header ranges, for tests and benchmarks: authority keys, and the headers they author slot by slot.

use crate::LeafIndex;
use crate::avail_header::{AvailHeader, BABE_ENGINE_ID, DigestItem};
use crate::babe::{BabeAuthority, BabeEpoch, BabeHeaderRange, BabePreDigest, SlotClaim, primary_score, secondary_author};
use crate::signing_key::{KeySeed, SigningKey, SigningKeyError};
use alloc::vec::Vec;
use core::fmt;
use core::ops::{Range, RangeInclusive};
use leanvm_lean_vrf::VrfKey;

/// One authority's secret keys: its leanXMSS key, which seals, and its `lean_vrf` key.
pub struct BabeAuthorityKeys {
    signing_key: SigningKey,
    vrf_key: VrfKey,
}

#[derive(Debug)]
pub enum BabeBuildError {
    SigningKey(SigningKeyError),
    VrfKey,
    NoAuthor { slot: u64 },
    LeafIndicesExhausted { authority_index: u32 },
}

impl BabeAuthorityKeys {
    /// Keys from `seed`: a leanXMSS key over `leaf_indices` and a `lean_vrf` key over `slots`.
    pub fn generate(seed: &KeySeed, leaf_indices: RangeInclusive<LeafIndex>, slots: Range<u32>) -> Result<Self, BabeBuildError> {
        let signing_key = SigningKey::pruned(seed, leaf_indices).map_err(BabeBuildError::SigningKey)?;
        let vrf_key = VrfKey::pruned(*seed, slots).ok_or(BabeBuildError::VrfKey)?;
        Ok(Self { signing_key, vrf_key })
    }

    /// The key's VRF proof of `slot`.
    #[must_use]
    pub fn vrf_proof(&self, slot: u32) -> Option<crate::babe::VrfProof> {
        self.vrf_key.proof(slot)
    }

    #[must_use]
    pub fn authority(&self) -> BabeAuthority {
        BabeAuthority::new(self.signing_key.public_key(), self.vrf_key.root())
    }
}

/// The header of `slot`: the slot's primary author if one has a score below the threshold (the lowest authority
/// index of those), else its secondary author, sealing the header with its next unused leaf index.
fn author_slot(
    epoch: &BabeEpoch,
    keys: &[BabeAuthorityKeys],
    next_leaf: &mut [LeafIndex],
    template: &AvailHeader,
    slot: u64,
) -> Result<AvailHeader, BabeBuildError> {
    let vrf_slot = u32::try_from(slot).map_err(|_| BabeBuildError::VrfKey)?;
    let primary = keys.iter().enumerate().find_map(|(index, key)| {
        let proof = key.vrf_key.proof(vrf_slot)?;
        let [secret, ..] = proof;
        (primary_score(&secret, &epoch.randomness(), slot, epoch.epoch_index()) < epoch.primary_threshold()).then_some((index, proof, SlotClaim::Primary))
    });
    let (index, proof, claim) = if let Some(found) = primary {
        found
    } else {
        let authority_count = u32::try_from(keys.len()).map_err(|_| BabeBuildError::NoAuthor { slot })?;
        let author = secondary_author(&epoch.randomness(), slot, authority_count).ok_or(BabeBuildError::NoAuthor { slot })?;
        let index = usize::try_from(author).map_err(|_| BabeBuildError::NoAuthor { slot })?;
        let proof = keys.get(index).and_then(|key| key.vrf_key.proof(vrf_slot)).ok_or(BabeBuildError::VrfKey)?;
        (index, proof, SlotClaim::SecondaryVrf)
    };
    let authority_index = u32::try_from(index).map_err(|_| BabeBuildError::NoAuthor { slot })?;
    let key = keys.get(index).ok_or(BabeBuildError::NoAuthor { slot })?;
    let leaf = next_leaf.get_mut(index).ok_or(BabeBuildError::NoAuthor { slot })?;
    let pre_digest = BabePreDigest::new(claim, authority_index, slot, proof);
    let mut digest = template.digest().to_vec();
    digest.push(DigestItem::PreRuntime(BABE_ENGINE_ID, pre_digest.encode()));
    let unsealed = AvailHeader::new(
        template.parent_hash(),
        template.number(),
        [0x5a; 32],
        [0xe7; 32],
        digest.clone(),
        template.extension().to_vec(),
    );
    if !key.signing_key.leaf_indices().contains(leaf) {
        return Err(BabeBuildError::LeafIndicesExhausted { authority_index });
    }
    let signature = key.signing_key.sign(&unsealed.hash(), *leaf).map_err(BabeBuildError::SigningKey)?;
    *leaf = leaf.saturating_add(1);
    digest.push(DigestItem::Seal(BABE_ENGINE_ID, signature.to_bytes().to_vec()));
    Ok(AvailHeader::new(
        template.parent_hash(),
        template.number(),
        [0x5a; 32],
        [0xe7; 32],
        digest,
        template.extension().to_vec(),
    ))
}

/// A valid range: one header for each of `slots`, the first a child of `first_parent_hash` at `first_number`, each
/// with `leading_items` before its pre-digest and `extension` as its header extension.
pub fn build_range(
    epoch: &BabeEpoch,
    keys: &[BabeAuthorityKeys],
    first_parent_hash: [u8; 32],
    first_number: u32,
    slots: &[u64],
    leading_items: &[DigestItem],
    extension: &[u8],
) -> Result<BabeHeaderRange, BabeBuildError> {
    let mut next_leaf: Vec<LeafIndex> = keys.iter().map(|key| *key.signing_key.leaf_indices().start()).collect();
    let mut headers: Vec<AvailHeader> = Vec::with_capacity(slots.len());
    let mut parent_hash = first_parent_hash;
    for (number, &slot) in (first_number..).zip(slots) {
        let template = AvailHeader::new(parent_hash, number, [0; 32], [0; 32], leading_items.to_vec(), extension.to_vec());
        let header = author_slot(epoch, keys, &mut next_leaf, &template, slot)?;
        parent_hash = header.hash();
        headers.push(header);
    }
    Ok(BabeHeaderRange::new(first_parent_hash, headers))
}

/// Re-seals `header` after `edit` changes it, with `keys`' leaf index `leaf`: a header a test changes stays sealed.
pub fn reseal(header: &AvailHeader, keys: &BabeAuthorityKeys, leaf: LeafIndex, edit: impl FnOnce(&mut Vec<DigestItem>)) -> Result<AvailHeader, BabeBuildError> {
    let mut digest = header.digest().to_vec();
    digest.pop();
    edit(&mut digest);
    let unsealed = AvailHeader::new(
        header.parent_hash(),
        header.number(),
        [0x5a; 32],
        [0xe7; 32],
        digest.clone(),
        header.extension().to_vec(),
    );
    let signature = keys.signing_key.sign(&unsealed.hash(), leaf).map_err(BabeBuildError::SigningKey)?;
    digest.push(DigestItem::Seal(BABE_ENGINE_ID, signature.to_bytes().to_vec()));
    Ok(AvailHeader::new(
        header.parent_hash(),
        header.number(),
        [0x5a; 32],
        [0xe7; 32],
        digest,
        header.extension().to_vec(),
    ))
}

impl fmt::Display for BabeBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SigningKey(source) => write!(formatter, "leanXMSS key: {source}"),
            Self::VrfKey => formatter.write_str("no VRF key or proof for the slot"),
            Self::NoAuthor { slot } => write!(formatter, "slot {slot} has no author"),
            Self::LeafIndicesExhausted { authority_index } => write!(formatter, "authority {authority_index} has no unused leaf index left"),
        }
    }
}

impl core::error::Error for BabeBuildError {}
