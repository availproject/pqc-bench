//! BABE block production, as `sc-consensus-babe` checks a header (`check_header`), with post-quantum primitives:
//! a leanXMSS seal in place of sr25519, leanVM's hash-based `lean_vrf` in place of schnorrkel's VRF, and Keccak-256
//! in place of Blake2b.
//!
//! A `lean_vrf` key commits to one secret a slot, revealed with its Merkle path to the key's root. The secret is fixed
//! when the key is made, so a primary slot's score hashes in the epoch's randomness, which is not known then: an
//! author cannot choose a key whose scores win.

use crate::avail_header::{AvailHeader, BABE_ENGINE_ID, DigestItem};
use crate::public_key::PublicKey;
use crate::signature::{SIGNATURE_BYTE_LENGTH, Signature};
use alloc::vec::Vec;
use core::fmt;
use leanvm_keccak256::Hasher;

/// Avail's epoch length: 4 hours of 20-second slots.
pub const EPOCH_DURATION_IN_SLOTS: u64 = 720;
/// The depth of a `lean_vrf` tree: a key has a secret for each of the first `2^31` slots.
pub const VRF_TREE_DEPTH: usize = 31;
/// A `lean_vrf` proof: the slot's secret, then its leaf's 31 siblings.
pub type VrfProof = [[u8; 32]; VRF_TREE_DEPTH + 1];
/// A BABE pre-digest's bytes: its kind, authority index, slot, and VRF proof.
pub const PRE_DIGEST_BYTE_LENGTH: usize = 1 + 4 + 8 + 32 * (VRF_TREE_DEPTH + 1);

const VRF_LEAF_DOMAIN: &[u8] = b"VRF_LEAF";
/// The score's domain, zero-padded to 16 bytes so that the fields after it start on 16-byte boundaries.
const SCORE_DOMAIN: &[u8; 16] = b"BABE_SCORE\0\0\0\0\0\0";

/// How an author claims its slot: `PreDigest`'s variants that Avail allows (`PrimaryAndSecondaryVRFSlots`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotClaim {
    /// A VRF score below the primary threshold.
    Primary,
    /// The slot's secondary author, chosen from the epoch's randomness, with a VRF proof.
    SecondaryVrf,
}

/// A BABE pre-runtime digest: `PreDigest`, with a `lean_vrf` proof in place of the VRF signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BabePreDigest {
    claim: SlotClaim,
    authority_index: u32,
    slot: u64,
    vrf_proof: VrfProof,
}

/// A BABE authority: its leanXMSS key, which seals blocks, and the root of its `lean_vrf` key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BabeAuthority {
    public_key: PublicKey,
    vrf_root: [u8; 32],
}

/// One BABE epoch: its index, first slot, randomness, authorities (each of weight 1, as in Avail), and the primary
/// threshold, `(1 - (1 - c)^(1/n)) · 2^128` as Substrate computes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BabeEpoch {
    epoch_index: u64,
    start_slot: u64,
    randomness: [u8; 32],
    authorities: Vec<BabeAuthority>,
    primary_threshold: u128,
}

/// Consecutive headers: the first's parent hash, then the headers, each the child of the one before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BabeHeaderRange {
    first_parent_hash: [u8; 32],
    headers: Vec<AvailHeader>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BabeError {
    EmptyRange,
    ParentMismatch,
    NumberNotNext,
    NoPreDigest,
    MultiplePreDigests,
    BadPreDigest,
    SecondaryPlainSlot,
    NotSealed,
    UnknownAuthority { authority_index: u32 },
    SlotOutsideEpoch { slot: u64 },
    SlotNotIncreasing { slot: u64 },
    BadSeal,
    BadVrf,
    ScoreAboveThreshold,
    WrongSecondaryAuthor { authority_index: u32 },
}

/// A range's error and the position of the header it is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BabeRangeError {
    pub position: usize,
    pub error: BabeError,
}

impl BabePreDigest {
    #[must_use]
    pub fn new(claim: SlotClaim, authority_index: u32, slot: u64, vrf_proof: VrfProof) -> Self {
        Self {
            claim,
            authority_index,
            slot,
            vrf_proof,
        }
    }

    #[must_use]
    pub fn claim(&self) -> SlotClaim {
        self.claim
    }

    #[must_use]
    pub fn authority_index(&self) -> u32 {
        self.authority_index
    }

    #[must_use]
    pub fn slot(&self) -> u64 {
        self.slot
    }

    #[must_use]
    pub fn vrf_proof(&self) -> &VrfProof {
        &self.vrf_proof
    }

    /// The slot's revealed `lean_vrf` secret.
    #[must_use]
    pub fn vrf_secret(&self) -> [u8; 32] {
        let [secret, ..] = self.vrf_proof;
        secret
    }

    /// `PreDigest`'s SCALE encoding: the variant's index (1 primary, 3 secondary VRF), the authority index and slot
    /// little-endian, then the proof's 32 hashes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let kind = match self.claim {
            SlotClaim::Primary => 1,
            SlotClaim::SecondaryVrf => 3,
        };
        let mut out = Vec::with_capacity(PRE_DIGEST_BYTE_LENGTH);
        out.push(kind);
        out.extend_from_slice(&self.authority_index.to_le_bytes());
        out.extend_from_slice(&self.slot.to_le_bytes());
        out.extend_from_slice(self.vrf_proof.as_flattened());
        out
    }

    /// Decodes [`Self::encode`]'s bytes, refusing a secondary plain claim, which Avail does not allow.
    pub fn decode(bytes: &[u8]) -> Result<Self, BabeError> {
        let (&kind, rest) = bytes.split_first().ok_or(BabeError::BadPreDigest)?;
        let claim = match kind {
            1 => SlotClaim::Primary,
            2 => return Err(BabeError::SecondaryPlainSlot),
            3 => SlotClaim::SecondaryVrf,
            _ => return Err(BabeError::BadPreDigest),
        };
        let (authority_index, rest) = rest.split_first_chunk::<4>().ok_or(BabeError::BadPreDigest)?;
        let (slot, rest) = rest.split_first_chunk::<8>().ok_or(BabeError::BadPreDigest)?;
        let (hashes, remainder) = rest.as_chunks::<32>();
        if !remainder.is_empty() {
            return Err(BabeError::BadPreDigest);
        }
        let vrf_proof: VrfProof = hashes.try_into().map_err(|_| BabeError::BadPreDigest)?;
        Ok(Self::new(claim, u32::from_le_bytes(*authority_index), u64::from_le_bytes(*slot), vrf_proof))
    }
}

impl BabeAuthority {
    #[must_use]
    pub fn new(public_key: PublicKey, vrf_root: [u8; 32]) -> Self {
        Self { public_key, vrf_root }
    }

    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    #[must_use]
    pub fn vrf_root(&self) -> [u8; 32] {
        self.vrf_root
    }
}

impl BabeEpoch {
    #[must_use]
    pub fn new(epoch_index: u64, start_slot: u64, randomness: [u8; 32], authorities: Vec<BabeAuthority>, primary_threshold: u128) -> Self {
        Self {
            epoch_index,
            start_slot,
            randomness,
            authorities,
            primary_threshold,
        }
    }

    #[must_use]
    pub fn epoch_index(&self) -> u64 {
        self.epoch_index
    }

    #[must_use]
    pub fn start_slot(&self) -> u64 {
        self.start_slot
    }

    #[must_use]
    pub fn randomness(&self) -> [u8; 32] {
        self.randomness
    }

    #[must_use]
    pub fn authorities(&self) -> &[BabeAuthority] {
        &self.authorities
    }

    #[must_use]
    pub fn primary_threshold(&self) -> u128 {
        self.primary_threshold
    }

    /// Whether `slot` is one of the epoch's [`EPOCH_DURATION_IN_SLOTS`] slots.
    #[must_use]
    pub fn contains_slot(&self, slot: u64) -> bool {
        slot >= self.start_slot && slot - self.start_slot < EPOCH_DURATION_IN_SLOTS
    }

    /// Keccak-256 of the epoch index and start slot (8 bytes each, little-endian), the randomness, the primary
    /// threshold (16 bytes, little-endian), then each authority's public key and VRF root.
    #[must_use]
    pub fn commitment(&self) -> [u8; 32] {
        let mut hasher = Hasher::new();
        hasher
            .update(&self.epoch_index.to_le_bytes())
            .update(&self.start_slot.to_le_bytes())
            .update(&self.randomness)
            .update(&self.primary_threshold.to_le_bytes());
        for authority in &self.authorities {
            hasher.update(&authority.public_key.to_bytes()).update(&authority.vrf_root);
        }
        hasher.finalize()
    }
}

/// A `lean_vrf` leaf: Keccak-256 of `"VRF_LEAF"`, the secret, and the slot (8 bytes, little-endian).
#[must_use]
pub fn vrf_leaf(secret: &[u8; 32], slot: u64) -> [u8; 32] {
    Hasher::new().update(VRF_LEAF_DOMAIN).update(secret).update(&slot.to_le_bytes()).finalize()
}

/// Whether `proof` opens `root` at `slot`, as `lean_vrf::verify_vrf_proof`: the leaf, then a node a level, bit `z`
/// of the slot saying whether the node at height `z` is a right child. Slots past `2^31` have no secret.
#[must_use]
pub fn verify_vrf(root: &[u8; 32], slot: u64, proof: &VrfProof) -> bool {
    if slot >> VRF_TREE_DEPTH != 0 {
        return false;
    }
    let [secret, siblings @ ..] = proof;
    let top = siblings.iter().enumerate().fold(vrf_leaf(secret, slot), |node, (height, sibling)| {
        if (slot >> height) & 1 == 0 {
            Hasher::new().update(&node).update(sibling).finalize()
        } else {
            Hasher::new().update(sibling).update(&node).finalize()
        }
    });
    top == *root
}

/// A primary claim's score: the first 16 bytes, little-endian, of Keccak-256 of `"BABE_SCORE"` zero-padded to 16 bytes,
/// the VRF secret, the epoch randomness, the slot and the epoch index (8 bytes each, little-endian).
#[must_use]
pub fn primary_score(secret: &[u8; 32], randomness: &[u8; 32], slot: u64, epoch_index: u64) -> u128 {
    let digest = Hasher::new()
        .update(SCORE_DOMAIN)
        .update(secret)
        .update(randomness)
        .update(&slot.to_le_bytes())
        .update(&epoch_index.to_le_bytes())
        .finalize();
    digest.first_chunk::<16>().copied().map_or(u128::MAX, u128::from_le_bytes)
}

/// The secondary author of `slot`, as `secondary_slot_author`: Keccak-256 of the randomness and the slot (the SCALE
/// encoding of the pair), read as a big-endian 256-bit number, modulo the number of authorities.
#[must_use]
pub fn secondary_author(randomness: &[u8; 32], slot: u64, authority_count: u32) -> Option<u32> {
    if authority_count == 0 {
        return None;
    }
    let digest = Hasher::new().update(randomness).update(&slot.to_le_bytes()).finalize();
    let modulus = u64::from(authority_count);
    let remainder = digest.iter().fold(0_u64, |rest, &byte| (rest * 256 + u64::from(byte)) % modulus);
    u32::try_from(remainder).ok()
}

/// The pre-digest of `header`: its one BABE pre-runtime item, decoded.
fn find_pre_digest(header: &AvailHeader) -> Result<BabePreDigest, BabeError> {
    let mut babe_items = header.digest().iter().filter_map(|item| match item {
        DigestItem::PreRuntime(engine, data) if *engine == BABE_ENGINE_ID => Some(data),
        DigestItem::PreRuntime(..) | DigestItem::Consensus(..) | DigestItem::Seal(..) | DigestItem::Other(_) | DigestItem::RuntimeEnvironmentUpdated => None,
    });
    let data = babe_items.next().ok_or(BabeError::NoPreDigest)?;
    if babe_items.next().is_some() {
        return Err(BabeError::MultiplePreDigests);
    }
    BabePreDigest::decode(data)
}

/// What a checked header leaves for the next one: its hash, number and slot.
struct Checked {
    hash: [u8; 32],
    number: u32,
    slot: u64,
}

fn check_header(epoch: &BabeEpoch, header: &AvailHeader, parent_hash: [u8; 32], previous: Option<&Checked>) -> Result<Checked, BabeError> {
    if header.parent_hash() != parent_hash {
        return Err(BabeError::ParentMismatch);
    }
    if previous.is_some_and(|before| before.number.checked_add(1) != Some(header.number())) {
        return Err(BabeError::NumberNotNext);
    }
    let pre_digest = find_pre_digest(header)?;
    let seal = match header.seal() {
        Some((engine, data)) if *engine == BABE_ENGINE_ID => data,
        _ => return Err(BabeError::NotSealed),
    };
    let authority_index = pre_digest.authority_index;
    let author = usize::try_from(authority_index)
        .ok()
        .and_then(|index| epoch.authorities.get(index))
        .ok_or(BabeError::UnknownAuthority { authority_index })?;
    let slot = pre_digest.slot;
    if !epoch.contains_slot(slot) {
        return Err(BabeError::SlotOutsideEpoch { slot });
    }
    if previous.is_some_and(|before| slot <= before.slot) {
        return Err(BabeError::SlotNotIncreasing { slot });
    }
    let signature = <&[u8; SIGNATURE_BYTE_LENGTH]>::try_from(seal)
        .ok()
        .and_then(|bytes| Signature::from_bytes(bytes).ok())
        .ok_or(BabeError::BadSeal)?;
    if !author.public_key.verify(&header.pre_hash(), &signature) {
        return Err(BabeError::BadSeal);
    }
    if !verify_vrf(&author.vrf_root, slot, &pre_digest.vrf_proof) {
        return Err(BabeError::BadVrf);
    }
    match pre_digest.claim {
        SlotClaim::Primary => {
            if primary_score(&pre_digest.vrf_secret(), &epoch.randomness, slot, epoch.epoch_index) >= epoch.primary_threshold {
                return Err(BabeError::ScoreAboveThreshold);
            }
        }
        SlotClaim::SecondaryVrf => {
            let authority_count = u32::try_from(epoch.authorities.len()).unwrap_or(u32::MAX);
            if secondary_author(&epoch.randomness, slot, authority_count) != Some(authority_index) {
                return Err(BabeError::WrongSecondaryAuthor { authority_index });
            }
        }
    }
    Ok(Checked {
        hash: header.hash(),
        number: header.number(),
        slot,
    })
}

impl BabeHeaderRange {
    #[must_use]
    pub fn new(first_parent_hash: [u8; 32], headers: Vec<AvailHeader>) -> Self {
        Self { first_parent_hash, headers }
    }

    #[must_use]
    pub fn first_parent_hash(&self) -> [u8; 32] {
        self.first_parent_hash
    }

    #[must_use]
    pub fn headers(&self) -> &[AvailHeader] {
        &self.headers
    }

    /// Checks every header as `check_header` does, and that each is the child of the one before.
    pub fn verify(&self, epoch: &BabeEpoch) -> Result<(), BabeRangeError> {
        if self.headers.is_empty() {
            return Err(BabeRangeError {
                position: 0,
                error: BabeError::EmptyRange,
            });
        }
        let mut previous: Option<Checked> = None;
        for (position, header) in self.headers.iter().enumerate() {
            let parent_hash = previous.as_ref().map_or(self.first_parent_hash, |before| before.hash);
            previous = Some(check_header(epoch, header, parent_hash, previous.as_ref()).map_err(|error| BabeRangeError { position, error })?);
        }
        Ok(())
    }

    /// Keccak-256 of the epoch's commitment, the first parent hash, the last header's hash, the first header's number
    /// and the header count (4 bytes each, little-endian): the statement a proof attests.
    #[must_use]
    pub fn statement_digest(&self, epoch: &BabeEpoch) -> [u8; 32] {
        let last_hash = self.headers.last().map(AvailHeader::hash).unwrap_or_default();
        let first_number = self.headers.first().map(AvailHeader::number).unwrap_or_default();
        let count = u32::try_from(self.headers.len()).unwrap_or(u32::MAX);
        Hasher::new()
            .update(&epoch.commitment())
            .update(&self.first_parent_hash)
            .update(&last_hash)
            .update(&first_number.to_le_bytes())
            .update(&count.to_le_bytes())
            .finalize()
    }
}

impl fmt::Display for BabeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyRange => formatter.write_str("the range has no header"),
            Self::ParentMismatch => formatter.write_str("the parent hash is not the previous header's hash"),
            Self::NumberNotNext => formatter.write_str("the block number is not the previous one plus one"),
            Self::NoPreDigest => formatter.write_str("the digest has no BABE pre-runtime item"),
            Self::MultiplePreDigests => formatter.write_str("the digest has more than one BABE pre-runtime item"),
            Self::BadPreDigest => formatter.write_str("the BABE pre-runtime item does not decode"),
            Self::SecondaryPlainSlot => formatter.write_str("a secondary plain slot claim, which Avail does not allow"),
            Self::NotSealed => formatter.write_str("the last digest item is not a BABE seal"),
            Self::UnknownAuthority { authority_index } => write!(formatter, "authority index {authority_index} is outside the epoch's authorities"),
            Self::SlotOutsideEpoch { slot } => write!(formatter, "slot {slot} is outside the epoch"),
            Self::SlotNotIncreasing { slot } => write!(formatter, "slot {slot} is not after the previous header's slot"),
            Self::BadSeal => formatter.write_str("the seal is not the author's leanXMSS signature on the pre-hash"),
            Self::BadVrf => formatter.write_str("the VRF proof does not open the author's VRF root at the slot"),
            Self::ScoreAboveThreshold => formatter.write_str("the primary claim's score is not below the threshold"),
            Self::WrongSecondaryAuthor { authority_index } => write!(formatter, "authority {authority_index} is not the slot's secondary author"),
        }
    }
}

impl fmt::Display for BabeRangeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "header {}: {}", self.position, self.error)
    }
}

impl core::error::Error for BabeError {}
impl core::error::Error for BabeRangeError {}

#[cfg(all(test, feature = "signing"))]
mod tests {
    use super::{BabeEpoch, BabeError, BabeHeaderRange, BabePreDigest, BabeRangeError, SlotClaim, VrfProof, verify_vrf};
    use crate::avail_header::{AvailHeader, BABE_ENGINE_ID, DigestItem};
    use crate::babe_builder::{BabeAuthorityKeys, build_range, reseal};
    use crate::{KEY_SEED_BYTE_LENGTH, KeySeed};
    use std::boxed::Box;
    use std::error::Error;
    use std::vec;
    use std::vec::Vec;

    const START_SLOT: u64 = 3_600;
    const EPOCH_INDEX: u64 = 5;
    /// A quarter of the score space: each of four authorities wins a primary slot one time in four.
    const THRESHOLD: u128 = u128::MAX / 4;

    struct Fixture {
        keys: Vec<BabeAuthorityKeys>,
        epoch: BabeEpoch,
    }

    fn seed(authority_index: usize) -> Result<KeySeed, Box<dyn Error>> {
        let mut seed = [0; KEY_SEED_BYTE_LENGTH];
        for (slot, byte) in seed.iter_mut().zip(u64::try_from(authority_index)?.to_le_bytes()) {
            *slot = byte;
        }
        Ok(seed)
    }

    fn fixture() -> Result<Fixture, Box<dyn Error>> {
        let start = u32::try_from(START_SLOT)?;
        let keys = (0..4)
            .map(|index| Ok(BabeAuthorityKeys::generate(&seed(index)?, 0..=15, start..start + 720)?))
            .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
        let epoch = BabeEpoch::new(
            EPOCH_INDEX,
            START_SLOT,
            [0x42; 32],
            keys.iter().map(BabeAuthorityKeys::authority).collect(),
            THRESHOLD,
        );
        Ok(Fixture { keys, epoch })
    }

    fn range(fixture: &Fixture, slots: &[u64]) -> Result<BabeHeaderRange, Box<dyn Error>> {
        Ok(build_range(&fixture.epoch, &fixture.keys, [0x11; 32], 2_000_000, slots, &[], &[2, 0, 0])?)
    }

    fn slots(count: u64) -> Vec<u64> {
        (START_SLOT + 1..).take(usize::try_from(count).unwrap_or_default()).collect()
    }

    fn pre_digest(header: &AvailHeader) -> Result<BabePreDigest, Box<dyn Error>> {
        header
            .digest()
            .iter()
            .find_map(|item| match item {
                DigestItem::PreRuntime(engine, data) if *engine == BABE_ENGINE_ID => BabePreDigest::decode(data).ok(),
                DigestItem::PreRuntime(..)
                | DigestItem::Consensus(..)
                | DigestItem::Seal(..)
                | DigestItem::Other(_)
                | DigestItem::RuntimeEnvironmentUpdated => None,
            })
            .ok_or_else(|| "no pre-digest".into())
    }

    fn refusal(range: &BabeHeaderRange, epoch: &BabeEpoch, position: usize, error: BabeError) {
        assert_eq!(range.verify(epoch), Err(BabeRangeError { position, error }));
    }

    #[test]
    fn vrf_verification_matches_lean_vrf() -> Result<(), Box<dyn Error>> {
        let fixture = fixture()?;
        let key = fixture.keys.first().ok_or("no key")?;
        let slot = START_SLOT + 7;
        let proof: VrfProof = key.vrf_proof(u32::try_from(slot)?).ok_or("no proof")?;
        let root = key.authority().vrf_root();
        assert!(verify_vrf(&root, slot, &proof));
        assert!(leanvm_lean_vrf::verify_vrf_proof(&root, slot, &proof));
        assert!(!verify_vrf(&root, slot + 1, &proof));
        let mut tampered = proof;
        if let Some(byte) = tampered.get_mut(5).and_then(|sibling| sibling.get_mut(0)) {
            *byte ^= 1;
        }
        assert!(!verify_vrf(&root, slot, &tampered));
        assert!(!leanvm_lean_vrf::verify_vrf_proof(&root, slot, &tampered));
        Ok(())
    }

    #[test]
    fn range_of_primary_and_secondary_headers_verifies() -> Result<(), Box<dyn Error>> {
        let fixture = fixture()?;
        let range = range(&fixture, &slots(8))?;
        assert_eq!(range.verify(&fixture.epoch), Ok(()));
        let claims = range
            .headers()
            .iter()
            .map(|header| pre_digest(header).map(|digest| digest.claim()))
            .collect::<Result<Vec<_>, _>>()?;
        assert!(claims.contains(&SlotClaim::Primary), "{claims:?}");
        assert!(claims.contains(&SlotClaim::SecondaryVrf), "{claims:?}");
        Ok(())
    }

    #[test]
    fn range_refuses_broken_links() -> Result<(), Box<dyn Error>> {
        let fixture = fixture()?;
        let range = range(&fixture, &slots(3))?;
        let headers = range.headers().to_vec();
        refusal(&BabeHeaderRange::new([0x12; 32], headers.clone()), &fixture.epoch, 0, BabeError::ParentMismatch);
        let skipping: Vec<AvailHeader> = headers.iter().step_by(2).cloned().collect();
        refusal(&BabeHeaderRange::new([0x11; 32], skipping), &fixture.epoch, 1, BabeError::ParentMismatch);
        let first = headers.first().ok_or("no header")?;
        let gap = build_range(&fixture.epoch, &fixture.keys, first.hash(), first.number() + 2, &[START_SLOT + 9], &[], &[])?;
        let renumbered = vec![first.clone(), gap.headers().first().ok_or("no header")?.clone()];
        refusal(&BabeHeaderRange::new([0x11; 32], renumbered), &fixture.epoch, 1, BabeError::NumberNotNext);
        refusal(&BabeHeaderRange::new([0x11; 32], Vec::new()), &fixture.epoch, 0, BabeError::EmptyRange);
        Ok(())
    }

    #[test]
    fn range_refuses_bad_digests() -> Result<(), Box<dyn Error>> {
        let fixture = fixture()?;
        let header = range(&fixture, &slots(1))?.headers().first().ok_or("no header")?.clone();
        let author = pre_digest(&header)?.authority_index();
        let keys = fixture.keys.get(usize::try_from(author)?).ok_or("no author keys")?;
        let edited = |edit: &dyn Fn(&mut Vec<DigestItem>)| -> Result<BabeHeaderRange, Box<dyn Error>> {
            Ok(BabeHeaderRange::new([0x11; 32], vec![reseal(&header, keys, 9, |digest| edit(digest))?]))
        };
        refusal(&edited(&|digest| digest.clear())?, &fixture.epoch, 0, BabeError::NoPreDigest);
        refusal(
            &edited(&|digest| digest.extend(digest.clone()))?,
            &fixture.epoch,
            0,
            BabeError::MultiplePreDigests,
        );
        let set_kind = |kind: u8| {
            move |digest: &mut Vec<DigestItem>| {
                if let Some(DigestItem::PreRuntime(_, data)) = digest.first_mut()
                    && let Some(first) = data.first_mut()
                {
                    *first = kind;
                }
            }
        };
        refusal(&edited(&set_kind(2))?, &fixture.epoch, 0, BabeError::SecondaryPlainSlot);
        refusal(&edited(&set_kind(7))?, &fixture.epoch, 0, BabeError::BadPreDigest);
        let mut unsealed = header.digest().to_vec();
        unsealed.pop();
        let no_seal = AvailHeader::new(
            header.parent_hash(),
            header.number(),
            [0x5a; 32],
            [0xe7; 32],
            unsealed,
            header.extension().to_vec(),
        );
        refusal(&BabeHeaderRange::new([0x11; 32], vec![no_seal]), &fixture.epoch, 0, BabeError::NotSealed);
        // Other engines' items, before the pre-digest, are ignored as Substrate does.
        let with_others = edited(&|digest| {
            digest.insert(0, DigestItem::PreRuntime(*b"FRNK", vec![1, 2]));
            digest.insert(0, DigestItem::Other(vec![3; 40]));
        })?;
        assert_eq!(with_others.verify(&fixture.epoch), Ok(()));
        Ok(())
    }

    #[test]
    fn range_refuses_bad_slots_and_authors() -> Result<(), Box<dyn Error>> {
        let fixture = fixture()?;
        let range = range(&fixture, &slots(8))?;
        let later_epoch = BabeEpoch::new(EPOCH_INDEX, START_SLOT + 720, [0x42; 32], fixture.epoch.authorities().to_vec(), THRESHOLD);
        refusal(&range, &later_epoch, 0, BabeError::SlotOutsideEpoch { slot: START_SLOT + 1 });
        let repeated = build_range(&fixture.epoch, &fixture.keys, [0x11; 32], 1, &[START_SLOT + 1, START_SLOT + 1], &[], &[])?;
        refusal(&repeated, &fixture.epoch, 1, BabeError::SlotNotIncreasing { slot: START_SLOT + 1 });

        let header = range
            .headers()
            .iter()
            .find(|header| pre_digest(header).is_ok_and(|digest| digest.authority_index() == 3))
            .ok_or("no header by authority 3")?;
        let first_three = BabeEpoch::new(
            EPOCH_INDEX,
            START_SLOT,
            [0x42; 32],
            fixture.epoch.authorities().get(..3).ok_or("too few")?.to_vec(),
            THRESHOLD,
        );
        let alone = BabeHeaderRange::new(header.parent_hash(), vec![header.clone()]);
        refusal(&alone, &first_three, 0, BabeError::UnknownAuthority { authority_index: 3 });
        Ok(())
    }

    #[test]
    fn range_refuses_bad_seals_vrfs_and_claims() -> Result<(), Box<dyn Error>> {
        let fixture = fixture()?;
        let range = range(&fixture, &slots(8))?;
        let find = |claim: SlotClaim| {
            range
                .headers()
                .iter()
                .find(|header| pre_digest(header).is_ok_and(|digest| digest.claim() == claim))
                .cloned()
                .ok_or("no header of the claim")
        };
        let primary = find(SlotClaim::Primary)?;
        let secondary = find(SlotClaim::SecondaryVrf)?;
        let alone = |header: &AvailHeader| BabeHeaderRange::new(header.parent_hash(), vec![header.clone()]);
        let author_of = |header: &AvailHeader| -> Result<u32, Box<dyn Error>> { Ok(pre_digest(header)?.authority_index()) };
        let keys_of = |index: u32| fixture.keys.get(usize::try_from(index).unwrap_or(usize::MAX)).ok_or("no keys");

        let other = (author_of(&primary)? + 1) % 4;
        refusal(&alone(&reseal(&primary, keys_of(other)?, 9, |_| {})?), &fixture.epoch, 0, BabeError::BadSeal);

        let flip_secret = |digest: &mut Vec<DigestItem>| {
            if let Some(DigestItem::PreRuntime(_, data)) = digest.first_mut()
                && let Some(byte) = data.get_mut(13)
            {
                *byte ^= 1;
            }
        };
        refusal(
            &alone(&reseal(&primary, keys_of(author_of(&primary)?)?, 9, flip_secret)?),
            &fixture.epoch,
            0,
            BabeError::BadVrf,
        );

        let no_primaries = BabeEpoch::new(EPOCH_INDEX, START_SLOT, [0x42; 32], fixture.epoch.authorities().to_vec(), 0);
        refusal(&alone(&primary), &no_primaries, 0, BabeError::ScoreAboveThreshold);

        // The secondary slot claimed by another authority, with that authority's own valid VRF proof and seal.
        let claim = pre_digest(&secondary)?;
        let impostor = (claim.authority_index() + 1) % 4;
        let impostor_keys = keys_of(impostor)?;
        let proof = impostor_keys.vrf_proof(u32::try_from(claim.slot())?).ok_or("no proof")?;
        let forged = BabePreDigest::new(SlotClaim::SecondaryVrf, impostor, claim.slot(), proof).encode();
        let resealed = reseal(&secondary, impostor_keys, 9, |digest| {
            if let Some(DigestItem::PreRuntime(_, data)) = digest.first_mut() {
                data.clone_from(&forged);
            }
        })?;
        refusal(
            &alone(&resealed),
            &fixture.epoch,
            0,
            BabeError::WrongSecondaryAuthor { authority_index: impostor },
        );
        Ok(())
    }

    #[test]
    fn statement_digest_binds_the_epoch_and_the_range() -> Result<(), Box<dyn Error>> {
        let fixture = fixture()?;
        let range = range(&fixture, &slots(2))?;
        let digest = range.statement_digest(&fixture.epoch);
        let other_randomness = BabeEpoch::new(EPOCH_INDEX, START_SLOT, [0x43; 32], fixture.epoch.authorities().to_vec(), THRESHOLD);
        assert_ne!(range.statement_digest(&other_randomness), digest);
        let shorter = BabeHeaderRange::new([0x11; 32], range.headers().get(..1).ok_or("no header")?.to_vec());
        assert_ne!(shorter.statement_digest(&fixture.epoch), digest);
        Ok(())
    }
}
