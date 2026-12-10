//! The statements of the leanVM benchmarks `vectorx_justification_cost` and `babe_header_range_cost`, for the SP1
//! benchmarks and the prover network example: the same keys, votes, headers and extensions.

use lean_xmss::{
    AuthoritySet, BabeAuthorityKeys, BabeEpoch, GrandpaJustification, GrandpaPrecommit, KEY_SEED_BYTE_LENGTH, KeySeed, LeafIndex, SigningKey, Vote,
    build_range, header_hash, is_supermajority,
};
use lean_xmss_leanvm_host::avail_primary_threshold;
use lean_xmss_sp1_input::{BabeRangeInput, JustificationInput};
use std::error::Error;

/// `MaxActiveValidators` of the Avail runtime.
pub const AVAIL_AUTHORITY_COUNT: usize = 1200;

const SIGNING_LEAF_INDEX: LeafIndex = 0;
/// The length of each ancestry header in the descendant case.
const HEADER_BYTE_LENGTH: usize = 1024;
const BABE_START_SLOT: u32 = 1_000_000;
const BABE_FIRST_NUMBER: u32 = 2_000_000;
/// Headers each BABE authority may seal: the leaf indices of its leanXMSS key.
const SEALS_PER_AUTHORITY: u32 = 64;

/// What every signer of a justification voted for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VotesFor {
    Target,
    /// The target's grandchild, two ancestry headers of 1024 bytes away.
    Grandchild,
}

impl VotesFor {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Target => "target",
            Self::Grandchild => "grandchild",
        }
    }
}

fn authority_seed(authority_index: usize) -> Result<KeySeed, Box<dyn Error>> {
    let mut seed = [0; KEY_SEED_BYTE_LENGTH];
    for (slot, byte) in seed.iter_mut().zip(u64::try_from(authority_index)?.to_le_bytes()) {
        *slot = byte;
    }
    Ok(seed)
}

/// GRANDPA keys of the first authorities, for justifications of any set up to their number.
pub struct GrandpaFixture {
    keys: Vec<SigningKey>,
}

impl GrandpaFixture {
    pub fn new(authority_count: usize) -> Result<Self, Box<dyn Error>> {
        let keys = (0..authority_count)
            .map(|authority_index| Ok(SigningKey::pruned(&authority_seed(authority_index)?, SIGNING_LEAF_INDEX..=SIGNING_LEAF_INDEX)?))
            .collect::<Result<_, Box<dyn Error>>>()?;
        Ok(Self { keys })
    }

    /// The fewest signers above two thirds of `authority_count`.
    #[must_use]
    pub fn signer_count(authority_count: usize) -> usize {
        (1..=authority_count)
            .find(|&signer_count| is_supermajority(signer_count, authority_count))
            .unwrap_or(authority_count)
    }

    /// The justification of the first [`signer_count`](Self::signer_count) of `authority_count` authorities, all
    /// voting for `votes_for`, with the ancestry it needs.
    pub fn input(&self, authority_count: usize, votes_for: VotesFor) -> Result<JustificationInput, Box<dyn Error>> {
        let keys = self.keys.get(..authority_count).ok_or("too few keys")?;
        let commit = GrandpaPrecommit::new([0x6f; 32], 1_500_000, 1_000, 1_500);
        let (target_hash, target_number, ancestry) = match votes_for {
            VotesFor::Target => (commit.target_hash(), commit.target_number(), Vec::new()),
            VotesFor::Grandchild => {
                let child = header(commit.target_hash(), 0xc1);
                let grandchild = header(header_hash(&child), 0xc2);
                (header_hash(&grandchild), commit.target_number() + 2, vec![child, grandchild])
            }
        };
        let message = GrandpaPrecommit::new(target_hash, target_number, commit.round(), commit.set_id()).message();
        let votes = keys
            .iter()
            .take(Self::signer_count(authority_count))
            .enumerate()
            .map(|(authority_index, key)| {
                Ok(Vote::new(
                    u32::try_from(authority_index)?,
                    target_hash,
                    target_number,
                    key.sign(&message, SIGNING_LEAF_INDEX)?,
                ))
            })
            .collect::<Result<_, Box<dyn Error>>>()?;
        Ok(JustificationInput::new(
            AuthoritySet::new(keys.iter().map(SigningKey::public_key).collect()),
            GrandpaJustification::with_ancestry(commit, votes, ancestry),
        ))
    }
}

/// A header whose parent is `parent`: the parent hash first, as Avail's SCALE encoding starts, then filler.
fn header(parent: [u8; 32], filler: u8) -> Vec<u8> {
    parent.into_iter().chain(std::iter::repeat(filler)).take(HEADER_BYTE_LENGTH).collect()
}

/// Avail's 1200 BABE authorities and their epoch.
pub struct BabeFixture {
    keys: Vec<BabeAuthorityKeys>,
    epoch: BabeEpoch,
}

impl BabeFixture {
    pub fn new() -> Result<Self, Box<dyn Error>> {
        let keys = (0..AVAIL_AUTHORITY_COUNT)
            .map(|index| {
                Ok(BabeAuthorityKeys::generate(
                    &authority_seed(index)?,
                    0..=SEALS_PER_AUTHORITY - 1,
                    BABE_START_SLOT..BABE_START_SLOT + 720,
                )?)
            })
            .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
        let threshold = avail_primary_threshold(AVAIL_AUTHORITY_COUNT).ok_or("no threshold")?;
        let epoch = BabeEpoch::new(
            1_389,
            u64::from(BABE_START_SLOT),
            [0x42; 32],
            keys.iter().map(BabeAuthorityKeys::authority).collect(),
            threshold,
        );
        Ok(Self { keys, epoch })
    }

    /// A range of `header_count` consecutive headers, each with an extension of `extension_rows` data matrix rows.
    pub fn input(&self, header_count: u64, extension_rows: u16) -> Result<BabeRangeInput, Box<dyn Error>> {
        let slots: Vec<u64> = (1..=header_count).map(|offset| u64::from(BABE_START_SLOT) + offset).collect();
        let range = build_range(&self.epoch, &self.keys, [0x11; 32], BABE_FIRST_NUMBER, &slots, &[], &extension(extension_rows))?;
        Ok(BabeRangeInput::new(self.epoch.clone(), range))
    }
}

/// SCALE compact encoding of a number below 2^30.
fn compact(value: usize, out: &mut Vec<u8>) {
    match u32::try_from(value) {
        Ok(small) if small < 1 << 6 => out.extend((small << 2).to_le_bytes().get(..1).unwrap_or_default()),
        Ok(medium) if medium < 1 << 14 => out.extend(((medium << 2) | 1).to_le_bytes().get(..2).unwrap_or_default()),
        Ok(large) => out.extend(((large << 2) | 2).to_le_bytes()),
        Err(_) => {}
    }
}

/// An Avail `HeaderExtension::V3` of one application's data over `rows` rows of 256 columns: its data lookup, then
/// its KZG commitment, 48 bytes for each row of the extended (doubled) matrix, and the data root.
fn extension(rows: u16) -> Vec<u8> {
    let mut out = vec![2];
    // CompactDataLookup: its size, then one item, application 0 from row 0.
    compact(usize::from(rows) * 256, &mut out);
    compact(1, &mut out);
    compact(0, &mut out);
    compact(0, &mut out);
    // KateCommitment: rows and columns compact, the commitment, the data root.
    compact(usize::from(rows), &mut out);
    compact(256, &mut out);
    let commitment_length = 48 * 2 * usize::from(rows);
    compact(commitment_length, &mut out);
    out.extend((0..commitment_length).map(|index| u8::try_from(index % 251).unwrap_or_default()));
    out.extend([0xd7; 32]);
    out
}
