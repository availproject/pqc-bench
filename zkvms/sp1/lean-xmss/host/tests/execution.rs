//! The SP1 guests, executed without proving: each commits the statement digest of an input that verifies, the one
//! the leanVM proof of the same statement attests, and nothing for one that does not.

use lean_xmss::{
    AuthoritySet, BabeAuthorityKeys, BabeEpoch, BabeHeaderRange, GrandpaJustification, GrandpaPrecommit, KEY_SEED_BYTE_LENGTH, KeySeed, LeafIndex, SigningKey,
    Vote, build_range, header_hash,
};
use lean_xmss_sp1_host::{BabeRangeInput, JustificationInput, Sp1Executor};
use std::error::Error;

const SIGNING_LEAF_INDEX: LeafIndex = 0;
const START_SLOT: u32 = 3_600;

fn seed(authority_index: usize) -> Result<KeySeed, Box<dyn Error>> {
    let mut seed = [0; KEY_SEED_BYTE_LENGTH];
    for (slot, byte) in seed.iter_mut().zip(u64::try_from(authority_index)?.to_le_bytes()) {
        *slot = byte;
    }
    Ok(seed)
}

fn signing_keys(authority_count: usize) -> Result<Vec<SigningKey>, Box<dyn Error>> {
    (0..authority_count)
        .map(|authority_index| Ok(SigningKey::pruned(&seed(authority_index)?, SIGNING_LEAF_INDEX..=SIGNING_LEAF_INDEX)?))
        .collect()
}

fn precommit() -> GrandpaPrecommit {
    GrandpaPrecommit::new([0x6f; 32], 1_500_000, 1_000, 1_500)
}

/// The votes of `signers` for the block `target_hash` at `target_number`.
fn votes(keys: &[SigningKey], signers: &[u32], target_hash: [u8; 32], target_number: u32) -> Result<Vec<Vote>, Box<dyn Error>> {
    let commit = precommit();
    let message = GrandpaPrecommit::new(target_hash, target_number, commit.round(), commit.set_id()).message();
    signers
        .iter()
        .map(|&authority_index| {
            let key = keys.get(usize::try_from(authority_index)?).ok_or("no key at authority index")?;
            Ok(Vote::new(authority_index, target_hash, target_number, key.sign(&message, SIGNING_LEAF_INDEX)?))
        })
        .collect()
}

fn justification_input(keys: &[SigningKey], justification: GrandpaJustification) -> JustificationInput {
    JustificationInput::new(AuthoritySet::new(keys.iter().map(SigningKey::public_key).collect()), justification)
}

fn babe_input(first_parent_hash: [u8; 32]) -> Result<BabeRangeInput, Box<dyn Error>> {
    let keys = (0..4)
        .map(|index| Ok(BabeAuthorityKeys::generate(&seed(index)?, 0..=3, START_SLOT..START_SLOT + 720)?))
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let epoch = BabeEpoch::new(
        5,
        u64::from(START_SLOT),
        [0x42; 32],
        keys.iter().map(BabeAuthorityKeys::authority).collect(),
        u128::MAX / 4,
    );
    let slots: Vec<u64> = (1..=3).map(|offset| u64::from(START_SLOT) + 2 * offset).collect();
    let range = build_range(&epoch, &keys, [0x11; 32], 2_000_000, &slots, &[], &[2, 0, 4, 0, 0])?;
    Ok(BabeRangeInput::new(epoch, BabeHeaderRange::new(first_parent_hash, range.headers().to_vec())))
}

#[test]
fn justification_for_the_target_commits_its_statement() -> Result<(), Box<dyn Error>> {
    let keys = signing_keys(4)?;
    let commit = precommit();
    let votes = votes(&keys, &[0, 1, 3], commit.target_hash(), commit.target_number())?;
    let input = justification_input(&keys, GrandpaJustification::with_ancestry(commit, votes, Vec::new()));
    let execution = Sp1Executor::new().execute(&input)?;
    assert_eq!(execution.statement_digest(), Some(input.justification().statement_digest(input.authorities())));
    assert!(execution.instruction_count() > 0 && execution.syscall_count() > 0);
    Ok(())
}

#[test]
fn justification_for_a_grandchild_commits_its_statement() -> Result<(), Box<dyn Error>> {
    let keys = signing_keys(4)?;
    let commit = precommit();
    let child: Vec<u8> = commit.target_hash().into_iter().chain([0xc1; 64]).collect();
    let grandchild: Vec<u8> = header_hash(&child).into_iter().chain([0xc2; 64]).collect();
    let votes = votes(&keys, &[0, 2, 3], header_hash(&grandchild), commit.target_number() + 2)?;
    let input = justification_input(&keys, GrandpaJustification::with_ancestry(commit, votes, vec![child, grandchild]));
    let execution = Sp1Executor::new().execute(&input)?;
    assert_eq!(execution.statement_digest(), Some(input.justification().statement_digest(input.authorities())));
    Ok(())
}

#[test]
fn justification_signed_by_another_key_commits_nothing() -> Result<(), Box<dyn Error>> {
    let keys = signing_keys(5)?;
    let commit = precommit();
    let mut votes = votes(&keys, &[0, 1, 2], commit.target_hash(), commit.target_number())?;
    // Authority 3's vote, signed with authority 4's key.
    let impostor = keys.get(4).ok_or("too few keys")?;
    votes.push(Vote::new(
        3,
        commit.target_hash(),
        commit.target_number(),
        impostor.sign(&commit.message(), SIGNING_LEAF_INDEX)?,
    ));
    let input = justification_input(
        keys.get(..4).ok_or("too few keys")?,
        GrandpaJustification::with_ancestry(commit, votes, Vec::new()),
    );
    assert_eq!(Sp1Executor::new().execute(&input)?.statement_digest(), None);
    Ok(())
}

#[test]
fn babe_range_commits_its_statement() -> Result<(), Box<dyn Error>> {
    let input = babe_input([0x11; 32])?;
    let execution = Sp1Executor::new().execute(&input)?;
    assert_eq!(execution.statement_digest(), Some(input.range().statement_digest(input.epoch())));
    Ok(())
}

#[test]
fn babe_range_off_its_parent_commits_nothing() -> Result<(), Box<dyn Error>> {
    let input = babe_input([0x12; 32])?;
    assert_eq!(Sp1Executor::new().execute(&input)?.statement_digest(), None);
    Ok(())
}
