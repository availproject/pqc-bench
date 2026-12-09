//! BABE header ranges proven with the leanVM program, as a light client would check them.

use lean_xmss::{BabeAuthorityKeys, BabeEpoch, BabeHeaderRange, BabePreDigest, DigestItem, KEY_SEED_BYTE_LENGTH, KeySeed, SlotClaim, build_range};
use lean_xmss_leanvm_host::{LeanVmBabeProver, LeanVmHostError};
use std::error::Error;

const LOG_INV_RATE: usize = 2;
const START_SLOT: u64 = 3_600;
const FIRST_NUMBER: u32 = 2_000_000;

fn seed(authority_index: usize) -> Result<KeySeed, Box<dyn Error>> {
    let mut seed = [0; KEY_SEED_BYTE_LENGTH];
    for (slot, byte) in seed.iter_mut().zip(u64::try_from(authority_index)?.to_le_bytes()) {
        *slot = byte;
    }
    Ok(seed)
}

fn epoch(authority_count: usize) -> Result<(Vec<BabeAuthorityKeys>, BabeEpoch), Box<dyn Error>> {
    let start = u32::try_from(START_SLOT)?;
    let keys = (0..authority_count)
        .map(|index| Ok(BabeAuthorityKeys::generate(&seed(index)?, 0..=7, start..start + 720)?))
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let authorities = keys.iter().map(BabeAuthorityKeys::authority).collect();
    Ok((keys, BabeEpoch::new(5, START_SLOT, [0x42; 32], authorities, u128::MAX / 4)))
}

fn range(keys: &[BabeAuthorityKeys], epoch: &BabeEpoch, header_count: u64, extension: &[u8]) -> Result<BabeHeaderRange, Box<dyn Error>> {
    let slots: Vec<u64> = (1..=header_count).map(|offset| START_SLOT + 2 * offset).collect();
    Ok(build_range(epoch, keys, [0x11; 32], FIRST_NUMBER, &slots, &[], extension)?)
}

#[test]
fn range_of_primary_and_secondary_headers_proves_and_verifies() -> Result<(), Box<dyn Error>> {
    let (keys, epoch) = epoch(4)?;
    let range = range(&keys, &epoch, 4, &[2, 0, 4, 0, 0])?;
    let claims: Vec<SlotClaim> = range
        .headers()
        .iter()
        .filter_map(|header| match header.digest().first() {
            Some(DigestItem::PreRuntime(_, data)) => BabePreDigest::decode(data).ok().map(|digest| digest.claim()),
            _ => None,
        })
        .collect();
    assert!(claims.contains(&SlotClaim::Primary) && claims.contains(&SlotClaim::SecondaryVrf), "{claims:?}");
    let proof = LeanVmBabeProver::new(LOG_INV_RATE)?.prove(&epoch, &range)?;
    proof.verify()?;
    assert_eq!(proof.statement_digest(), range.statement_digest(&epoch));
    let mut other = proof.statement_digest();
    if let Some(byte) = other.first_mut() {
        *byte ^= 1;
    }
    assert!(matches!(proof.verify_statement(other), Err(LeanVmHostError::ProofVerification)));
    Ok(())
}
