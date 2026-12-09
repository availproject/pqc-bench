use lean_xmss::{AuthoritySet, GrandpaJustification, GrandpaPrecommit, JustificationError, KEY_SEED_BYTE_LENGTH, KeySeed, LeafIndex, Signature, SigningKey};
use lean_xmss_leanvm_host::{LeanVmGrandpaProver, LeanVmHostError};
use std::error::Error;

const LOG_INV_RATE: usize = 2;
const SIGNING_LEAF_INDEX: LeafIndex = 0;

fn seed(authority_index: usize) -> Result<KeySeed, Box<dyn Error>> {
    let mut seed = [0; KEY_SEED_BYTE_LENGTH];
    for (slot, byte) in seed.iter_mut().zip(u64::try_from(authority_index)?.to_le_bytes()) {
        *slot = byte;
    }
    Ok(seed)
}

fn keys(authority_count: usize) -> Result<Vec<SigningKey>, Box<dyn Error>> {
    (0..authority_count)
        .map(|authority_index| Ok(SigningKey::pruned(&seed(authority_index)?, SIGNING_LEAF_INDEX..=SIGNING_LEAF_INDEX)?))
        .collect()
}

fn authorities(keys: &[SigningKey]) -> AuthoritySet {
    AuthoritySet::new(keys.iter().map(SigningKey::public_key).collect())
}

fn precommit(round: u64) -> GrandpaPrecommit {
    GrandpaPrecommit::new([0x6f; 32], 1_500_000, round, 1_500)
}

fn justification(keys: &[SigningKey], round: u64, authority_indices: &[u32]) -> Result<GrandpaJustification, Box<dyn Error>> {
    let signers = authority_indices
        .iter()
        .map(|&authority_index| {
            let key = keys.get(usize::try_from(authority_index)?).ok_or("no key at authority index")?;
            Ok((authority_index, key.sign(&precommit(round).message(), SIGNING_LEAF_INDEX)?))
        })
        .collect::<Result<Vec<(u32, Signature)>, Box<dyn Error>>>()?;
    Ok(GrandpaJustification::new(precommit(round), signers))
}

#[test]
fn valid_justification_proves_and_verifies() -> Result<(), Box<dyn Error>> {
    let keys = keys(4)?;
    let authorities = authorities(&keys);
    let justification = justification(&keys, 1_000, &[0, 1, 3])?;
    let proof = LeanVmGrandpaProver::new(LOG_INV_RATE)?.prove(&authorities, &justification)?;
    proof.verify()?;
    proof.verify_statement(justification.statement_digest(&authorities))?;
    assert!(proof.cycle_count() > 0);
    assert_eq!(proof.shape().authority_count(), 4);
    assert_eq!(proof.shape().signer_count(), 3);
    Ok(())
}

#[test]
fn proof_fails_against_another_set_or_precommit() -> Result<(), Box<dyn Error>> {
    let keys = keys(5)?;
    let first_four = keys.get(..4).ok_or("too few keys")?;
    let authorities = authorities(first_four);
    let justification = justification(first_four, 1_000, &[0, 1, 3])?;
    let proof = LeanVmGrandpaProver::new(LOG_INV_RATE)?.prove(&authorities, &justification)?;

    let mut changed_keys: Vec<_> = authorities.public_keys().to_vec();
    let replaced = changed_keys.get_mut(2).ok_or("no key 2")?;
    *replaced = keys.get(4).ok_or("no key 4")?.public_key();
    let changed_set = AuthoritySet::new(changed_keys);
    assert!(matches!(
        proof.verify_statement(justification.statement_digest(&changed_set)),
        Err(LeanVmHostError::ProofVerification)
    ));

    let next_round = GrandpaJustification::new(precommit(1_001), Vec::new());
    assert!(matches!(
        proof.verify_statement(next_round.statement_digest(&authorities)),
        Err(LeanVmHostError::ProofVerification)
    ));
    Ok(())
}

#[test]
fn host_refuses_invalid_justifications_before_proving() -> Result<(), Box<dyn Error>> {
    let keys = keys(5)?;
    let first_four = keys.get(..4).ok_or("too few keys")?;
    let authorities = authorities(first_four);
    let prover = LeanVmGrandpaProver::new(LOG_INV_RATE)?;

    let refusal = |justification: &GrandpaJustification| match prover.prove(&authorities, justification) {
        Err(LeanVmHostError::Justification { source }) => Some(source),
        Ok(_) | Err(_) => None,
    };
    assert_eq!(
        refusal(&justification(&keys, 1_000, &[0, 1, 1])?),
        Some(JustificationError::SignersNotIncreasing { position: 2 })
    );
    assert_eq!(
        refusal(&justification(&keys, 1_000, &[0, 1, 4])?),
        Some(JustificationError::UnknownAuthority { authority_index: 4 })
    );
    assert_eq!(
        refusal(&justification(&keys, 1_000, &[0, 1])?),
        Some(JustificationError::NotEnoughSigners {
            signer_count: 2,
            authority_count: 4
        })
    );

    let mut signers = justification(&keys, 1_000, &[0, 1])?.signers().to_vec();
    signers.extend(justification(&keys, 1_001, &[3])?.signers().iter().cloned());
    assert_eq!(
        refusal(&GrandpaJustification::new(precommit(1_000), signers)),
        Some(JustificationError::InvalidSignature { authority_index: 3 })
    );
    Ok(())
}
