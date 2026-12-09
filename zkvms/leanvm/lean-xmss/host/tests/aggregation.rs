use lean_xmss::{PublicKey, Signature, SignedMessage};
use lean_xmss_kat::{ExpectedVerdict, SignatureVerificationVector};
use lean_xmss_leanvm_host::{LeanVmAggregator, LeanVmHostError};
use std::error::Error;

const LOG_INV_RATE: usize = 2;

fn signed_message(vector: &SignatureVerificationVector) -> Result<SignedMessage, Box<dyn Error>> {
    Ok(SignedMessage::new(
        PublicKey::from_bytes(vector.public_key())?,
        vector.precommit().message(),
        Signature::from_bytes(vector.signature())?,
    ))
}

fn vectors_with_verdict(expected_verdict: ExpectedVerdict) -> Result<Vec<SignatureVerificationVector>, Box<dyn Error>> {
    Ok(SignatureVerificationVector::avail_grandpa_precommits()?
        .into_iter()
        .filter(|vector| vector.expected_verdict() == expected_verdict)
        .collect())
}

#[test]
fn proof_over_every_accepted_vector_verifies_and_claims_each_public_key_and_message() -> Result<(), Box<dyn Error>> {
    let signed_messages = vectors_with_verdict(ExpectedVerdict::Accepted)?
        .iter()
        .map(signed_message)
        .collect::<Result<Vec<_>, _>>()?;
    let aggregation = LeanVmAggregator::new(LOG_INV_RATE)?.aggregate(&signed_messages)?;
    aggregation.verify()?;
    assert!(!aggregation.verifies_without_last_claim());
    let claims: Vec<_> = aggregation.claims().collect();
    assert_eq!(claims.len(), signed_messages.len());
    for signed_message in &signed_messages {
        assert!(claims.contains(&(*signed_message.public_key(), *signed_message.message())));
    }
    Ok(())
}

#[test]
fn host_refuses_every_rejected_vector_with_well_formed_bytes_before_proving() -> Result<(), Box<dyn Error>> {
    let aggregator = LeanVmAggregator::new(LOG_INV_RATE)?;
    for vector in vectors_with_verdict(ExpectedVerdict::Rejected)? {
        let Ok(signed_message) = signed_message(&vector) else {
            continue;
        };
        let refusal = aggregator.aggregate(&[signed_message]);
        assert!(
            matches!(refusal, Err(LeanVmHostError::InvalidSignature { signature_index: 0 })),
            "test case {} ({})",
            vector.test_case_id(),
            vector.reason()
        );
    }
    Ok(())
}

#[test]
fn host_refuses_an_empty_aggregate() -> Result<(), Box<dyn Error>> {
    let refusal = LeanVmAggregator::new(LOG_INV_RATE)?.aggregate(&[]);
    assert!(matches!(refusal, Err(LeanVmHostError::NoSignatures)));
    Ok(())
}
