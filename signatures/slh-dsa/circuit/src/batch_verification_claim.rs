use crate::verification_claim::PublicValuesDecodingError;
use crate::verification_claim_digest::{CLAIM_DIGEST_PUBLIC_VALUES_BYTE_LENGTH, VerificationClaimDigest};
use alloc::vec::Vec;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchVerificationClaim {
    claim_digests: Vec<VerificationClaimDigest>,
}

impl BatchVerificationClaim {
    #[must_use]
    pub fn new(claim_digests: Vec<VerificationClaimDigest>) -> Self {
        Self { claim_digests }
    }

    pub fn from_public_values(public_values: &[u8]) -> Result<Self, PublicValuesDecodingError> {
        let (encoded_digests, trailing_bytes) = public_values.as_chunks::<CLAIM_DIGEST_PUBLIC_VALUES_BYTE_LENGTH>();
        if !trailing_bytes.is_empty() {
            return Err(PublicValuesDecodingError::TrailingClaimDigestBytes {
                trailing_byte_length: trailing_bytes.len(),
            });
        }
        let claim_digests = encoded_digests
            .iter()
            .map(|encoded_digest| VerificationClaimDigest::from_public_values(encoded_digest))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { claim_digests })
    }

    #[must_use]
    pub fn to_public_values(&self) -> Vec<u8> {
        self.claim_digests.iter().flat_map(VerificationClaimDigest::to_public_values).collect()
    }

    #[must_use]
    pub fn claim_digests(&self) -> &[VerificationClaimDigest] {
        &self.claim_digests
    }
}

#[cfg(test)]
mod tests {
    use super::BatchVerificationClaim;
    use crate::verification_claim::{PublicValuesDecodingError, Verdict};
    use crate::verification_claim_digest::{CLAIM_DIGEST_PUBLIC_VALUES_BYTE_LENGTH, VerificationClaimDigest};
    use crate::verification_request::VerificationRequest;
    use slh_dsa::{NativeKeccak, Shake128s};
    use slh_dsa_kat::{SignatureInterface, SignatureVerificationVector};
    use std::boxed::Box;
    use std::error::Error;
    use std::vec::Vec;

    struct ExternalVectorBatch {
        claim_digests: Vec<VerificationClaimDigest>,
    }

    impl ExternalVectorBatch {
        fn new() -> Result<Self, Box<dyn Error>> {
            let mut claim_digests = Vec::new();
            for vector in SignatureVerificationVector::slh_dsa_shake_128s()? {
                let SignatureInterface::External { context } = vector.interface().clone() else {
                    continue;
                };
                let request = VerificationRequest::new(vector.public_key().to_vec(), vector.message().to_vec(), context, vector.signature().to_vec())?;
                let claim = request.evaluate::<Shake128s, NativeKeccak>(NativeKeccak::new());
                claim_digests.push(VerificationClaimDigest::new(&claim, NativeKeccak::new()));
            }
            Ok(Self { claim_digests })
        }
    }

    #[test]
    fn batch_claim_survives_public_values_round_trip_in_order() -> Result<(), Box<dyn Error>> {
        let batch = BatchVerificationClaim::new(ExternalVectorBatch::new()?.claim_digests);
        assert!(batch.claim_digests().iter().any(|digest| digest.verdict() == Verdict::Accepted));
        assert!(batch.claim_digests().iter().any(|digest| digest.verdict() == Verdict::Rejected));
        assert_eq!(BatchVerificationClaim::from_public_values(&batch.to_public_values())?, batch);
        Ok(())
    }

    #[test]
    fn batch_public_values_are_the_concatenated_claim_digests() -> Result<(), Box<dyn Error>> {
        let claim_digests = ExternalVectorBatch::new()?.claim_digests;
        let expected: Vec<u8> = claim_digests.iter().flat_map(VerificationClaimDigest::to_public_values).collect();
        assert_eq!(BatchVerificationClaim::new(claim_digests).to_public_values(), expected);
        Ok(())
    }

    #[test]
    fn empty_public_values_give_an_empty_batch() -> Result<(), Box<dyn Error>> {
        assert_eq!(BatchVerificationClaim::from_public_values(&[])?, BatchVerificationClaim::new(Vec::new()));
        Ok(())
    }

    #[test]
    fn public_values_with_a_partial_claim_digest_are_rejected() -> Result<(), Box<dyn Error>> {
        let mut public_values = BatchVerificationClaim::new(ExternalVectorBatch::new()?.claim_digests).to_public_values();
        public_values.truncate(public_values.len() - 1);
        let decoded = BatchVerificationClaim::from_public_values(&public_values);
        assert_eq!(
            decoded,
            Err(PublicValuesDecodingError::TrailingClaimDigestBytes {
                trailing_byte_length: CLAIM_DIGEST_PUBLIC_VALUES_BYTE_LENGTH - 1
            })
        );
        Ok(())
    }

    #[test]
    fn unknown_verdict_byte_in_any_claim_digest_is_rejected() -> Result<(), Box<dyn Error>> {
        let mut public_values = [1; 2 * CLAIM_DIGEST_PUBLIC_VALUES_BYTE_LENGTH];
        let second_verdict_byte = public_values
            .get_mut(CLAIM_DIGEST_PUBLIC_VALUES_BYTE_LENGTH)
            .ok_or("public values have no second claim digest")?;
        *second_verdict_byte = 2;
        let decoded = BatchVerificationClaim::from_public_values(&public_values);
        assert_eq!(decoded, Err(PublicValuesDecodingError::UnknownVerdict { verdict_byte: 2 }));
        Ok(())
    }
}
