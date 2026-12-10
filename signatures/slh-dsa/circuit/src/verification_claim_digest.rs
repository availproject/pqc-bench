use crate::verification_claim::{PublicValuesDecodingError, Verdict, VerificationClaim};
use slh_dsa::{KeccakPermutation, Shake256Absorber};

pub const INPUTS_DIGEST_BYTE_LENGTH: usize = 32;
pub const CLAIM_DIGEST_PUBLIC_VALUES_BYTE_LENGTH: usize = 1 + INPUTS_DIGEST_BYTE_LENGTH;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerificationClaimDigest {
    verdict: Verdict,
    inputs_digest: [u8; INPUTS_DIGEST_BYTE_LENGTH],
}

impl VerificationClaimDigest {
    #[must_use]
    pub fn new<Permutation: KeccakPermutation>(claim: &VerificationClaim, permutation: Permutation) -> Self {
        let public_values = claim.to_public_values();
        let inputs = public_values.split_first().map_or(&[][..], |(_, inputs)| inputs);
        let mut absorber = Shake256Absorber::new(permutation);
        absorber.absorb(inputs);
        let mut inputs_digest = [0; INPUTS_DIGEST_BYTE_LENGTH];
        absorber.finalize().squeeze(&mut inputs_digest);
        Self {
            verdict: claim.verdict(),
            inputs_digest,
        }
    }

    pub fn from_public_values(public_values: &[u8]) -> Result<Self, PublicValuesDecodingError> {
        let (verdict_byte, after_verdict) = public_values.split_first().ok_or(PublicValuesDecodingError::MissingVerdict)?;
        let (inputs_digest, _) = after_verdict
            .split_first_chunk::<INPUTS_DIGEST_BYTE_LENGTH>()
            .ok_or(PublicValuesDecodingError::TruncatedInputsDigest {
                actual_byte_length: after_verdict.len(),
            })?;
        Ok(Self {
            verdict: Verdict::from_byte(*verdict_byte)?,
            inputs_digest: *inputs_digest,
        })
    }

    #[must_use]
    pub fn to_public_values(&self) -> [u8; CLAIM_DIGEST_PUBLIC_VALUES_BYTE_LENGTH] {
        let mut public_values = [0; CLAIM_DIGEST_PUBLIC_VALUES_BYTE_LENGTH];
        let (verdict_byte, inputs_digest) = public_values.split_at_mut(1);
        verdict_byte.fill(self.verdict.to_byte());
        inputs_digest.copy_from_slice(&self.inputs_digest);
        public_values
    }

    #[must_use]
    pub fn verdict(&self) -> Verdict {
        self.verdict
    }

    #[must_use]
    pub fn inputs_digest(&self) -> &[u8; INPUTS_DIGEST_BYTE_LENGTH] {
        &self.inputs_digest
    }
}

#[cfg(test)]
mod tests {
    use super::{INPUTS_DIGEST_BYTE_LENGTH, VerificationClaimDigest};
    use crate::verification_claim::{PublicValuesDecodingError, Verdict, VerificationClaim};
    use crate::verification_request::VerificationRequest;
    use sha3::Shake256;
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    use slh_dsa::{NativeKeccak, Shake128s};
    use slh_dsa_kat::{SignatureInterface, SignatureVerificationVector};
    use std::boxed::Box;
    use std::error::Error;
    use std::vec::Vec;

    const ZERO_PADDED_PUBLIC_VALUES_BYTE_LENGTH: usize = 256;

    struct ExternalVectorClaim {
        claim: VerificationClaim,
        digest: VerificationClaimDigest,
    }

    impl ExternalVectorClaim {
        fn all() -> Result<Vec<Self>, Box<dyn Error>> {
            let mut claims = Vec::new();
            for vector in SignatureVerificationVector::slh_dsa_shake_128s()? {
                let SignatureInterface::External { context } = vector.interface().clone() else {
                    continue;
                };
                let request = VerificationRequest::new(vector.public_key().to_vec(), vector.message().to_vec(), context, vector.signature().to_vec())?;
                let claim = request.evaluate::<Shake128s, NativeKeccak>(NativeKeccak::new());
                let digest = VerificationClaimDigest::new(&claim, NativeKeccak::new());
                claims.push(Self { claim, digest });
            }
            Ok(claims)
        }
    }

    #[test]
    fn inputs_digest_is_shake256_of_the_claim_public_values_after_the_verdict() -> Result<(), Box<dyn Error>> {
        for ExternalVectorClaim { claim, digest } in ExternalVectorClaim::all()? {
            let public_values = claim.to_public_values();
            let (_, inputs) = public_values.split_first().ok_or("empty public values")?;
            let mut expected = [0; INPUTS_DIGEST_BYTE_LENGTH];
            let mut hasher = Shake256::default();
            hasher.update(inputs);
            hasher.finalize_xof().read(&mut expected);
            assert_eq!(digest.inputs_digest(), &expected);
            assert_eq!(digest.verdict(), claim.verdict());
        }
        Ok(())
    }

    #[test]
    fn claim_digest_survives_public_values_round_trip_with_zero_padding() -> Result<(), Box<dyn Error>> {
        for ExternalVectorClaim { digest, .. } in ExternalVectorClaim::all()? {
            let mut padded = digest.to_public_values().to_vec();
            padded.resize(ZERO_PADDED_PUBLIC_VALUES_BYTE_LENGTH, 0);
            assert_eq!(VerificationClaimDigest::from_public_values(&padded)?, digest);
        }
        Ok(())
    }

    #[test]
    fn public_values_shorter_than_inputs_digest_are_rejected() {
        let decoded = VerificationClaimDigest::from_public_values(&[1; 20]);
        assert_eq!(decoded, Err(PublicValuesDecodingError::TruncatedInputsDigest { actual_byte_length: 19 }));
    }

    #[test]
    fn unknown_verdict_byte_is_rejected() {
        let decoded = VerificationClaimDigest::from_public_values(&[2; 33]);
        assert_eq!(decoded, Err(PublicValuesDecodingError::UnknownVerdict { verdict_byte: 2 }));
    }

    #[test]
    fn rejected_verdict_is_byte_zero() -> Result<(), Box<dyn Error>> {
        let rejected = ExternalVectorClaim::all()?
            .into_iter()
            .find(|external| external.claim.verdict() == Verdict::Rejected)
            .ok_or("no rejected external vector")?;
        assert_eq!(rejected.digest.to_public_values().first(), Some(&0));
        Ok(())
    }
}
