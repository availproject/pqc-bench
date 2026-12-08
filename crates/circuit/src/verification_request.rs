use crate::verification_claim::{Verdict, VerificationClaim};
use alloc::vec::Vec;
use slh_dsa::{KeccakPermutation, ParameterSet, PublicKey, Signature};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationRequest {
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

impl VerificationRequest {
    #[must_use]
    pub fn new(public_key: Vec<u8>, message: Vec<u8>, signature: Vec<u8>) -> Self {
        Self {
            public_key,
            message,
            signature,
        }
    }

    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    #[must_use]
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    #[must_use]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    #[must_use]
    pub fn evaluate<Parameters: ParameterSet, Permutation: KeccakPermutation>(self, permutation: Permutation) -> VerificationClaim {
        let verdict = self.verdict::<Parameters, Permutation>(permutation);
        VerificationClaim::new(verdict, self.public_key, self.message)
    }

    fn verdict<Parameters: ParameterSet, Permutation: KeccakPermutation>(&self, permutation: Permutation) -> Verdict {
        let Ok(public_key) = PublicKey::<Parameters>::from_bytes(&self.public_key) else {
            return Verdict::Rejected;
        };
        let Ok(signature) = Signature::<Parameters>::from_bytes(&self.signature) else {
            return Verdict::Rejected;
        };
        if public_key.verify_internal(&self.message, &signature, permutation) {
            Verdict::Accepted
        } else {
            Verdict::Rejected
        }
    }
}

#[cfg(test)]
mod tests {
    use super::VerificationRequest;
    use crate::verification_claim::Verdict;
    use slh_dsa::{NativeKeccak, Shake128sSimple};
    use slh_dsa_kat::{ExpectedVerdict, SignatureInterface, SignatureVerificationVector};
    use std::boxed::Box;
    use std::error::Error;

    struct RequestFixture {
        vector: SignatureVerificationVector,
    }

    impl RequestFixture {
        fn new() -> Result<Self, Box<dyn Error>> {
            let vector = SignatureVerificationVector::slh_dsa_shake_128s()?
                .into_iter()
                .find(|vector| vector.interface() == &SignatureInterface::Internal && vector.expected_verdict() == ExpectedVerdict::Accepted)
                .ok_or("no accepted internal vector")?;
            Ok(Self { vector })
        }

        fn request(&self) -> VerificationRequest {
            VerificationRequest::new(
                self.vector.public_key().to_vec(),
                self.vector.message().to_vec(),
                self.vector.signature().to_vec(),
            )
        }
    }

    #[test]
    fn valid_signature_gives_accepted_claim_with_public_key_and_message() -> Result<(), Box<dyn Error>> {
        let fixture = RequestFixture::new()?;
        let claim = fixture.request().evaluate::<Shake128sSimple, NativeKeccak>(NativeKeccak::new());
        assert_eq!(claim.verdict(), Verdict::Accepted);
        assert_eq!(claim.public_key(), fixture.vector.public_key());
        assert_eq!(claim.message(), fixture.vector.message());
        Ok(())
    }

    #[test]
    fn truncated_signature_gives_rejected_claim() -> Result<(), Box<dyn Error>> {
        let fixture = RequestFixture::new()?;
        let mut signature = fixture.vector.signature().to_vec();
        signature.pop();
        let request = VerificationRequest::new(fixture.vector.public_key().to_vec(), fixture.vector.message().to_vec(), signature);
        assert_eq!(
            request.evaluate::<Shake128sSimple, NativeKeccak>(NativeKeccak::new()).verdict(),
            Verdict::Rejected
        );
        Ok(())
    }

    #[test]
    fn truncated_public_key_gives_rejected_claim() -> Result<(), Box<dyn Error>> {
        let fixture = RequestFixture::new()?;
        let mut public_key = fixture.vector.public_key().to_vec();
        public_key.pop();
        let request = VerificationRequest::new(public_key, fixture.vector.message().to_vec(), fixture.vector.signature().to_vec());
        assert_eq!(
            request.evaluate::<Shake128sSimple, NativeKeccak>(NativeKeccak::new()).verdict(),
            Verdict::Rejected
        );
        Ok(())
    }
}
