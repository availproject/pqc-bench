use crate::committed_context::CommittedContext;
use crate::verification_claim::{Verdict, VerificationClaim};
use alloc::vec::Vec;
use slh_dsa::{Context, ContextLengthError, KeccakPermutation, ParameterSet, PublicKey, Signature};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationRequest {
    public_key: Vec<u8>,
    message: Vec<u8>,
    context: CommittedContext,
    signature: Vec<u8>,
}

impl VerificationRequest {
    pub fn new(public_key: Vec<u8>, message: Vec<u8>, context: Vec<u8>, signature: Vec<u8>) -> Result<Self, ContextLengthError> {
        Ok(Self {
            public_key,
            message,
            context: CommittedContext::new(context)?,
            signature,
        })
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
    pub fn context(&self) -> &[u8] {
        self.context.as_bytes()
    }

    #[must_use]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    #[must_use]
    pub fn evaluate<Parameters: ParameterSet, Permutation: KeccakPermutation>(self, permutation: Permutation) -> VerificationClaim {
        let verdict = self.verdict::<Parameters, Permutation>(permutation);
        VerificationClaim::new(verdict, self.public_key, self.context, self.message)
    }

    fn verdict<Parameters: ParameterSet, Permutation: KeccakPermutation>(&self, permutation: Permutation) -> Verdict {
        let Ok(public_key) = PublicKey::<Parameters>::from_bytes(&self.public_key) else {
            return Verdict::Rejected;
        };
        let Ok(signature) = Signature::<Parameters>::from_bytes(&self.signature) else {
            return Verdict::Rejected;
        };
        let Ok(context) = Context::new(self.context.as_bytes()) else {
            return Verdict::Rejected;
        };
        if public_key.verify(&self.message, context, &signature, permutation) {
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
    use std::vec::Vec;

    const TOO_LONG_CONTEXT_BYTE_LENGTH: usize = 256;

    struct RequestFixture {
        vector: SignatureVerificationVector,
        context: Vec<u8>,
    }

    impl RequestFixture {
        fn new() -> Result<Self, Box<dyn Error>> {
            let vector = SignatureVerificationVector::slh_dsa_shake_128s()?
                .into_iter()
                .find(|vector| matches!(vector.interface(), SignatureInterface::External { .. }) && vector.expected_verdict() == ExpectedVerdict::Accepted)
                .ok_or("no accepted external vector")?;
            let SignatureInterface::External { context } = vector.interface().clone() else {
                return Err("vector is not external".into());
            };
            Ok(Self { vector, context })
        }

        fn request(&self) -> Result<VerificationRequest, Box<dyn Error>> {
            Ok(VerificationRequest::new(
                self.vector.public_key().to_vec(),
                self.vector.message().to_vec(),
                self.context.clone(),
                self.vector.signature().to_vec(),
            )?)
        }
    }

    #[test]
    fn valid_signature_gives_accepted_claim_with_public_key_context_and_message() -> Result<(), Box<dyn Error>> {
        let fixture = RequestFixture::new()?;
        let claim = fixture.request()?.evaluate::<Shake128sSimple, NativeKeccak>(NativeKeccak::new());
        assert_eq!(claim.verdict(), Verdict::Accepted);
        assert_eq!(claim.public_key(), fixture.vector.public_key());
        assert_eq!(claim.context(), fixture.context.as_slice());
        assert_eq!(claim.message(), fixture.vector.message());
        Ok(())
    }

    #[test]
    fn modified_context_gives_rejected_claim() -> Result<(), Box<dyn Error>> {
        let mut fixture = RequestFixture::new()?;
        fixture.context.push(0);
        let claim = fixture.request()?.evaluate::<Shake128sSimple, NativeKeccak>(NativeKeccak::new());
        assert_eq!(claim.verdict(), Verdict::Rejected);
        Ok(())
    }

    #[test]
    fn context_longer_than_255_bytes_is_refused() -> Result<(), Box<dyn Error>> {
        let mut fixture = RequestFixture::new()?;
        fixture.context = std::vec![0; TOO_LONG_CONTEXT_BYTE_LENGTH];
        assert!(fixture.request().is_err());
        Ok(())
    }

    #[test]
    fn truncated_signature_gives_rejected_claim() -> Result<(), Box<dyn Error>> {
        let fixture = RequestFixture::new()?;
        let mut signature = fixture.vector.signature().to_vec();
        signature.pop();
        let request = VerificationRequest::new(
            fixture.vector.public_key().to_vec(),
            fixture.vector.message().to_vec(),
            fixture.context.clone(),
            signature,
        )?;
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
        let request = VerificationRequest::new(
            public_key,
            fixture.vector.message().to_vec(),
            fixture.context.clone(),
            fixture.vector.signature().to_vec(),
        )?;
        assert_eq!(
            request.evaluate::<Shake128sSimple, NativeKeccak>(NativeKeccak::new()).verdict(),
            Verdict::Rejected
        );
        Ok(())
    }
}
