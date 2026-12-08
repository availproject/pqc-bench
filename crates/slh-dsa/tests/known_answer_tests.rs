use slh_dsa::{NativeKeccak, PublicKey, Shake128sSimple, Signature};
use slh_dsa_kat::{ExpectedVerdict, SignatureInterface, SignatureVerificationVector};
use std::error::Error;

struct VerificationCandidate {
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

impl VerificationCandidate {
    fn from_vector(vector: &SignatureVerificationVector) -> Self {
        Self {
            public_key: vector.public_key().to_vec(),
            message: vector.message().to_vec(),
            signature: vector.signature().to_vec(),
        }
    }

    fn first_accepted_internal_vector() -> Result<Self, Box<dyn Error>> {
        let vectors = SignatureVerificationVector::slh_dsa_shake_128s()?;
        let vector = vectors
            .iter()
            .find(|vector| vector.interface() == &SignatureInterface::Internal && vector.expected_verdict() == ExpectedVerdict::Accepted)
            .ok_or("no accepted internal vector")?;
        Ok(Self::from_vector(vector))
    }

    fn verdict(&self) -> ExpectedVerdict {
        let (Ok(public_key), Ok(signature)) = (
            PublicKey::<Shake128sSimple>::from_bytes(&self.public_key),
            Signature::<Shake128sSimple>::from_bytes(&self.signature),
        ) else {
            return ExpectedVerdict::Rejected;
        };
        if public_key.verify(&self.message, &signature, NativeKeccak::new()) {
            ExpectedVerdict::Accepted
        } else {
            ExpectedVerdict::Rejected
        }
    }
}

#[test]
fn every_internal_interface_vector_gives_expected_verdict() -> Result<(), Box<dyn Error>> {
    let vectors = SignatureVerificationVector::slh_dsa_shake_128s()?;
    for vector in vectors.iter().filter(|vector| vector.interface() == &SignatureInterface::Internal) {
        assert_eq!(
            VerificationCandidate::from_vector(vector).verdict(),
            vector.expected_verdict(),
            "test case {} ({})",
            vector.test_case_id(),
            vector.reason()
        );
    }
    Ok(())
}

#[test]
fn modified_public_key_root_is_rejected() -> Result<(), Box<dyn Error>> {
    let mut candidate = VerificationCandidate::first_accepted_internal_vector()?;
    let last_root_byte = candidate.public_key.last_mut().ok_or("empty public key")?;
    *last_root_byte ^= 1;
    assert_eq!(candidate.verdict(), ExpectedVerdict::Rejected);
    Ok(())
}
