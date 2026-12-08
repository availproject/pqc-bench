use slh_dsa::{Context, NativeKeccak, PublicKey, Shake128sSimple, Signature};
use slh_dsa_kat::{ExpectedVerdict, SignatureInterface, SignatureVerificationVector};
use std::error::Error;

struct VerificationCandidate {
    interface: SignatureInterface,
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

impl VerificationCandidate {
    fn from_vector(vector: &SignatureVerificationVector) -> Self {
        Self {
            interface: vector.interface().clone(),
            public_key: vector.public_key().to_vec(),
            message: vector.message().to_vec(),
            signature: vector.signature().to_vec(),
        }
    }

    fn first_accepted_external_vector() -> Result<Self, Box<dyn Error>> {
        let vectors = SignatureVerificationVector::slh_dsa_shake_128s()?;
        let vector = vectors
            .iter()
            .find(|vector| matches!(vector.interface(), SignatureInterface::External { .. }) && vector.expected_verdict() == ExpectedVerdict::Accepted)
            .ok_or("no accepted external vector")?;
        Ok(Self::from_vector(vector))
    }

    fn verdict(&self) -> ExpectedVerdict {
        let (Ok(public_key), Ok(signature)) = (
            PublicKey::<Shake128sSimple>::from_bytes(&self.public_key),
            Signature::<Shake128sSimple>::from_bytes(&self.signature),
        ) else {
            return ExpectedVerdict::Rejected;
        };
        let is_valid = match &self.interface {
            SignatureInterface::Internal => public_key.verify_internal(&self.message, &signature, NativeKeccak::new()),
            SignatureInterface::External { context } => {
                Context::new(context).is_ok_and(|context| public_key.verify(&self.message, context, &signature, NativeKeccak::new()))
            }
        };
        if is_valid { ExpectedVerdict::Accepted } else { ExpectedVerdict::Rejected }
    }
}

#[test]
fn every_vector_gives_expected_verdict() -> Result<(), Box<dyn Error>> {
    for vector in SignatureVerificationVector::slh_dsa_shake_128s()? {
        assert_eq!(
            VerificationCandidate::from_vector(&vector).verdict(),
            vector.expected_verdict(),
            "test case {} ({})",
            vector.test_case_id(),
            vector.reason()
        );
    }
    Ok(())
}

#[test]
fn modified_context_is_rejected() -> Result<(), Box<dyn Error>> {
    let mut candidate = VerificationCandidate::first_accepted_external_vector()?;
    let SignatureInterface::External { context } = &mut candidate.interface else {
        return Err("vector is not external".into());
    };
    let first_context_byte = context.first_mut().ok_or("empty context")?;
    *first_context_byte ^= 1;
    assert_eq!(candidate.verdict(), ExpectedVerdict::Rejected);
    Ok(())
}

#[test]
fn external_signature_is_rejected_by_internal_interface() -> Result<(), Box<dyn Error>> {
    let mut candidate = VerificationCandidate::first_accepted_external_vector()?;
    candidate.interface = SignatureInterface::Internal;
    assert_eq!(candidate.verdict(), ExpectedVerdict::Rejected);
    Ok(())
}

#[test]
fn modified_public_key_root_is_rejected() -> Result<(), Box<dyn Error>> {
    let mut candidate = VerificationCandidate::first_accepted_external_vector()?;
    let last_root_byte = candidate.public_key.last_mut().ok_or("empty public key")?;
    *last_root_byte ^= 1;
    assert_eq!(candidate.verdict(), ExpectedVerdict::Rejected);
    Ok(())
}
