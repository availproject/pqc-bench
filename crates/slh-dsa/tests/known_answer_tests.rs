use slh_dsa::{NativeKeccak, PublicKey, Shake128sSimple, Signature};
use slh_dsa_kat::KnownAnswerVector;
use std::error::Error;

struct VerificationCandidate {
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

impl VerificationCandidate {
    fn from_vector(vector: &KnownAnswerVector) -> Self {
        Self {
            public_key: vector.public_key().to_vec(),
            message: vector.message().to_vec(),
            signature: vector.signature().to_vec(),
        }
    }

    fn first_vector() -> Result<Self, Box<dyn Error>> {
        let vectors = KnownAnswerVector::shake_128s_simple()?;
        Ok(Self::from_vector(vectors.first().ok_or("no vectors")?))
    }

    fn verifies(&self) -> Result<bool, Box<dyn Error>> {
        let public_key = PublicKey::<Shake128sSimple>::from_bytes(&self.public_key)?;
        let signature = Signature::<Shake128sSimple>::from_bytes(&self.signature)?;
        Ok(public_key.verify(&self.message, &signature, NativeKeccak::new()))
    }
}

#[test]
fn every_shake_128s_simple_vector_verifies() -> Result<(), Box<dyn Error>> {
    for (vector_number, vector) in KnownAnswerVector::shake_128s_simple()?.iter().enumerate() {
        assert!(VerificationCandidate::from_vector(vector).verifies()?, "vector {vector_number} must verify");
    }
    Ok(())
}

#[test]
fn modified_message_is_rejected() -> Result<(), Box<dyn Error>> {
    let mut candidate = VerificationCandidate::first_vector()?;
    let first_byte = candidate.message.first_mut().ok_or("empty message")?;
    *first_byte ^= 1;
    assert!(!candidate.verifies()?);
    Ok(())
}

#[test]
fn modified_signature_is_rejected_in_every_part() -> Result<(), Box<dyn Error>> {
    let randomizer_position = 0;
    let fors_position = 16 + 100;
    let hypertree_position = 7855;
    for position in [randomizer_position, fors_position, hypertree_position] {
        let mut candidate = VerificationCandidate::first_vector()?;
        let byte = candidate.signature.get_mut(position).ok_or("position outside signature")?;
        *byte ^= 0x80;
        assert!(!candidate.verifies()?, "change at byte {position} must be rejected");
    }
    Ok(())
}

#[test]
fn modified_public_key_root_is_rejected() -> Result<(), Box<dyn Error>> {
    let mut candidate = VerificationCandidate::first_vector()?;
    let last_root_byte = candidate.public_key.last_mut().ok_or("empty public key")?;
    *last_root_byte ^= 1;
    assert!(!candidate.verifies()?);
    Ok(())
}
