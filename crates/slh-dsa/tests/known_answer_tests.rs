use slh_dsa::{NativeKeccak, PublicKey, Shake128sSimple, Signature};
use std::error::Error;

const SHAKE_128S_SIMPLE_VECTORS: &str = include_str!("../../../kats/sphincs-shake-128s-simple.kat");
const EXPECTED_VECTOR_COUNT: usize = 100;

struct KnownAnswerVector {
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

impl KnownAnswerVector {
    fn parse(record: &str) -> Result<Self, Box<dyn Error>> {
        let field = |name: &str| -> Result<Vec<u8>, Box<dyn Error>> {
            let hex_value = record
                .lines()
                .find_map(|line| line.strip_prefix(name).and_then(|rest| rest.strip_prefix(" = ")))
                .ok_or_else(|| format!("record has no `{name}` field"))?;
            Ok(const_hex::decode(hex_value)?)
        };
        let mut public_key = field("pk_seed")?;
        public_key.extend(field("pk_root")?);
        Ok(Self {
            public_key,
            message: field("msg")?,
            signature: field("sig")?,
        })
    }

    fn parse_all(text: &str) -> Result<Vec<Self>, Box<dyn Error>> {
        text.split("\n\n").filter(|record| !record.trim().is_empty()).map(Self::parse).collect()
    }

    fn verifies(&self) -> Result<bool, Box<dyn Error>> {
        let public_key = PublicKey::<Shake128sSimple>::from_bytes(&self.public_key)?;
        let signature = Signature::<Shake128sSimple>::from_bytes(&self.signature)?;
        Ok(public_key.verify(&self.message, &signature, NativeKeccak::new()))
    }
}

#[test]
fn every_shake_128s_simple_vector_verifies() -> Result<(), Box<dyn Error>> {
    let vectors = KnownAnswerVector::parse_all(SHAKE_128S_SIMPLE_VECTORS)?;
    assert_eq!(vectors.len(), EXPECTED_VECTOR_COUNT);
    for (vector_number, vector) in vectors.iter().enumerate() {
        assert!(vector.verifies()?, "vector {vector_number} must verify");
    }
    Ok(())
}

#[test]
fn modified_message_is_rejected() -> Result<(), Box<dyn Error>> {
    for mut vector in KnownAnswerVector::parse_all(SHAKE_128S_SIMPLE_VECTORS)?.into_iter().take(4) {
        let first_byte = vector.message.first_mut().ok_or("empty message")?;
        *first_byte ^= 1;
        assert!(!vector.verifies()?);
    }
    Ok(())
}

#[test]
fn modified_signature_is_rejected_in_every_part() -> Result<(), Box<dyn Error>> {
    let vectors = KnownAnswerVector::parse_all(SHAKE_128S_SIMPLE_VECTORS)?;
    let vector = vectors.first().ok_or("no vectors")?;
    let randomizer_position = 0;
    let fors_position = 16 + 100;
    let hypertree_position = vector.signature.len() - 1;
    for position in [randomizer_position, fors_position, hypertree_position] {
        let mut modified = KnownAnswerVector {
            public_key: vector.public_key.clone(),
            message: vector.message.clone(),
            signature: vector.signature.clone(),
        };
        let byte = modified.signature.get_mut(position).ok_or("position outside signature")?;
        *byte ^= 0x80;
        assert!(!modified.verifies()?, "change at byte {position} must be rejected");
    }
    Ok(())
}

#[test]
fn modified_public_key_root_is_rejected() -> Result<(), Box<dyn Error>> {
    let mut vector = KnownAnswerVector::parse_all(SHAKE_128S_SIMPLE_VECTORS)?
        .into_iter()
        .next()
        .ok_or("no vectors")?;
    let last_root_byte = vector.public_key.last_mut().ok_or("empty public key")?;
    *last_root_byte ^= 1;
    assert!(!vector.verifies()?);
    Ok(())
}
