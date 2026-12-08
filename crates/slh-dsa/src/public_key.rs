use crate::parameter_set::{HashNode, ParameterSet};
use core::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey<Parameters: ParameterSet> {
    seed: Parameters::Node,
    root: Parameters::Node,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKeyLengthError {
    expected_byte_length: usize,
    actual_byte_length: usize,
}

impl<Parameters: ParameterSet> PublicKey<Parameters> {
    pub fn from_bytes(encoded: &[u8]) -> Result<Self, PublicKeyLengthError> {
        let length_error = PublicKeyLengthError {
            expected_byte_length: Parameters::PUBLIC_KEY_BYTE_LENGTH,
            actual_byte_length: encoded.len(),
        };
        if encoded.len() != Parameters::PUBLIC_KEY_BYTE_LENGTH {
            return Err(length_error);
        }
        let (seed_bytes, root_bytes) = encoded.split_at(Parameters::NODE_BYTE_LENGTH);
        Ok(Self {
            seed: Parameters::Node::from_le_bytes(seed_bytes),
            root: Parameters::Node::from_le_bytes(root_bytes),
        })
    }

    pub(crate) fn seed(&self) -> &Parameters::Node {
        &self.seed
    }

    pub(crate) fn root(&self) -> &Parameters::Node {
        &self.root
    }
}

impl fmt::Display for PublicKeyLengthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "public key has {} bytes; the parameter set needs {} bytes",
            self.actual_byte_length, self.expected_byte_length
        )
    }
}

impl core::error::Error for PublicKeyLengthError {}

#[cfg(test)]
mod tests {
    use super::PublicKey;
    use crate::parameter_set::HashNode;
    use crate::shake_128s_simple::Shake128sSimple;
    use std::boxed::Box;
    use std::error::Error;

    #[test]
    fn public_key_splits_into_seed_then_root() -> Result<(), Box<dyn Error>> {
        let encoded = const_hex::decode_to_array::<_, 32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")?;
        let public_key = PublicKey::<Shake128sSimple>::from_bytes(&encoded)?;
        assert_eq!(
            public_key.seed(),
            &<[u64; 2]>::from_le_bytes(&const_hex::decode("000102030405060708090a0b0c0d0e0f")?)
        );
        assert_eq!(
            public_key.root(),
            &<[u64; 2]>::from_le_bytes(&const_hex::decode("101112131415161718191a1b1c1d1e1f")?)
        );
        Ok(())
    }

    #[test]
    fn public_key_with_wrong_length_is_rejected() {
        assert!(PublicKey::<Shake128sSimple>::from_bytes(&[0; 31]).is_err());
        assert!(PublicKey::<Shake128sSimple>::from_bytes(&[0; 33]).is_err());
    }
}
