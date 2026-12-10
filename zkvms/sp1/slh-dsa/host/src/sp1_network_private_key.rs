use core::fmt;
use sp1_sdk::network::Address;
use sp1_sdk::network::signer::NetworkSigner;
use std::env::{self, VarError};

pub const NETWORK_PRIVATE_KEY_VARIABLE: &str = "NETWORK_PRIVATE_KEY";

pub struct NetworkPrivateKey {
    hex_encoded_key: String,
    requester_address: Address,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkPrivateKeyError {
    NotSet,
    NotUnicode,
    Empty,
    Malformed { reason: String },
}

impl NetworkPrivateKey {
    pub fn from_environment() -> Result<Self, NetworkPrivateKeyError> {
        match env::var(NETWORK_PRIVATE_KEY_VARIABLE) {
            Ok(hex_encoded_key) => Self::parse(&hex_encoded_key),
            Err(VarError::NotPresent) => Err(NetworkPrivateKeyError::NotSet),
            Err(VarError::NotUnicode(_)) => Err(NetworkPrivateKeyError::NotUnicode),
        }
    }

    pub fn parse(hex_encoded_key: &str) -> Result<Self, NetworkPrivateKeyError> {
        let trimmed_key = hex_encoded_key.trim();
        if trimmed_key.is_empty() {
            return Err(NetworkPrivateKeyError::Empty);
        }
        let signer = NetworkSigner::local(trimmed_key).map_err(|source| NetworkPrivateKeyError::Malformed { reason: source.to_string() })?;
        Ok(Self {
            hex_encoded_key: trimmed_key.to_owned(),
            requester_address: signer.address(),
        })
    }

    #[must_use]
    pub fn requester_address(&self) -> Address {
        self.requester_address
    }

    #[must_use]
    pub fn as_hex(&self) -> &str {
        &self.hex_encoded_key
    }
}

impl fmt::Debug for NetworkPrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NetworkPrivateKey")
            .field("requester_address", &self.requester_address)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for NetworkPrivateKeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSet => write!(
                formatter,
                "{NETWORK_PRIVATE_KEY_VARIABLE} is not set; export the private key of the requester account before a network proof request"
            ),
            Self::NotUnicode => write!(formatter, "{NETWORK_PRIVATE_KEY_VARIABLE} is not valid Unicode"),
            Self::Empty => write!(formatter, "{NETWORK_PRIVATE_KEY_VARIABLE} is empty"),
            Self::Malformed { reason } => write!(formatter, "{NETWORK_PRIVATE_KEY_VARIABLE} is not a valid secp256k1 private key: {reason}"),
        }
    }
}

impl std::error::Error for NetworkPrivateKeyError {}

#[cfg(test)]
mod tests {
    use super::{NetworkPrivateKey, NetworkPrivateKeyError};
    use sp1_sdk::network::Address;
    use std::error::Error;

    const PUBLIC_TEST_PRIVATE_KEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    const PUBLIC_TEST_REQUESTER_ADDRESS: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

    #[test]
    fn valid_private_key_gives_its_requester_address() -> Result<(), Box<dyn Error>> {
        let private_key = NetworkPrivateKey::parse(PUBLIC_TEST_PRIVATE_KEY)?;
        assert_eq!(private_key.requester_address(), PUBLIC_TEST_REQUESTER_ADDRESS.parse::<Address>()?);
        Ok(())
    }

    #[test]
    fn private_key_without_hex_prefix_is_accepted() -> Result<(), Box<dyn Error>> {
        let unprefixed_key = PUBLIC_TEST_PRIVATE_KEY.trim_start_matches("0x");
        let private_key = NetworkPrivateKey::parse(unprefixed_key)?;
        assert_eq!(private_key.requester_address(), PUBLIC_TEST_REQUESTER_ADDRESS.parse::<Address>()?);
        Ok(())
    }

    #[test]
    fn surrounding_whitespace_is_ignored() -> Result<(), Box<dyn Error>> {
        let private_key = NetworkPrivateKey::parse(&format!("  {PUBLIC_TEST_PRIVATE_KEY}\n"))?;
        assert_eq!(private_key.requester_address(), PUBLIC_TEST_REQUESTER_ADDRESS.parse::<Address>()?);
        Ok(())
    }

    #[test]
    fn empty_private_key_is_refused() {
        assert_eq!(NetworkPrivateKey::parse("  ").err(), Some(NetworkPrivateKeyError::Empty));
    }

    #[test]
    fn malformed_private_key_is_refused() {
        let parsed = NetworkPrivateKey::parse("0x1234");
        assert!(matches!(parsed, Err(NetworkPrivateKeyError::Malformed { .. })));
    }

    #[test]
    fn debug_output_does_not_contain_the_private_key() -> Result<(), Box<dyn Error>> {
        let private_key = NetworkPrivateKey::parse(PUBLIC_TEST_PRIVATE_KEY)?;
        let debug_output = format!("{private_key:?}");
        assert!(!debug_output.contains(PUBLIC_TEST_PRIVATE_KEY.trim_start_matches("0x")));
        Ok(())
    }
}
