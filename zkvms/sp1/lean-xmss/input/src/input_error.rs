use core::fmt;

/// Why a guest input's bytes do not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputError {
    /// The bytes are not the SCALE encoding of the input's tuple, or have bytes left after it.
    Encoding,
    /// A public key has the wrong length.
    PublicKey,
    /// A signature has the wrong length.
    Signature,
    /// A digest item has a type byte that `sp_runtime` does not define.
    DigestItem { type_byte: u8 },
}

impl fmt::Display for InputError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encoding => write!(formatter, "input is not the SCALE encoding of its tuple"),
            Self::PublicKey => write!(formatter, "input has a leanXMSS public key of the wrong length"),
            Self::Signature => write!(formatter, "input has a leanXMSS signature of the wrong length"),
            Self::DigestItem { type_byte } => write!(formatter, "input has a digest item of unknown type {type_byte}"),
        }
    }
}

impl core::error::Error for InputError {}
