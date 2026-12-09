use core::fmt;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Context<'context> {
    bytes: &'context [u8],
    byte_length: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContextLengthError {
    actual_byte_length: usize,
}

impl<'context> Context<'context> {
    pub fn new(bytes: &'context [u8]) -> Result<Self, ContextLengthError> {
        let byte_length = u8::try_from(bytes.len()).map_err(|_| ContextLengthError {
            actual_byte_length: bytes.len(),
        })?;
        Ok(Self { bytes, byte_length })
    }

    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    pub(crate) fn as_bytes(&self) -> &'context [u8] {
        self.bytes
    }

    #[must_use]
    pub fn byte_length(&self) -> u8 {
        self.byte_length
    }
}

impl fmt::Display for ContextLengthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "context has {} bytes; FIPS 205 permits at most {} bytes",
            self.actual_byte_length,
            u8::MAX
        )
    }
}

impl core::error::Error for ContextLengthError {}

#[cfg(test)]
mod tests {
    use super::Context;
    use std::boxed::Box;
    use std::error::Error;

    const LONGEST_CONTEXT_BYTE_LENGTH: usize = 255;

    #[test]
    fn context_of_255_bytes_is_accepted_with_its_length() -> Result<(), Box<dyn Error>> {
        let bytes = [7u8; LONGEST_CONTEXT_BYTE_LENGTH];
        let context = Context::new(&bytes)?;
        assert_eq!(context.byte_length(), u8::MAX);
        assert_eq!(context.as_bytes(), bytes.as_slice());
        Ok(())
    }

    #[test]
    fn context_of_256_bytes_is_rejected() {
        assert!(Context::new(&[7u8; LONGEST_CONTEXT_BYTE_LENGTH + 1]).is_err());
    }

    #[test]
    fn empty_context_has_zero_length() {
        assert_eq!(Context::empty().byte_length(), 0);
        assert_eq!(Context::empty().as_bytes(), b"");
    }
}
