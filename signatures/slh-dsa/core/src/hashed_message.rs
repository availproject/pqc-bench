use crate::context::Context;
use crate::keccak::KeccakPermutation;
use crate::shake256::Shake256Absorber;

const PURE_SIGNATURE_DOMAIN_SEPARATOR: u8 = 0;

#[derive(Clone, Copy, Debug)]
pub(crate) enum HashedMessage<'message> {
    Internal { message: &'message [u8] },
    Pure { context: Context<'message>, message: &'message [u8] },
}

impl HashedMessage<'_> {
    pub(crate) fn absorb_into<Permutation: KeccakPermutation>(&self, absorber: &mut Shake256Absorber<Permutation>) {
        match self {
            Self::Internal { message } => absorber.absorb(message),
            Self::Pure { context, message } => {
                absorber.absorb(&[PURE_SIGNATURE_DOMAIN_SEPARATOR, context.byte_length()]);
                absorber.absorb(context.as_bytes());
                absorber.absorb(message);
            }
        }
    }
}

#[cfg(all(test, feature = "native-keccak"))]
mod tests {
    use super::HashedMessage;
    use crate::context::Context;
    use crate::native_keccak::NativeKeccak;
    use crate::shake256::Shake256Absorber;
    use std::boxed::Box;
    use std::error::Error;

    const OUTPUT_BYTE_LENGTH: usize = 32;

    struct AbsorbedOutput {
        bytes: [u8; OUTPUT_BYTE_LENGTH],
    }

    impl AbsorbedOutput {
        fn from_hashed_message(hashed_message: &HashedMessage<'_>) -> Self {
            let mut absorber = Shake256Absorber::new(NativeKeccak::new());
            hashed_message.absorb_into(&mut absorber);
            Self::from_absorber(absorber)
        }

        fn from_bytes(input: &[u8]) -> Self {
            let mut absorber = Shake256Absorber::new(NativeKeccak::new());
            absorber.absorb(input);
            Self::from_absorber(absorber)
        }

        fn from_absorber(absorber: Shake256Absorber<NativeKeccak>) -> Self {
            let mut bytes = [0u8; OUTPUT_BYTE_LENGTH];
            absorber.finalize().squeeze(&mut bytes);
            Self { bytes }
        }
    }

    #[test]
    fn pure_message_is_prefixed_by_zero_then_context_length_then_context() -> Result<(), Box<dyn Error>> {
        let context = Context::new(b"abc")?;
        let hashed_message = HashedMessage::Pure { context, message: b"xyz" };
        assert_eq!(
            AbsorbedOutput::from_hashed_message(&hashed_message).bytes,
            AbsorbedOutput::from_bytes(b"\x00\x03abcxyz").bytes
        );
        Ok(())
    }

    #[test]
    fn internal_message_is_absorbed_without_prefix() {
        let hashed_message = HashedMessage::Internal { message: b"xyz" };
        assert_eq!(
            AbsorbedOutput::from_hashed_message(&hashed_message).bytes,
            AbsorbedOutput::from_bytes(b"xyz").bytes
        );
    }
}
