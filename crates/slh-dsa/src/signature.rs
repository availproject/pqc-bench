use crate::fors::ForsSignature;
use crate::hypertree::HypertreeSignature;
use crate::parameter_set::ParameterSet;
use core::fmt;

pub struct Signature<'signature, Parameters: ParameterSet> {
    randomizer: Parameters::Node,
    fors: ForsSignature<'signature, Parameters>,
    hypertree: HypertreeSignature<'signature, Parameters>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureLengthError {
    expected_byte_length: usize,
    actual_byte_length: usize,
}

impl<'signature, Parameters: ParameterSet> Signature<'signature, Parameters> {
    pub fn from_bytes(encoded: &'signature [u8]) -> Result<Self, SignatureLengthError> {
        let length_error = SignatureLengthError {
            expected_byte_length: Parameters::SIGNATURE_BYTE_LENGTH,
            actual_byte_length: encoded.len(),
        };
        let (randomizer_bytes, after_randomizer) = encoded.split_at_checked(Parameters::NODE_BYTE_LENGTH).ok_or(length_error)?;
        let (fors_bytes, hypertree_bytes) = after_randomizer.split_at_checked(Parameters::FORS_SIGNATURE_BYTE_LENGTH).ok_or(length_error)?;
        let mut randomizer = Parameters::Node::default();
        randomizer.as_mut().copy_from_slice(randomizer_bytes);
        Ok(Self {
            randomizer,
            fors: ForsSignature::new(fors_bytes).ok_or(length_error)?,
            hypertree: HypertreeSignature::new(hypertree_bytes).ok_or(length_error)?,
        })
    }

    pub(crate) fn randomizer(&self) -> &Parameters::Node {
        &self.randomizer
    }

    pub(crate) fn fors(&self) -> &ForsSignature<'signature, Parameters> {
        &self.fors
    }

    pub(crate) fn hypertree(&self) -> &HypertreeSignature<'signature, Parameters> {
        &self.hypertree
    }
}

impl fmt::Display for SignatureLengthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "signature has {} bytes; the parameter set needs {} bytes",
            self.actual_byte_length, self.expected_byte_length
        )
    }
}

impl core::error::Error for SignatureLengthError {}

#[cfg(test)]
mod tests {
    use super::Signature;
    use crate::shake_128s_simple::Shake128sSimple;

    #[test]
    fn signature_with_wrong_length_is_rejected() {
        assert!(Signature::<Shake128sSimple>::from_bytes(&[0; 7855]).is_err());
        assert!(Signature::<Shake128sSimple>::from_bytes(&[0; 7857]).is_err());
        assert!(Signature::<Shake128sSimple>::from_bytes(&[0; 7856]).is_ok());
    }
}
