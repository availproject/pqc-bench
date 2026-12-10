use crate::sp1_host_error::Sp1HostError;

/// The statement digest a guest committed: `None` for no public values, which the guest commits when its input does
/// not verify.
pub(crate) fn from_public_values(public_values: &[u8]) -> Result<Option<[u8; 32]>, Sp1HostError> {
    if public_values.is_empty() {
        return Ok(None);
    }
    <[u8; 32]>::try_from(public_values).map(Some).map_err(|_| Sp1HostError::PublicValues {
        byte_length: public_values.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::from_public_values;
    use crate::sp1_host_error::Sp1HostError;

    #[test]
    fn no_public_values_are_no_statement_and_32_bytes_are_one() {
        assert!(matches!(from_public_values(&[]), Ok(None)));
        assert!(matches!(from_public_values(&[7; 32]), Ok(Some(digest)) if digest == [7; 32]));
        assert!(matches!(from_public_values(&[7; 31]), Err(Sp1HostError::PublicValues { byte_length: 31 })));
    }
}
