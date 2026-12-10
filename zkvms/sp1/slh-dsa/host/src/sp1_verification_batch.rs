use core::fmt;
use core::num::NonZeroU32;
use slh_dsa_circuit::VerificationRequest;

pub struct Sp1VerificationBatch {
    requests: Vec<VerificationRequest>,
    request_count: NonZeroU32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sp1VerificationBatchError {
    Empty,
    TooManyRequests { request_count: usize },
}

impl Sp1VerificationBatch {
    pub fn new(requests: Vec<VerificationRequest>) -> Result<Self, Sp1VerificationBatchError> {
        let request_count = u32::try_from(requests.len()).map_err(|_| Sp1VerificationBatchError::TooManyRequests { request_count: requests.len() })?;
        let request_count = NonZeroU32::new(request_count).ok_or(Sp1VerificationBatchError::Empty)?;
        Ok(Self { requests, request_count })
    }

    #[must_use]
    pub fn requests(&self) -> &[VerificationRequest] {
        &self.requests
    }

    #[must_use]
    pub fn request_count(&self) -> NonZeroU32 {
        self.request_count
    }
}

impl fmt::Display for Sp1VerificationBatchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("a verification batch needs at least one request"),
            Self::TooManyRequests { request_count } => {
                write!(
                    formatter,
                    "a verification batch of {request_count} requests has more requests than the SP1 guest can count"
                )
            }
        }
    }
}

impl std::error::Error for Sp1VerificationBatchError {}

#[cfg(test)]
mod tests {
    use super::{Sp1VerificationBatch, Sp1VerificationBatchError};
    use slh_dsa_circuit::VerificationRequest;
    use std::error::Error;

    #[test]
    fn empty_batch_is_refused() {
        assert_eq!(Sp1VerificationBatch::new(Vec::new()).err(), Some(Sp1VerificationBatchError::Empty));
    }

    #[test]
    fn batch_keeps_its_requests_in_order_and_counts_them() -> Result<(), Box<dyn Error>> {
        let first_request = VerificationRequest::new(vec![1], vec![2], vec![3], vec![4])?;
        let second_request = VerificationRequest::new(vec![5], vec![6], vec![7], vec![8])?;
        let batch = Sp1VerificationBatch::new(vec![first_request.clone(), second_request.clone()])?;
        assert_eq!(batch.requests(), [first_request, second_request]);
        assert_eq!(batch.request_count().get(), 2);
        Ok(())
    }
}
