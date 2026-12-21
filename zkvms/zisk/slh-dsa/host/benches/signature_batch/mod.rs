use slh_dsa::{NativeKeccak, Shake128s};
use slh_dsa_circuit::{Verdict, VerificationClaimDigest, VerificationRequest};
use slh_dsa_kat::{ExpectedVerdict, SignatureInterface, SignatureVerificationVector};
use std::error::Error;

pub(crate) const SIGNATURE_COUNT: u32 = 100;

/// `SIGNATURE_COUNT` signatures that must verify. It repeats the known answer vectors, because only a few of them must verify.
pub(crate) struct SignatureBatch {
    requests: Vec<VerificationRequest>,
    expected_claim: VerificationClaimDigest,
}

impl SignatureBatch {
    pub(crate) fn new() -> Result<Self, Box<dyn Error>> {
        let mut distinct_requests = Vec::new();
        for vector in SignatureVerificationVector::slh_dsa_shake_128s()? {
            let SignatureInterface::External { context } = vector.interface().clone() else {
                continue;
            };
            if vector.expected_verdict() == ExpectedVerdict::Accepted {
                distinct_requests.push(VerificationRequest::new(
                    vector.public_key().to_vec(),
                    vector.message().to_vec(),
                    context,
                    vector.signature().to_vec(),
                )?);
            }
        }
        let requests: Vec<_> = distinct_requests.into_iter().cycle().take(usize::try_from(SIGNATURE_COUNT)?).collect();
        let claims: Vec<_> = requests
            .iter()
            .map(|request| VerificationClaimDigest::new(&request.clone().evaluate::<Shake128s, NativeKeccak>(NativeKeccak::new()), NativeKeccak::new()))
            .collect();
        let expected_claim = VerificationClaimDigest::aggregate(&claims, NativeKeccak::new());
        if requests.is_empty() || expected_claim.verdict() != Verdict::Accepted {
            return Err("the batch has no signatures, or has a signature that does not verify".into());
        }
        Ok(Self { requests, expected_claim })
    }

    pub(crate) fn requests(&self) -> &[VerificationRequest] {
        &self.requests
    }

    pub(crate) fn check(&self, claim: &VerificationClaimDigest) -> Result<(), Box<dyn Error>> {
        if claim == &self.expected_claim {
            Ok(())
        } else {
            Err("the claim digest of the ZisK guest differs from the native one".into())
        }
    }
}
