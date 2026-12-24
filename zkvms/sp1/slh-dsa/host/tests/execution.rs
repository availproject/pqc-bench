use slh_dsa::{NativeKeccak, Shake128s};
use slh_dsa_circuit::{BatchVerificationClaim, Verdict, VerificationClaimDigest, VerificationRequest};
use slh_dsa_kat::{ExpectedVerdict, SignatureInterface, SignatureVerificationVector};
use slh_dsa_sp1_host::{Sp1Executor, Sp1VerificationBatch};
use std::error::Error;

struct ExecutionFixture {
    executor: Sp1Executor<Shake128s>,
    vectors: Vec<SignatureVerificationVector>,
}

impl ExecutionFixture {
    fn new() -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            executor: Sp1Executor::new(),
            vectors: SignatureVerificationVector::slh_dsa_shake_128s()?
                .into_iter()
                .filter(|vector| matches!(vector.interface(), SignatureInterface::External { .. }))
                .collect(),
        })
    }

    fn requests(&self) -> Result<Vec<VerificationRequest>, Box<dyn Error>> {
        let mut requests = Vec::new();
        for vector in &self.vectors {
            let SignatureInterface::External { context } = vector.interface() else {
                return Err("vector is not external".into());
            };
            requests.push(VerificationRequest::new(
                vector.public_key().to_vec(),
                vector.message().to_vec(),
                context.clone(),
                vector.signature().to_vec(),
            )?);
        }
        Ok(requests)
    }
}

#[test]
fn guest_gives_expected_verdict_for_every_external_vector_and_commits_its_inputs() -> Result<(), Box<dyn Error>> {
    let fixture = ExecutionFixture::new()?;
    for vector in &fixture.vectors {
        let SignatureInterface::External { context } = vector.interface() else {
            return Err("vector is not external".into());
        };
        let request = VerificationRequest::new(
            vector.public_key().to_vec(),
            vector.message().to_vec(),
            context.clone(),
            vector.signature().to_vec(),
        )?;
        let execution = fixture.executor.execute(&request)?;
        let expected_verdict = match vector.expected_verdict() {
            ExpectedVerdict::Accepted => Verdict::Accepted,
            ExpectedVerdict::Rejected => Verdict::Rejected,
        };
        assert_eq!(
            execution.claim().verdict(),
            expected_verdict,
            "test case {} ({})",
            vector.test_case_id(),
            vector.reason()
        );
        assert_eq!(execution.claim().public_key(), vector.public_key());
        assert_eq!(execution.claim().context(), context.as_slice());
        assert_eq!(execution.claim().message(), vector.message());
    }
    Ok(())
}

#[test]
fn batch_guest_commits_the_native_claim_digest_of_every_external_vector_in_order() -> Result<(), Box<dyn Error>> {
    let fixture = ExecutionFixture::new()?;
    let requests = fixture.requests()?;
    let expected_claim = BatchVerificationClaim::new(
        requests
            .iter()
            .map(|request| {
                let claim = request.clone().evaluate::<Shake128s, NativeKeccak>(NativeKeccak::new());
                VerificationClaimDigest::new(&claim, NativeKeccak::new())
            })
            .collect(),
    );
    let execution = fixture.executor.execute_batch(&Sp1VerificationBatch::new(requests)?)?;
    assert_eq!(execution.claim(), &expected_claim);
    assert!(execution.claim().claim_digests().iter().any(|digest| digest.verdict() == Verdict::Accepted));
    assert!(execution.claim().claim_digests().iter().any(|digest| digest.verdict() == Verdict::Rejected));
    Ok(())
}
