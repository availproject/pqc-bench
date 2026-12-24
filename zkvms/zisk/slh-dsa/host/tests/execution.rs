use slh_dsa::{NativeKeccak, Shake128s};
use slh_dsa_circuit::{Verdict, VerificationClaimDigest, VerificationRequest};
use slh_dsa_kat::{ExpectedVerdict, SignatureInterface, SignatureVerificationVector};
use slh_dsa_zisk_host::ZiskExecutor;
use std::error::Error;
use std::slice::from_ref;

struct ExecutionFixture {
    executor: ZiskExecutor<Shake128s>,
    vectors: Vec<SignatureVerificationVector>,
}

impl ExecutionFixture {
    fn new() -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            executor: ZiskExecutor::new()?,
            vectors: SignatureVerificationVector::slh_dsa_shake_128s()?
                .into_iter()
                .filter(|vector| matches!(vector.interface(), SignatureInterface::External { .. }))
                .collect(),
        })
    }
}

#[test]
fn guest_gives_expected_verdict_for_every_external_vector_and_for_their_batch_and_commits_the_digest_of_its_inputs() -> Result<(), Box<dyn Error>> {
    let fixture = ExecutionFixture::new()?;
    let mut requests = Vec::new();
    let mut native_digests = Vec::new();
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
        let execution = fixture.executor.execute(from_ref(&request))?;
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
        let native_claim = request.clone().evaluate::<Shake128s, NativeKeccak>(NativeKeccak::new());
        let native_digest = VerificationClaimDigest::new(&native_claim, NativeKeccak::new());
        assert_eq!(
            execution.claim(),
            &VerificationClaimDigest::aggregate(&[native_digest], NativeKeccak::new()),
            "test case {}",
            vector.test_case_id()
        );
        requests.push(request);
        native_digests.push(native_digest);
    }
    let batch_execution = fixture.executor.execute(&requests)?;
    assert_eq!(
        batch_execution.claim(),
        &VerificationClaimDigest::aggregate(&native_digests, NativeKeccak::new())
    );
    assert_eq!(batch_execution.claim().verdict(), Verdict::Rejected);
    Ok(())
}
