use slh_dsa::{NativeKeccak, Shake128s};
use slh_dsa_circuit::{Verdict, VerificationClaimDigest, VerificationRequest};
use slh_dsa_kat::{ExpectedVerdict, SignatureInterface, SignatureVerificationVector};
use slh_dsa_zisk_host::ZiskExecutor;
use std::error::Error;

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
fn guest_gives_expected_verdict_for_every_external_vector_and_commits_the_digest_of_its_inputs() -> Result<(), Box<dyn Error>> {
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
        let native_claim = request.evaluate::<Shake128s, NativeKeccak>(NativeKeccak::new());
        assert_eq!(
            execution.claim(),
            &VerificationClaimDigest::new(&native_claim, NativeKeccak::new()),
            "test case {}",
            vector.test_case_id()
        );
    }
    Ok(())
}
