use slh_dsa::Shake128sSimple;
use slh_dsa_circuit::{Verdict, VerificationRequest};
use slh_dsa_kat::{ExpectedVerdict, SignatureInterface, SignatureVerificationVector};
use slh_dsa_sp1_host::Sp1Executor;
use std::error::Error;

struct ExecutionFixture {
    executor: Sp1Executor<Shake128sSimple>,
    vectors: Vec<SignatureVerificationVector>,
}

impl ExecutionFixture {
    fn new() -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            executor: Sp1Executor::new(),
            vectors: SignatureVerificationVector::slh_dsa_shake_128s()?
                .into_iter()
                .filter(|vector| vector.interface() == &SignatureInterface::Internal)
                .collect(),
        })
    }
}

#[test]
fn guest_gives_expected_verdict_for_every_internal_vector_and_commits_its_inputs() -> Result<(), Box<dyn Error>> {
    let fixture = ExecutionFixture::new()?;
    for vector in &fixture.vectors {
        let request = VerificationRequest::new(vector.public_key().to_vec(), vector.message().to_vec(), vector.signature().to_vec());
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
        assert_eq!(execution.claim().message(), vector.message());
    }
    Ok(())
}
