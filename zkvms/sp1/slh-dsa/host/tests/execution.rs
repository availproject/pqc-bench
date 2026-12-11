use slh_dsa::{KeccakPermutation, NativeKeccak, Shake128s};
use slh_dsa_circuit::{BatchVerificationClaim, Verdict, VerificationClaimDigest, VerificationRequest};
use slh_dsa_kat::{ExpectedVerdict, SignatureInterface, SignatureVerificationVector};
use slh_dsa_sp1_host::{Sp1Executor, Sp1GuestInstance, Sp1VerificationBatch};
use std::error::Error;

struct ExecutionFixture<Parameters> {
    executor: Sp1Executor<Parameters>,
    vectors: Vec<SignatureVerificationVector>,
}

impl<Parameters: Sp1GuestInstance> ExecutionFixture<Parameters> {
    fn new(vectors: Vec<SignatureVerificationVector>) -> Self {
        Self {
            executor: Sp1Executor::new(),
            vectors: vectors
                .into_iter()
                .filter(|vector| matches!(vector.interface(), SignatureInterface::External { .. }))
                .collect(),
        }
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

    fn check_every_verdict_and_committed_input(&self) -> Result<(), Box<dyn Error>> {
        for (vector, request) in self.vectors.iter().zip(self.requests()?) {
            let execution = self.executor.execute(&request)?;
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
            assert_eq!(execution.claim().public_key(), request.public_key());
            assert_eq!(execution.claim().context(), request.context());
            assert_eq!(execution.claim().message(), request.message());
        }
        Ok(())
    }

    fn check_batch_claim<Permutation: KeccakPermutation>(&self, native_permutation: Permutation) -> Result<(), Box<dyn Error>> {
        let requests = self.requests()?;
        let expected_claim = BatchVerificationClaim::new(
            requests
                .iter()
                .map(|request| {
                    let claim = request.clone().evaluate::<Parameters, Permutation>(native_permutation);
                    VerificationClaimDigest::new(&claim, native_permutation)
                })
                .collect(),
        );
        let execution = self.executor.execute_batch(&Sp1VerificationBatch::new(requests)?)?;
        assert_eq!(execution.claim(), &expected_claim);
        assert!(execution.claim().claim_digests().iter().any(|digest| digest.verdict() == Verdict::Accepted));
        assert!(execution.claim().claim_digests().iter().any(|digest| digest.verdict() == Verdict::Rejected));
        Ok(())
    }
}

#[test]
fn guest_gives_expected_verdict_for_every_external_vector_and_commits_its_inputs() -> Result<(), Box<dyn Error>> {
    ExecutionFixture::<Shake128s>::new(SignatureVerificationVector::slh_dsa_shake_128s()?).check_every_verdict_and_committed_input()
}

#[test]
fn batch_guest_commits_the_native_claim_digest_of_every_external_vector_in_order() -> Result<(), Box<dyn Error>> {
    ExecutionFixture::<Shake128s>::new(SignatureVerificationVector::slh_dsa_shake_128s()?).check_batch_claim(NativeKeccak::new())
}

#[cfg(feature = "turboshake")]
#[test]
fn turboshake_guest_gives_expected_verdict_for_every_external_vector_and_commits_its_inputs() -> Result<(), Box<dyn Error>> {
    ExecutionFixture::<slh_dsa::TurboShake128s>::new(SignatureVerificationVector::slh_dsa_turboshake_128s()?).check_every_verdict_and_committed_input()
}

#[cfg(feature = "turboshake")]
#[test]
fn turboshake_batch_guest_commits_the_native_claim_digest_of_every_external_vector_in_order() -> Result<(), Box<dyn Error>> {
    ExecutionFixture::<slh_dsa::TurboShake128s>::new(SignatureVerificationVector::slh_dsa_turboshake_128s()?).check_batch_claim(slh_dsa::NativeKeccakP12::new())
}
