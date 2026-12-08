use slh_dsa::Shake128sSimple;
use slh_dsa_circuit::{Verdict, VerificationRequest};
use slh_dsa_kat::KnownAnswerVector;
use slh_dsa_sp1_host::Sp1Executor;
use std::error::Error;

struct ExecutionFixture {
    executor: Sp1Executor<Shake128sSimple>,
    vectors: Vec<KnownAnswerVector>,
}

impl ExecutionFixture {
    fn new() -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            executor: Sp1Executor::new(),
            vectors: KnownAnswerVector::shake_128s_simple()?,
        })
    }

    fn first_vector(&self) -> Result<&KnownAnswerVector, Box<dyn Error>> {
        Ok(self.vectors.first().ok_or("no vectors")?)
    }
}

#[test]
fn guest_accepts_every_shake_128s_simple_vector_and_commits_its_inputs() -> Result<(), Box<dyn Error>> {
    let fixture = ExecutionFixture::new()?;
    for (vector_number, vector) in fixture.vectors.iter().enumerate() {
        let request = VerificationRequest::new(vector.public_key().to_vec(), vector.message().to_vec(), vector.signature().to_vec());
        let execution = fixture.executor.execute(&request)?;
        assert_eq!(
            execution.claim().verdict(),
            Verdict::Accepted,
            "vector {vector_number} must verify in the guest"
        );
        assert_eq!(execution.claim().public_key(), vector.public_key());
        assert_eq!(execution.claim().message(), vector.message());
    }
    Ok(())
}

#[test]
fn guest_rejects_modified_signature() -> Result<(), Box<dyn Error>> {
    let fixture = ExecutionFixture::new()?;
    let vector = fixture.first_vector()?;
    let mut signature = vector.signature().to_vec();
    let last_byte = signature.last_mut().ok_or("empty signature")?;
    *last_byte ^= 1;
    let request = VerificationRequest::new(vector.public_key().to_vec(), vector.message().to_vec(), signature);
    assert_eq!(fixture.executor.execute(&request)?.claim().verdict(), Verdict::Rejected);
    Ok(())
}

#[test]
fn guest_rejects_truncated_signature_without_failing() -> Result<(), Box<dyn Error>> {
    let fixture = ExecutionFixture::new()?;
    let vector = fixture.first_vector()?;
    let (truncated_signature, _) = vector.signature().split_at(100);
    let request = VerificationRequest::new(vector.public_key().to_vec(), vector.message().to_vec(), truncated_signature.to_vec());
    assert_eq!(fixture.executor.execute(&request)?.claim().verdict(), Verdict::Rejected);
    Ok(())
}
