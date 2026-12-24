use core::num::NonZeroU64;
use slh_dsa::Shake128s;
use slh_dsa_circuit::{BatchVerificationClaim, Verdict, VerificationRequest};
use slh_dsa_kat::{ExpectedVerdict, SignatureInterface, SignatureVerificationVector};
use slh_dsa_sp1_host::{NetworkPrivateKey, Sp1Executor, Sp1NetworkProver, Sp1VerificationBatch};
use std::error::Error;
use std::process::ExitCode;

const SIGNATURES_PER_PROOF: usize = 100;

struct NetworkProofRun {
    private_key: NetworkPrivateKey,
    test_case_ids: Vec<u32>,
    batch: Sp1VerificationBatch,
}

impl NetworkProofRun {
    fn from_environment() -> Result<Self, Box<dyn Error>> {
        let private_key = NetworkPrivateKey::from_environment()?;
        let mut test_case_ids = Vec::new();
        let mut accepted_requests = Vec::new();
        let accepted_external_vectors = SignatureVerificationVector::slh_dsa_shake_128s()?
            .into_iter()
            .filter(|vector| matches!(vector.interface(), SignatureInterface::External { .. }) && vector.expected_verdict() == ExpectedVerdict::Accepted);
        for vector in accepted_external_vectors {
            let SignatureInterface::External { context } = vector.interface().clone() else {
                return Err("known answer vector is not external".into());
            };
            accepted_requests.push(VerificationRequest::new(
                vector.public_key().to_vec(),
                vector.message().to_vec(),
                context,
                vector.signature().to_vec(),
            )?);
            test_case_ids.push(vector.test_case_id());
        }
        let requests: Vec<VerificationRequest> = accepted_requests.iter().cycle().take(SIGNATURES_PER_PROOF).cloned().collect();
        Ok(Self {
            private_key,
            test_case_ids,
            batch: Sp1VerificationBatch::new(requests)?,
        })
    }

    fn run(self) -> Result<(), Box<dyn Error>> {
        println!("requester address: {}", self.private_key.requester_address());
        println!(
            "signatures in one proof: {}, from known answer test cases {:?}",
            self.batch.request_count(),
            self.test_case_ids
        );
        let execution = Sp1Executor::<Shake128s>::new().execute_batch(&self.batch)?;
        self.require_every_verdict_accepted(execution.claim())?;
        let signature_count = NonZeroU64::from(self.batch.request_count());
        let instruction_count = execution.instruction_count();
        let prover_gas = execution.prover_gas().ok_or("SP1 execution report has no prover gas")?;
        println!(
            "local execution instructions: {instruction_count}, per signature: {}",
            instruction_count / signature_count
        );
        println!("local execution prover gas: {prover_gas}, per signature: {}", prover_gas / signature_count);

        let prover = Sp1NetworkProver::<Shake128s>::new(&self.private_key)?;
        let proof_request = prover.request_proof(&self.batch)?;
        println!("proof request id: {}", proof_request.request_id());
        println!("explorer: {}", proof_request.explorer_url());
        let claim = prover.wait_for_proof(proof_request)?;
        if &claim != execution.claim() {
            return Err("proof commits different claim digests than the local execution".into());
        }
        self.require_every_verdict_accepted(&claim)?;
        println!("verified proof of {} accepted verdicts", claim.claim_digests().len());
        Ok(())
    }

    fn require_every_verdict_accepted(&self, claim: &BatchVerificationClaim) -> Result<(), Box<dyn Error>> {
        if claim.claim_digests().len() != self.batch.requests().len() {
            return Err(format!(
                "guest committed {} claim digests for {} signatures",
                claim.claim_digests().len(),
                self.batch.request_count()
            )
            .into());
        }
        match claim.claim_digests().iter().find(|digest| digest.verdict() == Verdict::Rejected) {
            None => Ok(()),
            Some(_) => Err("guest gives a rejected verdict for an accepted known answer vector".into()),
        }
    }
}

fn main() -> ExitCode {
    sp1_sdk::utils::setup_logger();
    match NetworkProofRun::from_environment().and_then(NetworkProofRun::run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
