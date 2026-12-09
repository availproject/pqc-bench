use slh_dsa::Shake128s;
use slh_dsa_circuit::{Verdict, VerificationRequest};
use slh_dsa_kat::{ExpectedVerdict, SignatureInterface, SignatureVerificationVector};
use slh_dsa_sp1_host::{NetworkPrivateKey, Sp1NetworkProver};
use std::error::Error;
use std::process::ExitCode;

struct NetworkProofRun {
    private_key: NetworkPrivateKey,
    test_case_id: u32,
    request: VerificationRequest,
}

impl NetworkProofRun {
    fn from_environment() -> Result<Self, Box<dyn Error>> {
        let private_key = NetworkPrivateKey::from_environment()?;
        let vector = SignatureVerificationVector::slh_dsa_shake_128s()?
            .into_iter()
            .find(|vector| matches!(vector.interface(), SignatureInterface::External { .. }) && vector.expected_verdict() == ExpectedVerdict::Accepted)
            .ok_or("no accepted external vector")?;
        let SignatureInterface::External { context } = vector.interface().clone() else {
            return Err("known answer vector is not external".into());
        };
        let request = VerificationRequest::new(vector.public_key().to_vec(), vector.message().to_vec(), context, vector.signature().to_vec())?;
        Ok(Self {
            private_key,
            test_case_id: vector.test_case_id(),
            request,
        })
    }

    fn run(self) -> Result<(), Box<dyn Error>> {
        println!("requester address: {}", self.private_key.requester_address());
        println!("known answer test case: {}", self.test_case_id);
        let prover = Sp1NetworkProver::<Shake128s>::new(&self.private_key)?;
        let proof_request = prover.request_proof(&self.request)?;
        println!("proof request id: {}", proof_request.request_id());
        println!("explorer: {}", proof_request.explorer_url());
        let claim = prover.wait_for_proof(proof_request)?;
        println!("verified proof with verdict: {:?}", claim.verdict());
        match claim.verdict() {
            Verdict::Accepted => Ok(()),
            Verdict::Rejected => Err("proof shows a rejected verdict for an accepted known answer vector".into()),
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
