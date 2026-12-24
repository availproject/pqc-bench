use crate::sp1_verification_batch::Sp1VerificationBatch;
use slh_dsa_circuit::VerificationRequest;
use sp1_sdk::SP1Stdin;

pub(crate) struct Sp1GuestInput {
    stdin: SP1Stdin,
}

impl Sp1GuestInput {
    pub(crate) fn from_request(request: &VerificationRequest) -> Self {
        let mut input = Self { stdin: SP1Stdin::new() };
        input.write_request(request);
        input
    }

    pub(crate) fn from_batch(batch: &Sp1VerificationBatch) -> Self {
        let mut input = Self { stdin: SP1Stdin::new() };
        input.stdin.write(&batch.request_count().get());
        for request in batch.requests() {
            input.write_request(request);
        }
        input
    }

    pub(crate) fn into_stdin(self) -> SP1Stdin {
        self.stdin
    }

    fn write_request(&mut self, request: &VerificationRequest) {
        self.stdin.write_vec(request.public_key().to_vec());
        self.stdin.write_vec(request.message().to_vec());
        self.stdin.write_vec(request.context().to_vec());
        self.stdin.write_vec(request.signature().to_vec());
    }
}
