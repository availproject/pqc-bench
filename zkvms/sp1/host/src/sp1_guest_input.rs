use slh_dsa_circuit::VerificationRequest;
use sp1_sdk::SP1Stdin;

pub(crate) struct Sp1GuestInput {
    stdin: SP1Stdin,
}

impl Sp1GuestInput {
    pub(crate) fn from_request(request: &VerificationRequest) -> Self {
        let mut stdin = SP1Stdin::new();
        stdin.write_vec(request.public_key().to_vec());
        stdin.write_vec(request.message().to_vec());
        stdin.write_vec(request.context().to_vec());
        stdin.write_vec(request.signature().to_vec());
        Self { stdin }
    }

    pub(crate) fn into_stdin(self) -> SP1Stdin {
        self.stdin
    }
}
