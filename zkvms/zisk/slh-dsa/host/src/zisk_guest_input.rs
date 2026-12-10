use slh_dsa_circuit::VerificationRequest;
use zisk_sdk::ZiskStdin;

pub(crate) struct ZiskGuestInput {
    stdin: ZiskStdin,
}

impl ZiskGuestInput {
    pub(crate) fn from_request(request: &VerificationRequest) -> Self {
        let stdin = ZiskStdin::new();
        stdin.write_slice(request.public_key());
        stdin.write_slice(request.message());
        stdin.write_slice(request.context());
        stdin.write_slice(request.signature());
        Self { stdin }
    }

    pub(crate) fn into_stdin(self) -> ZiskStdin {
        self.stdin
    }
}
