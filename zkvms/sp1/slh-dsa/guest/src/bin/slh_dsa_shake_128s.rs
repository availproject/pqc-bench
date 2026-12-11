#![no_main]

use slh_dsa::Shake128s;
use slh_dsa_sp1_guest::{Sp1Keccak, Sp1VerificationProgram};

sp1_zkvm::entrypoint!(main);

fn main() {
    Sp1VerificationProgram::<Shake128s, Sp1Keccak>::new().run();
}
