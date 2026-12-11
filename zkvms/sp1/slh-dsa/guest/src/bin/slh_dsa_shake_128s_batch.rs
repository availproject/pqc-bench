#![no_main]

use slh_dsa::Shake128s;
use slh_dsa_sp1_guest::{Sp1BatchVerificationProgram, Sp1Keccak};

sp1_zkvm::entrypoint!(main);

fn main() {
    Sp1BatchVerificationProgram::<Shake128s, Sp1Keccak>::new().run();
}
