#![no_main]

use slh_dsa::TurboShake128s;
use slh_dsa_sp1_guest::{Sp1KeccakP12, Sp1VerificationProgram};

sp1_zkvm::entrypoint!(main);

fn main() {
    Sp1VerificationProgram::<TurboShake128s, Sp1KeccakP12>::new().run();
}
