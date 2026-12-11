#![no_main]

use slh_dsa::TurboShake128s;
use slh_dsa_sp1_guest::{Sp1BatchVerificationProgram, Sp1KeccakP12};

sp1_zkvm::entrypoint!(main);

fn main() {
    Sp1BatchVerificationProgram::<TurboShake128s, Sp1KeccakP12>::new().run();
}
