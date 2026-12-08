#![no_main]

use slh_dsa::Shake128sSimple;
use slh_dsa_sp1_guest::Sp1VerificationProgram;

sp1_zkvm::entrypoint!(main);

fn main() {
    Sp1VerificationProgram::<Shake128sSimple>::new().run();
}
