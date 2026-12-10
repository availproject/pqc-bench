#![no_main]

use slh_dsa::Shake128s;
use slh_dsa_zisk_guest::ZiskVerificationProgram;

ziskos::entrypoint!(main);

fn main() {
    ZiskVerificationProgram::<Shake128s>::new().run();
}
