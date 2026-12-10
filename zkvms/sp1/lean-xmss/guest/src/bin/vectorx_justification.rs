#![no_main]

sp1_zkvm::entrypoint!(main);

fn main() {
    lean_xmss_sp1_guest::run_vectorx_justification();
}
