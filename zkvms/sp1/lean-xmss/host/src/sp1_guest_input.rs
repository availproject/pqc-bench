use lean_xmss_sp1_input::{BabeRangeInput, JustificationInput};
use sp1_sdk::{Elf, SP1Stdin, include_elf};

/// An input of an SP1 leanXMSS guest, and the guest program that reads it.
pub trait Sp1GuestInput {
    const GUEST_ELF: Elf;

    /// The bytes the guest reads.
    fn guest_bytes(&self) -> Vec<u8>;

    /// The guest's standard input.
    fn stdin(&self) -> SP1Stdin {
        let mut stdin = SP1Stdin::new();
        stdin.write_vec(self.guest_bytes());
        stdin
    }
}

impl Sp1GuestInput for JustificationInput {
    const GUEST_ELF: Elf = include_elf!("vectorx_justification");

    fn guest_bytes(&self) -> Vec<u8> {
        self.to_bytes()
    }
}

impl Sp1GuestInput for BabeRangeInput {
    const GUEST_ELF: Elf = include_elf!("babe_header_range");

    fn guest_bytes(&self) -> Vec<u8> {
        self.to_bytes()
    }
}
