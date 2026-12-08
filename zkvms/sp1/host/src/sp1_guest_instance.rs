use slh_dsa::{ParameterSet, Shake128sSimple};
use sp1_sdk::{Elf, include_elf};

pub trait Sp1GuestInstance: ParameterSet {
    const GUEST_ELF: Elf;
}

impl Sp1GuestInstance for Shake128sSimple {
    const GUEST_ELF: Elf = include_elf!("slh_dsa_shake_128s_simple");
}
