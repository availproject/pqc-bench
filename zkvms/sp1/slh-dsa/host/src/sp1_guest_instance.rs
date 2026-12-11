use slh_dsa::{ParameterSet, Shake128s};
use sp1_sdk::{Elf, include_elf};

pub trait Sp1GuestInstance: ParameterSet {
    const GUEST_ELF: Elf;
    const BATCH_GUEST_ELF: Elf;
}

impl Sp1GuestInstance for Shake128s {
    const GUEST_ELF: Elf = include_elf!("slh_dsa_shake_128s");
    const BATCH_GUEST_ELF: Elf = include_elf!("slh_dsa_shake_128s_batch");
}

#[cfg(feature = "turboshake")]
impl Sp1GuestInstance for slh_dsa::TurboShake128s {
    const GUEST_ELF: Elf = include_elf!("slh_dsa_turboshake_128s");
    const BATCH_GUEST_ELF: Elf = include_elf!("slh_dsa_turboshake_128s_batch");
}
