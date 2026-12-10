use slh_dsa::{ParameterSet, Shake128s};
use zisk_sdk::{GuestProgram, load_program};

pub trait ZiskGuestInstance: ParameterSet {
    const GUEST_PROGRAM: GuestProgram;
}

impl ZiskGuestInstance for Shake128s {
    const GUEST_PROGRAM: GuestProgram = load_program!("slh_dsa_shake_128s");
}
