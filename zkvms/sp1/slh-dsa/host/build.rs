use sp1_build::{BuildArgs, build_program_with_args};
use std::env;

fn main() {
    let features = if env::var_os("CARGO_FEATURE_TURBOSHAKE").is_some() {
        vec!["turboshake".to_owned()]
    } else {
        Vec::new()
    };
    build_program_with_args(
        "../guest",
        BuildArgs {
            features,
            ..BuildArgs::default()
        },
    );
}
