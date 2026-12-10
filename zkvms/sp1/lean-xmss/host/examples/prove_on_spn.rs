//! Proves one statement of the leanVM benchmarks on the Succinct Prover Network (mainnet auction), checks the proof,
//! and prints its explorer link, the time to fulfillment, and the proof's size.
//!
//! ```text
//! prove_on_spn vectorx <authorities> [target|grandchild]   # default: vectorx 1200 target
//! prove_on_spn babe <headers> [extension rows]               # rows 1 (139 bytes) or 256 (24624 bytes)
//! ```
//!
//! It executes the statement locally first and prints its prover gas, which the network prices the request by.

use lean_xmss_sp1_host::avail_fixtures::{BabeFixture, GrandpaFixture, VotesFor};
use lean_xmss_sp1_host::{NetworkPrivateKey, Sp1Executor, Sp1GuestInput, Sp1NetworkProver, explorer_url};
use std::env;
use std::error::Error;
use std::process::ExitCode;
use std::time::Instant;

/// The statement to prove, from the command line.
enum Statement {
    Vectorx { authority_count: usize, votes_for: VotesFor },
    Babe { header_count: u64, extension_rows: u16 },
}

impl Statement {
    fn from_arguments(mut arguments: impl Iterator<Item = String>) -> Result<Self, Box<dyn Error>> {
        let kind = arguments.next().unwrap_or_else(|| "vectorx".to_owned());
        let count = arguments.next();
        let option = arguments.next();
        match kind.as_str() {
            "vectorx" => Ok(Self::Vectorx {
                authority_count: count.as_deref().unwrap_or("1200").parse()?,
                votes_for: match option.as_deref().unwrap_or("target") {
                    "target" => VotesFor::Target,
                    "grandchild" => VotesFor::Grandchild,
                    other => return Err(format!("votes for {other}: expected target or grandchild").into()),
                },
            }),
            "babe" => Ok(Self::Babe {
                header_count: count.as_deref().unwrap_or("16").parse()?,
                extension_rows: option.as_deref().unwrap_or("1").parse()?,
            }),
            other => Err(format!("statement {other}: expected vectorx or babe").into()),
        }
    }
}

/// Executes `input` locally, then proves it on the network and checks that the proof attests `expected`.
fn prove<Input: Sp1GuestInput>(private_key: &NetworkPrivateKey, input: &Input, expected: [u8; 32]) -> Result<(), Box<dyn Error>> {
    let execution = Sp1Executor::new().execute(input)?;
    if execution.statement_digest() != Some(expected) {
        return Err("the guest committed another statement".into());
    }
    println!("instructions: {}", execution.instruction_count());
    println!("prover gas: {}", execution.prover_gas().unwrap_or_default());

    let prover = Sp1NetworkProver::<Input>::new(private_key)?;
    let requested = Instant::now();
    let request_id = prover.request_proof(input)?;
    println!("proof request id: {request_id}");
    println!("explorer: {}", explorer_url(request_id));
    let proof = prover.wait_for_proof(request_id)?;
    println!("fulfilled after: {:.1} s", requested.elapsed().as_secs_f64());
    println!("proof bytes: {}", proof.byte_length()?);
    let verifying = Instant::now();
    let attested = prover.verify(&proof)?;
    println!("verified in: {:.2} ms", verifying.elapsed().as_secs_f64() * 1e3);
    if attested != Some(expected) {
        return Err("the proof attests another statement".into());
    }
    println!("the proof attests the expected statement digest");
    Ok(())
}

fn run() -> Result<(), Box<dyn Error>> {
    let statement = Statement::from_arguments(env::args().skip(1))?;
    let private_key = NetworkPrivateKey::from_environment()?;
    println!("requester address: {}", private_key.requester_address());
    match statement {
        Statement::Vectorx { authority_count, votes_for } => {
            println!(
                "statement: GRANDPA justification, {} of {authority_count} authorities voting for the {}",
                GrandpaFixture::signer_count(authority_count),
                votes_for.label()
            );
            let input = GrandpaFixture::new(authority_count)?.input(authority_count, votes_for)?;
            prove(&private_key, &input, input.justification().statement_digest(input.authorities()))
        }
        Statement::Babe { header_count, extension_rows } => {
            println!("statement: BABE range of {header_count} headers, extensions of {extension_rows} rows, 1200 authorities");
            let input = BabeFixture::new()?.input(header_count, extension_rows)?;
            prove(&private_key, &input, input.range().statement_digest(input.epoch()))
        }
    }
}

fn main() -> ExitCode {
    sp1_sdk::utils::setup_logger();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
