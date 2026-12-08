# slh-dsa.zk

## Overview

This repository implements SPHINCS+ signature verification as a zkVM guest program.
It implements only the verify function of the SPHINCS+ round 3.1 specification, with SHAKE hashes and the "simple" tweakable hash variant.
It does not implement FIPS 205 (SLH-DSA) yet.

The supported parameter set is SPHINCS+-SHAKE-128s-simple.
The supported zkVM is SP1 v6.10.0, with compressed STARK proofs.

The implementation passes all 100 known answer test (KAT) vectors of the reference implementation <https://github.com/itzmeanjan/sphincs-plus> for this parameter set.
The tests check these vectors natively and inside the SP1 executor.

The repository has these parts:

| Path | Crate | Purpose |
| --- | --- | --- |
| `crates/slh-dsa` | `slh-dsa` | Generic `no_std` SPHINCS+ verification over a `ParameterSet` trait and a `KeccakPermutation` trait. |
| `crates/circuit` | `slh-dsa-circuit` | zkVM-agnostic guest logic: the verification request, the verdict, and the public values encoding. |
| `crates/kat` | `slh-dsa-kat` | Parser for the KAT vectors in `kats/`. |
| `zkvms/sp1/guest` | `slh-dsa-sp1-guest` | SP1 guest library and one guest binary for each parameter set. |
| `zkvms/sp1/host` | `slh-dsa-sp1-host` | SP1 host that builds the guest, executes it, and proves it. |
| `kats` | none | KAT vectors from the reference implementation, with only the fields that verify uses. |

The SP1 guest reads three byte vectors from its input: the public key, the message, and the signature.
The guest commits these public values: one verdict byte (1 for accepted, 0 for rejected), then the public key, then the message.
A signature or public key with a wrong length gives a rejected verdict.

The SP1 guest calls the SP1 Keccak permutation precompile for every SHAKE256 permutation.
The hash nodes and the hash addresses stay in Keccak lane format, so the guest does not convert bytes for each hash.

## Prerequisites

You need these tools:

1. A stable Rust toolchain, version 1.96 or newer.
   CI uses Rust 1.100.1.
2. The SP1 toolchain v6.10.0.
   The SP1 host compiles the guest program with it.
3. GNU Make, for the recipes in the `Makefile`.

Install the SP1 toolchain v6.10.0 with these commands:

```bash
curl -sSfL https://raw.githubusercontent.com/succinctlabs/sp1/v6.10.0/sp1up/sp1up -o sp1up
bash sp1up --version v6.10.0
```

The `Makefile` adds `$HOME/.sp1/bin` to `PATH`.

The recipe `make lint` also needs the local `rust-standards-check` tool.
The recipe `make clippy` does not need it.

The CUDA proving benchmark needs a machine with an NVIDIA GPU and a CUDA installation that SP1 v6.10.0 supports.

## Tests

Run all tests with this command:

```bash
make test
```

This recipe runs these tests:

1. The unit tests of each crate.
2. The KAT test in `crates/slh-dsa/tests`, which verifies all 100 vectors natively.
3. The SP1 execution tests in `zkvms/sp1/host/tests`, which execute the guest for all 100 vectors.

The SP1 execution tests only execute the guest.
They do not make proofs.

Use these recipes for the other checks:

| Recipe | Action |
| --- | --- |
| `make check` | Type-check all crates and targets. |
| `make fmt-check` | Check the format of all Rust code. |
| `make clippy` | Run clippy with the workspace lint policy and `clippy.toml`. |
| `make lint` | Run `make clippy`, then the local `rust-standards-check` tool. |
| `make test-sp1` | Run only the SP1 execution tests. |
| `make check-sp1-cuda` | Type-check the SP1 host with the CUDA proving backend. |
| `make sp1-guest` | Compile the SP1 guest program with the SP1 toolchain. |

Run `make help` to see all recipes.

CI runs `make fmt-check`, `make clippy`, and `make test` on each push to `main` and on each pull request.

## Benchmarks

### Execution cost

Run this command to measure the SP1 execution cost of verify for all 100 KAT vectors:

```bash
make bench-sp1-execution
```

This benchmark only executes the guest, so you can run it on any machine.
It prints the instruction count, the syscall count, and the prover gas.

The current result for SPHINCS+-SHAKE-128s-simple is:

| Metric | Minimum | Median | Maximum |
| --- | ---: | ---: | ---: |
| Instructions | 921577 | 1037988 | 1172194 |
| Syscalls | 2019 | 2162 | 2315 |
| Prover gas | 3511865 | 3785843 | 4108577 |

### Proving time

Run one of these commands on a proving machine to measure the time to make a compressed STARK proof:

```bash
make bench-sp1-prove-cpu
make bench-sp1-prove-cuda
```

Do not run these benchmarks on a machine with little memory.
SP1 proving needs a large amount of memory.

These benchmarks use Criterion.
They prove the verification of the first KAT vector.
A plain `cargo bench` does not run them, because they need the `proving` feature.

## Usage

### Verify a signature natively

Use the `slh-dsa` crate with its default `native-keccak` feature:

```rust
use slh_dsa::{NativeKeccak, PublicKey, Shake128sSimple, Signature};

fn signature_is_valid(public_key_bytes: &[u8], message: &[u8], signature_bytes: &[u8]) -> Result<bool, Box<dyn std::error::Error>> {
    let public_key = PublicKey::<Shake128sSimple>::from_bytes(public_key_bytes)?;
    let signature = Signature::<Shake128sSimple>::from_bytes(signature_bytes)?;
    Ok(public_key.verify(message, &signature, NativeKeccak::new()))
}
```

### Execute and prove verification in SP1

Use the `slh-dsa-sp1-host` crate.
Its build script compiles the guest program.

```rust
use slh_dsa::Shake128sSimple;
use slh_dsa_circuit::{Verdict, VerificationRequest};
use slh_dsa_sp1_host::{Sp1Executor, Sp1Prover};

fn execute_and_prove(public_key: Vec<u8>, message: Vec<u8>, signature: Vec<u8>) -> Result<(), Box<dyn std::error::Error>> {
    let request = VerificationRequest::new(public_key, message, signature);

    let execution = Sp1Executor::<Shake128sSimple>::new().execute(&request)?;
    assert_eq!(execution.claim().verdict(), Verdict::Accepted);
    println!("instructions: {}", execution.instruction_count());

    let prover = Sp1Prover::<Shake128sSimple>::new()?;
    let proof = prover.prove(&request)?;
    let claim = prover.verify(&proof)?;
    assert_eq!(claim.verdict(), Verdict::Accepted);
    Ok(())
}
```

`Sp1Executor` only executes the guest.
`Sp1Prover` makes and verifies compressed STARK proofs.
It uses the CPU prover by default, and the CUDA prover when you enable the `cuda` feature of `slh-dsa-sp1-host`.
