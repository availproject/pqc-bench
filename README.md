# slh-dsa.zk

## Overview

This repository implements FIPS 205 (SLH-DSA) signature verification as a zkVM guest program.
It implements only these verify functions:

1. `slh_verify`, the pure SLH-DSA verify function of the external interface, with a context string.
2. `slh_verify_internal`, the verify function of the internal interface.

It does not implement HashSLH-DSA, the pre-hash variant of the external interface.

The supported parameter set is SLH-DSA-SHAKE-128s.
The supported zkVM is SP1 v6.10.0, with compressed STARK proofs.

The implementation passes the NIST ACVP signature verification vectors for SLH-DSA-SHAKE-128s, for the internal interface and for pure SLH-DSA.
`kats/README.md` gives the source of these vectors.
The tests check these vectors natively, and they check the pure SLH-DSA vectors inside the SP1 executor.

The repository has these parts:

| Path | Crate | Purpose |
| --- | --- | --- |
| `crates/slh-dsa` | `slh-dsa` | Generic `no_std` SLH-DSA verification over a `ParameterSet` trait and a `KeccakPermutation` trait. |
| `crates/circuit` | `slh-dsa-circuit` | zkVM-agnostic guest logic: the verification request, the verdict, and the public values encoding. |
| `crates/kat` | `slh-dsa-kat` | Parser for the NIST ACVP vectors in `kats/`. |
| `zkvms/sp1/guest` | `slh-dsa-sp1-guest` | SP1 guest library and one guest binary for each parameter set. |
| `zkvms/sp1/host` | `slh-dsa-sp1-host` | SP1 host that builds the guest, executes it, and proves it. |
| `kats` | none | NIST ACVP signature verification vectors, with only the fields that verify uses. |

The SP1 guest reads four byte vectors from its input: the public key, the message, the context string, and the signature.
The guest verifies the signature with the FIPS 205 pure SLH-DSA verify function, `slh_verify`.
The guest commits these public values:

1. One verdict byte: 1 for accepted, 0 for rejected.
2. The public key.
3. One byte with the length of the context string.
4. The context string.
5. The message.

A signature or public key with a wrong length gives a rejected verdict.
FIPS 205 permits a context string of at most 255 bytes.
`VerificationRequest::new` returns an error for a longer context string, so the host refuses it before the guest starts.
If the guest input has a longer context string, the guest commits no public values, and the decoding of the public values fails.

The SP1 guest calls the SP1 Keccak permutation precompile for every SHAKE256 permutation.
The hash nodes and the hash addresses stay in Keccak lane format, so the guest does not convert bytes for each hash.

## Prerequisites

You need these tools:

1. A stable Rust toolchain, version 1.96 or newer.
   CI uses Rust 1.100.1.
2. The SP1 toolchain v6.10.0.
   The SP1 host compiles the guest program with it.
3. The Protocol Buffers compiler, `protoc`.
   The SP1 SDK build scripts use it.
   On Debian or Ubuntu, install the `protobuf-compiler` package.
4. GNU Make, for the recipes in the `Makefile`.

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
2. The ACVP test in `crates/slh-dsa/tests`, which checks all 28 vectors natively.
3. The SP1 execution tests in `zkvms/sp1/host/tests`, which execute the guest for the 14 pure SLH-DSA vectors.

Each test checks that a vector gives the verdict that ACVP expects.
Most ACVP vectors have a changed signature, a changed message, or a signature with a wrong length, and these vectors must not verify.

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
| `make check-sp1-network` | Type-check the SP1 host with the prover network backend. |
| `make sp1-guest` | Compile the SP1 guest program with the SP1 toolchain. |

Run `make help` to see all recipes.

## Benchmarks

### Execution cost

Run this command to measure the SP1 execution cost of verify for the pure SLH-DSA vectors that must verify:

```bash
make bench-sp1-execution
```

This benchmark only executes the guest, so you can run it on any machine.
It prints the instruction count, the syscall count, and the prover gas.

The ACVP file has two such vectors, with messages of 6408 bytes and 6810 bytes.
The current result for SLH-DSA-SHAKE-128s is:

| Metric | Minimum | Median | Maximum |
| --- | ---: | ---: | ---: |
| Instructions | 1348568 | 1358839 | 1358839 |
| Syscalls | 2165 | 2207 | 2207 |
| Prover gas | 4124810 | 4165390 | 4165390 |

### Proving time

Run one of these commands on a proving machine to measure the time to make a compressed STARK proof:

```bash
make bench-sp1-prove-cpu
make bench-sp1-prove-cuda
```

Do not run these benchmarks on a machine with little memory.
SP1 proving needs a large amount of memory.

This result is from an earlier version of this repository.
That version implemented SPHINCS+ round 3.1, and the benchmark used a message of 33 bytes.

```bash
# CPU proving on Intel(R) Xeon(R) Gold 5418Y with 58.6 GB RAM

sp1/prove_compressed/shake_128s_simple
                        time:   [94.124 s 94.776 s 95.459 s]
```

These benchmarks use Criterion.
They prove the verification of the first pure SLH-DSA vector that must verify.
A plain `cargo bench` does not run them, because they need the `proving` feature.

### Proving on the Succinct Prover Network

The example `prove_on_spn` sends one compressed proof request to the Succinct Prover Network (SPN).
It uses the mainnet auction network, and it proves the verification of the first pure SLH-DSA vector that must verify.

The example does these steps:

1. It reads the private key of the requester account from the environment variable `NETWORK_PRIVATE_KEY`.
   If the variable is not set, is empty, or is not a valid key, the example stops before it connects to the network.
2. It prints the requester address and the KAT test case.
3. It sends the proof request one time.
4. It prints the request ID and the link to the request on the SPN explorer.
5. It waits for the proof, verifies the proof locally, and prints the verdict.

Before you run the example, deposit enough PROVE in the requester account on the network.
On 2026-12-08, one compressed proof cost approximately 0.47 PROVE, and almost all of this was the base fee.

Do not put the private key in a file in this repository.
A key in the repository can be committed and published by mistake.

Keep the key in a file outside the repository that only you can read:

```bash
mkdir -p ~/.config/succinct
install -m 600 /dev/null ~/.config/succinct/network.env
```

Open `~/.config/succinct/network.env` in an editor and add the line `export NETWORK_PRIVATE_KEY=0x...` with your key.

Run the example with these commands:

```bash
source ~/.config/succinct/network.env
make prove-sp1-spn
```

Set `RUST_LOG=info` to also see the progress messages of the SP1 SDK.

## Usage

Use the `slh-dsa` crate and the `slh-dsa-sp1-guest` crate to verify a signature inside your own SP1 guest program.

Add these dependencies to the `Cargo.toml` file of your SP1 guest program:

```toml
[dependencies]
slh-dsa = { git = "https://github.com/itzmeanjan/slh-dsa.zk.git", default-features = false }
slh-dsa-sp1-guest = { git = "https://github.com/itzmeanjan/slh-dsa.zk.git" }
sp1-zkvm = "=6.10.0"
```

Cargo finds each crate in the repository by its package name.
Add `rev = "<commit>"` or `tag = "<tag>"` to both dependencies to pin one version.
Disable the default features of `slh-dsa`, because the guest does not need the `native-keccak` feature.

The last argument of `verify` is the Keccak permutation for SHAKE256.
In the guest, use `Sp1Keccak`.
It runs each permutation in the SP1 Keccak precompile, which costs much less to prove than Keccak in RISC-V instructions.

```rust
#![no_main]

use slh_dsa::{Context, PublicKey, Shake128s, Signature};
use slh_dsa_sp1_guest::Sp1Keccak;

sp1_zkvm::entrypoint!(main);

fn main() {
    let public_key_bytes = sp1_zkvm::io::read_vec();
    let message = sp1_zkvm::io::read_vec();
    let context_bytes = sp1_zkvm::io::read_vec();
    let signature_bytes = sp1_zkvm::io::read_vec();

    let public_key = PublicKey::<Shake128s>::from_bytes(&public_key_bytes);
    let context = Context::new(&context_bytes);
    let signature = Signature::<Shake128s>::from_bytes(&signature_bytes);
    let is_valid = match (public_key, context, signature) {
        (Ok(public_key), Ok(context), Ok(signature)) => public_key.verify(&message, context, &signature, Sp1Keccak),
        (Err(_), _, _) | (_, Err(_), _) | (_, _, Err(_)) => false,
    };

    sp1_zkvm::io::commit(&is_valid);
    sp1_zkvm::io::commit_slice(&public_key_bytes);
    sp1_zkvm::io::commit(&context_bytes);
    sp1_zkvm::io::commit_slice(&message);
}
```

`from_bytes` returns an error when the public key or the signature has a wrong length.
`Context::new` returns an error when the context string is longer than 255 bytes.
Use `Context::empty()` when the signer used no context string.
Use `verify_internal` only to verify a signature from the FIPS 205 internal interface, `slh_sign_internal`.

The guest commits the public key, the context string, and the message, so the proof shows which inputs the result is for.
`commit` writes the length of the context string before its bytes, so the public values show where the context string stops and the message starts.

On the host, write the four byte vectors in the same order as the guest reads them:

```rust
use sp1_sdk::SP1Stdin;

let mut stdin = SP1Stdin::new();
stdin.write_vec(public_key_bytes);
stdin.write_vec(message);
stdin.write_vec(context_bytes);
stdin.write_vec(signature_bytes);
```
