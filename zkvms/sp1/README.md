# SP1

## Overview

This directory has the SP1 guest programs and hosts.
The supported version is SP1 v6.10.0, with compressed STARK proofs.

| Directory | Crate | Content |
| --- | --- | --- |
| `slh-dsa/guest` | `slh-dsa-sp1-guest` | The SLH-DSA verification guest program and the `Sp1Keccak` permutation. |
| `slh-dsa/host` | `slh-dsa-sp1-host` | The host that executes and proves the SLH-DSA guest, its tests, and its benchmarks. |

The SP1 guest calls the SP1 Keccak permutation precompile for every SHAKE256 permutation.
The hash nodes and the hash addresses stay in Keccak lane format, so the guest does not convert bytes for each hash.

## Prerequisites

You need these tools, in addition to the tools in the root `README.md`:

1. The SP1 toolchain v6.10.0.
   The SP1 host compiles the guest program with it.
2. The Protocol Buffers compiler, `protoc`.
   The SP1 SDK build scripts use it.
   On Debian or Ubuntu, install the `protobuf-compiler` package.

Install the SP1 toolchain v6.10.0 with these commands:

```bash
curl -sSfL https://raw.githubusercontent.com/succinctlabs/sp1/v6.10.0/sp1up/sp1up -o sp1up
bash sp1up --version v6.10.0
```

The `Makefile` adds `$HOME/.sp1/bin` to `PATH`.

The CUDA proving benchmark needs a machine with an NVIDIA GPU and a CUDA installation that SP1 v6.10.0 supports.

## Tests

Run only the SP1 execution tests with this command:

```bash
make test-sp1
```

The SP1 execution tests only execute the guest program.
They do not make proofs.

Use these recipes for the other SP1 checks:

| Recipe | Action |
| --- | --- |
| `make check-sp1` | Type-check the SP1 guest and host crates. |
| `make clippy-sp1` | Compile the SP1 guest programs, then run clippy on the SP1 guest and host crates. |
| `make check-sp1-cuda` | Type-check the SP1 host with the CUDA proving backend. |
| `make check-sp1-network` | Type-check the SP1 host with the prover network backend. |
| `make guest-sp1` | Compile the SP1 guest programs with the SP1 toolchain. |

## SLH-DSA

### Execution cost

Run this command to measure the SP1 execution cost of verify for the pure SLH-DSA vectors that must verify:

```bash
make bench-sp1-slh-dsa-execution
```

This benchmark only executes the guest, so you can run it on any machine.
It prints the instruction count, the syscall count, and the prover gas.

| Metric | Minimum | Median | Maximum |
| --- | ---: | ---: | ---: |
| Instructions | 1348568 | 1358839 | 1358839 |
| Syscalls | 2165 | 2207 | 2207 |
| Prover gas | 4124810 | 4165390 | 4165390 |

### Proving time

Run one of these commands on a proving machine to measure the time to make a compressed STARK proof:

```bash
make bench-sp1-slh-dsa-prove-cpu
make bench-sp1-slh-dsa-prove-cuda
```

Do not run these benchmarks on a machine with little memory.
SP1 proving needs atleast 16GiB memory.

```bash
# CPU proving on Intel(R) Xeon(R) Gold 5418Y with 58.6 GB RAM

sp1/prove_compressed/shake_128s_simple
                        time:   [94.124 s 94.776 s 95.459 s]
```

### Proving on the Succinct Prover Network

The example `prove_on_spn` sends one compressed proof request to the Succinct Prover Network (SPN).
It uses the mainnet auction network, and it proves the verification of the first pure SLH-DSA vector that must verify.

Before you run the example, deposit enough PROVE in the requester account on the network.
Load the private key as an environment variable.
For example, do following.

```bash
mkdir -p ~/.config/succinct
install -m 600 /dev/null ~/.config/succinct/network.env
```

Open `~/.config/succinct/network.env` in an editor and add the line `export NETWORK_PRIVATE_KEY=0x...` with your key.

Run the example with these commands:

```bash
source ~/.config/succinct/network.env
make example-sp1-slh-dsa-prove-on-spn
```

### Usage

Use the `slh-dsa` crate and the `slh-dsa-sp1-guest` crate to verify a signature inside your own SP1 guest program.

Add these dependencies to the `Cargo.toml` file of your SP1 guest program:

```toml
[dependencies]
slh-dsa = { git = "https://github.com/availproject/pqc-bench.git", default-features = false }
slh-dsa-sp1-guest = { git = "https://github.com/availproject/pqc-bench.git" }
sp1-zkvm = "=6.10.0"
```

The last argument of `verify` is the Keccak permutation for SHAKE256.
In the guest, use `Sp1Keccak`.
It runs each permutation in the SP1 Keccak precompile, which costs much less to prove than Keccak implemented using RISC-V instructions.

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

`signatures/slh-dsa/README.md` describes the errors of `from_bytes` and `Context::new`.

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
