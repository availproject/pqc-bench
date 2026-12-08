# slh-dsa.zk

## Proof on the Succinct Prover Network

On 2026-12-08, the Succinct Prover Network made a compressed STARK proof of one SLH-DSA-SHAKE-128s signature verification in SP1.
The host verified the proof, and the committed verdict is "accepted".
The example `prove_on_spn` sent the request, as [Proving on the Succinct Prover Network](#proving-on-the-succinct-prover-network) shows.

Proof request: [0x010c3f792dd61d5e8e2802a7f0e6749d123391fd2f85c89efe180308e27b2278](https://explorer.succinct.xyz/request/0x010c3f792dd61d5e8e2802a7f0e6749d123391fd2f85c89efe180308e27b2278)

The input is NIST ACVP test case 337 in `kats/slh-dsa-shake-128s-sigver.kat`.
It is a pure SLH-DSA vector that must verify.

| Input | Size |
| --- | ---: |
| Public key | 32 bytes |
| Message | 6408 bytes |
| Context string | 141 bytes |
| Signature | 7856 bytes |
| Total | 14437 bytes |

The network charges this cost: base fee + prover gas units (PGU) × price per PGU.

| Item | Value |
| --- | ---: |
| Proof mode | Compressed |
| RISC-V cycles | 1348568 |
| Prover gas | 4165390 PGU |
| Price per PGU | 0.00000000037 PROVE (0.37 PROVE for each billion PGU) |
| PGU fee | 0.0015411943 PROVE |
| Base fee | 0.455373 PROVE |
| Total cost | 0.4569141943 PROVE |
| Total cost in USD | 0.0497 USD, at 0.108795 USD for each PROVE |
| Time from request to proof | 13 seconds |

The base fee is 99.7 % of the total cost, so the size of the computation has almost no effect on the price.
The PROVE price comes from CoinGecko at 2026-12-08 11:16 UTC.
The cost comes from the formula and the request details, because the network did not settle the request when this section was written.

## Overview

This repository implements FIPS 205 (SLH-DSA) signature verification as a zkVM guest program.
It implements only these two interfaces:

1. `slh_verify`, the pure SLH-DSA verify function of the external interface, with a context string.
2. `slh_verify_internal`, the verify function of the internal interface.

It does not implement HashSLH-DSA, the pre-hash variant of the external interface.

The supported parameter set is SLH-DSA-SHAKE-128s.
The supported zkVM is SP1 v6.10.0, with compressed STARK proofs.

The implementation passes the NIST ACVP signature verification vectors for SLH-DSA-SHAKE-128s, for the internal interface and for pure SLH-DSA.
`kats/README.md` records the source of these vectors for sake of reproduction.
The tests check these vectors natively, and they check the pure SLH-DSA vectors inside the SP1 executor.

The SP1 guest reads four byte-vectors from its input: the public key, the message, the context string, and the signature.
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

> [!NOTE]
> The recipe `make lint` also needs the local `rust-standards-check` tool.
> External contributors are advised to ignore it for now.

The CUDA proving benchmark needs a machine with an NVIDIA GPU and a CUDA installation that SP1 v6.10.0 supports.

## Tests

Run all tests with this command:

```bash
make test
```

Each test checks that a vector gives the verdict that ACVP expects.
Most ACVP vectors have a changed signature, a changed message, or a signature with a wrong length, and these vectors must not verify.

The SP1 execution tests only execute the guest program.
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
make prove-sp1-spn
```

## Usage

Use the `slh-dsa` crate and the `slh-dsa-sp1-guest` crate to verify a signature inside your own SP1 guest program.

Add these dependencies to the `Cargo.toml` file of your SP1 guest program:

```toml
[dependencies]
slh-dsa = { git = "https://github.com/itzmeanjan/slh-dsa.zk.git", default-features = false }
slh-dsa-sp1-guest = { git = "https://github.com/itzmeanjan/slh-dsa.zk.git" }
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
