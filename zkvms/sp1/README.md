# SP1

## Overview

This directory has the SP1 guest programs and hosts.
The supported version is SP1 v6.10.0, with compressed STARK proofs.

| Directory | Crate | Content |
| --- | --- | --- |
| `slh-dsa/guest` | `slh-dsa-sp1-guest` | The SLH-DSA verification guest program, the batch verification guest program, and the `Sp1Keccak` permutation. |
| `slh-dsa/host` | `slh-dsa-sp1-host` | The host that executes and proves the SLH-DSA guest, its tests, and its benchmarks. |
| `lean-xmss/guest` | `lean-xmss-sp1-guest` | The leanXMSS GRANDPA justification and BABE header range guest programs, in their own workspace. |
| `lean-xmss/guest/keccak256` | `keccak256` | leanVM's Keccak-256 interface over the SP1 Keccak permutation precompile, which the guest workspace patches in. |
| `lean-xmss/input` | `lean-xmss-sp1-input` | The guests' inputs, as the host writes them and the guest reads them. |
| `lean-xmss/host` | `lean-xmss-sp1-host` | The host that executes and proves the leanXMSS guests, its tests, and its benchmarks. |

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

## leanXMSS: GRANDPA justifications and BABE header ranges

The SP1 counterparts of the leanVM programs in [`zkvms/leanvm`](../leanvm/README.md), over the same statements:

- `vectorx_justification` checks an Avail GRANDPA justification against its authority set with
  `GrandpaJustification::verify`: more than two thirds of the authorities, signers in increasing order, and a valid
  leanXMSS signature on each precommit, for the target or a descendant linked by ancestry headers.
- `babe_header_range` checks a range of Avail headers against their BABE epoch with `BabeHeaderRange::verify`: each
  header's parent, number, slot, VRF proof and claim, and its leanXMSS seal.

Each guest commits the statement digest of its input, the same digest the leanVM proof attests
(`GrandpaJustification::statement_digest`, `BabeHeaderRange::statement_digest`), and commits nothing for an input
that does not verify.

### Keccak

leanXMSS, the header hash and the GRANDPA message all hash with Keccak-256 from leanVM's `keccak256` crate.
That crate needs a newer Rust than the SP1 toolchain, and inside SP1 it would permute with RISC-V instructions.
The guest is therefore its own workspace, which patches leanVM's crate with `lean-xmss/guest/keccak256`: the same
interface and digests, with every Keccak-f[1600] permutation in the SP1 Keccak precompile, as leanVM proves each one
in its Keccak table.
The execution tests check that the guest commits the digest the host computes with leanVM's crate.

### Tests

`make test-sp1` executes both guests on small inputs, without proving: a justification for the target and for a
grandchild, one with a vote signed by the wrong key, a valid BABE range and one off its parent.

### Cost

These recipes execute the statements of the leanVM benchmarks and print SP1 instructions (the counterpart of leanVM
cycles), syscalls and prover gas:

```bash
make bench-sp1-lean-xmss-vectorx   # 100, 600 and 1200 authorities; votes for the target or its grandchild
make bench-sp1-lean-xmss-babe      # 1200 authorities; 1, 16 and 64 headers; small and 24 KiB extensions
```

The `-prove-cpu` and `-prove-cuda` variants also make one compressed STARK proof of each statement, and add its
size, proving time and verification time.
Run them on a proving machine: the larger statements need far more memory than the SLH-DSA one.

### Execution cost

Apple M1 Max; SP1 instructions are RISC-V instructions, each Keccak permutation a syscall to the precompile.
Raw output in [bench/sp1-lean-xmss-vectorx.md](../../bench/sp1-lean-xmss-vectorx.md) and
[bench/sp1-lean-xmss-babe.md](../../bench/sp1-lean-xmss-babe.md).

| Statement | Instructions | Syscalls | Prover gas |
| :-- | --: | --: | --: |
| GRANDPA, 67 of 100, target | 7,787,919 | 6,792 | 15,999,732 |
| GRANDPA, 67 of 100, grandchild | 8,380,959 | 7,864 | 18,030,463 |
| GRANDPA, 401 of 600, target | 46,402,565 | 40,644 | 94,992,982 |
| GRANDPA, 401 of 600, grandchild | 49,933,636 | 47,060 | 107,103,477 |
| GRANDPA, 801 of 1200, target | 92,689,332 | 81,185 | 189,732,734 |
| GRANDPA, 801 of 1200, grandchild | 99,740,442 | 94,001 | 213,916,292 |
| BABE, 1 header, 139-byte extension | 2,207,220 | 752 | 3,524,853 |
| BABE, 16 headers, 139-byte extension | 4,665,059 | 3,212 | 8,927,481 |
| BABE, 64 headers, 139-byte extension | 12,527,491 | 11,084 | 26,293,434 |
| BABE, 1 header, 24,624-byte extension | 2,524,451 | 1,292 | 4,612,009 |
| BABE, 16 headers, 24,624-byte extension | 8,259,734 | 9,152 | 21,771,257 |

### Results on the Succinct Prover Network

Mainnet auction, 2026-12-10. Proving is the network's created-to-fulfilled time (whole seconds); wall time adds the
upload, the auction, polling and the download, as the example measured it. Verification ran on the M1 Max. Cost is
the network's base fee, 0.455373 PROVE a request, plus gas used times the gas price, 0.4 gwei of PROVE a gas unit;
USD is at 0.10 USD a PROVE. The base fee is the one the SLH-DSA request of 2026-12-08 paid, and is 86 % to 99.7 % of
each request's cost, so a request costs about the same whatever it proves. Request links are in the raw results.

| Statement | Proving | Wall time | Proof bytes | Verify | Gas fee (PROVE) | Total (PROVE) | Total (USD) |
| :-- | --: | --: | --: | --: | --: | --: | --: |
| GRANDPA, 67 of 100, target | 14 s | 22.7 s | 1,272,601 | 38.66 ms | 0.0064 | 0.4618 | 0.046 |
| GRANDPA, 67 of 100, grandchild | 15 s | 30.1 s | 1,272,601 | 39.35 ms | 0.0072 | 0.4626 | 0.046 |
| GRANDPA, 401 of 600, target | 24 s | 57.4 s | 1,272,601 | 41.07 ms | 0.0380 | 0.4934 | 0.049 |
| GRANDPA, 401 of 600, grandchild | 18 s | 36.0 s | 1,272,601 | 41.39 ms | 0.0428 | 0.4982 | 0.050 |
| GRANDPA, 801 of 1200, target | 23 s | 57.6 s | 1,272,601 | 51.91 ms | 0.0759 | 0.5313 | 0.053 |
| GRANDPA, 801 of 1200, grandchild | 20 s | 45.4 s | 1,272,601 | 61.72 ms | 0.0856 | 0.5410 | 0.054 |
| BABE, 1 header, 139-byte extension | 20 s | 31.7 s | 1,272,601 | 39.97 ms | 0.0014 | 0.4568 | 0.046 |
| BABE, 16 headers, 139-byte extension | 24 s | 35.9 s | 1,272,601 | 39.09 ms | 0.0036 | 0.4590 | 0.046 |
| BABE, 64 headers, 139-byte extension | 20 s | 35.8 s | 1,272,601 | 41.75 ms | 0.0105 | 0.4659 | 0.047 |
| BABE, 1 header, 24,624-byte extension | 16 s | 24.6 s | 1,272,601 | 50.74 ms | 0.0018 | 0.4572 | 0.046 |
| BABE, 16 headers, 24,624-byte extension | 30 s | 44.4 s | 1,272,601 | 53.67 ms | 0.0087 | 0.4641 | 0.046 |

### Proving on the Succinct Prover Network

The example `prove_on_spn` proves one of these statements on the mainnet auction network, checks the proof, and
prints its explorer link, the time to fulfillment and the proof's size.
It executes the statement locally first and prints its prover gas, which the network prices the request by.
Export the requester key for the shell session only (`read -s` keeps it off the screen and out of the history), then
run, for example:

```bash
read -rs NETWORK_PRIVATE_KEY && export NETWORK_PRIVATE_KEY
make example-sp1-lean-xmss-prove-on-spn ARGS="vectorx 1200 target"   # or grandchild; 100 or 600 authorities
make example-sp1-lean-xmss-prove-on-spn ARGS="babe 64 1"              # headers, then extension rows: 1 or 256
unset NETWORK_PRIVATE_KEY
```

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
It uses the mainnet auction network.

The base fee of a request is a fixed cost, and it is almost all of the cost of a proof of one verification.
Thus the proof shows 100 verifications in one execution of the batch guest program `slh_dsa_shake_128s_batch`.
The example uses the pure SLH-DSA vectors that must verify, in order.
After the last vector, it starts again from the first vector.
The batch guest program commits a verdict and a SHAKE256 digest of the public key, the context string, and the message for each signature.

Before the example sends the request, it executes the batch guest program locally.
It prints the instruction count and the prover gas, in total and for each signature.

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

These are the results of two proofs on the network, from the `GetProofRequestDetails` call of the network RPC:

| Proof | Request | Cycles | Prover gas | Proof time | Cost | Cost for each signature |
| :-- | :-- | --: | --: | --: | --: | --: |
| One verification | [request](https://explorer.succinct.xyz/request/0x010c3f792dd61d5e8e2802a7f0e6749d123391fd2f85c89efe180308e27b2278) | 1,348,568 | 4,165,390 PGU | 13 s | 0.4569 PROVE | 0.4569 PROVE |
| 100 verifications | [request](https://explorer.succinct.xyz/request/0xd063d0fffda99779f5c18d8839ab44c48b385c95582b3494e45779b0cd175a61) | 97,996,374 | 381,569,661 PGU | 23 s | 0.6472 PROVE | 0.0065 PROVE |

The cost of a request is its base fee plus its prover gas multiplied by the gas price.
The base fee was 0.4554 PROVE for the first request and 0.4946 PROVE for the second request.
Thus the base fee is 99.7% of the cost of a proof of one verification.
In a batch of 100, the signatures share one base fee, so one signature costs 0.0065 PROVE.
The gas cost for each signature stays at about 0.0015 PROVE.

One verification takes 979,963 cycles in the batch, and 1,348,568 cycles in a proof of its own.
The difference, about 370,000 cycles, is the fixed cost of one execution of a guest program.
`bench/sp1-slh-dsa.md` gives the base fee, the gas price, and the gas cost of each request.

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

## SLH-DSA-TurboSHAKE-128s

> [!WARNING]
> Experimental. The guest programs call the `KECCAK_PERMUTE_12` precompile of SP1 [PR #3091](https://github.com/succinctlabs/sp1/pull/3091), which no SP1 release has.
> They build only with the `turboshake` feature, against the PR.

`slh_dsa_turboshake_128s` and `slh_dsa_turboshake_128s_batch` verify SLH-DSA-TurboSHAKE-128s, which `signatures/slh-dsa/README.md` describes.
Each permutation is one call of `Sp1KeccakP12`, which runs Keccak-p[1600, 12] in the precompile: the precompile adds 12 rows for it, and 24 rows for a call of `Sp1Keccak`.

Run the execution tests, clippy, and the execution cost of both parameter sets against the PR with this command:

```bash
make docker-sp1-slh-dsa-turboshake
```

The image clones the PR at a fixed commit, and a cargo `[patch]` in its global cargo config points each SP1 crate of `Cargo.lock` at the clone.
Thus the repository's `Cargo.toml` and `Cargo.lock` stay on SP1 v6.10.0.
The container needs a large `/dev/shm` for the SP1 native executor, and the recipe gives it 16 GiB.
Two Docker volumes keep the build directories between runs.

### Execution cost

Intel Xeon Gold 5418Y, 2026-12-11, PR commit `a8a2930`; raw output in [bench/sp1-slh-dsa-turboshake.md](../../bench/sp1-slh-dsa-turboshake.md).
Both parameter sets verify the two external records that must verify.
The records of the two files have the same messages and context strings, and differ in key pair and signature.

| Metric | SHAKE-128s median | TurboSHAKE-128s median | Ratio |
| :-- | --: | --: | --: |
| Instructions | 1,358,843 | 1,418,826 | 1.044 |
| Syscalls | 2,207 | 2,315 | 1.049 |
| Prover gas | 4,165,393 | 2,805,787 | 0.674 |
| Prover gas per syscall | 1,887 | 1,212 | 0.642 |

The number of hashes of a verification depends on the signature, through the lengths of the WOTS+ chains.
The median TurboSHAKE-128s record needs about 5 % more hashes than the median SHAKE-128s record, so it has more instructions and syscalls.
Prover gas for each syscall, which is almost always a permutation, removes this difference: the 12-round precompile cuts it by about 36 %.
