# ZisK

## Overview

This directory has the ZisK guest programs and hosts.
The supported version is ZisK v1.4.0-alpha, with VADCOP final STARK proofs.

| Directory | Crate | Content |
| --- | --- | --- |
| `slh-dsa/guest` | `slh-dsa-zisk-guest` | The SLH-DSA verification guest program. |
| `slh-dsa/keccak` | `slh-dsa-zisk-keccak` | The `ZiskKeccak` permutation, which the guest uses and exports again. |
| `slh-dsa/host` | `slh-dsa-zisk-host` | The host that executes and proves the SLH-DSA guest, its tests, and its benchmarks. |

The ZisK guest calls the ZisK Keccak-f precompile for every SHAKE256 permutation.
ZisK has no safe wrapper for this precompile, so `ZiskKeccak` has the single `unsafe` block of the repository.
The workspace forbids `unsafe_code`, and `rust-standards-check` forbids it in every workspace member.
For this reason, `slh-dsa-zisk-keccak` is not a workspace member.
The root `Cargo.toml` excludes it, and its own lint table allows `unsafe_code`.
The guest crate is a workspace member, and it uses the workspace lints.

## Prerequisites

You need these tools, in addition to the tools in the root `README.md`:

1. Linux on x86_64, with Ubuntu 22.04 or newer.
2. The system packages that `.github/scripts/setup-zisk.sh` installs.
3. The ZisK toolchain v1.4.0-alpha.
   The ZisK host compiles the guest program with it.

Install the ZisK toolchain v1.4.0-alpha, without a proving key, with this command:

```bash
curl -sSfL https://raw.githubusercontent.com/0xPolygonHermez/zisk/v1.4.0-alpha/ziskup/install.sh \
  | bash -s -- --version 1.4.0-alpha --nokey --cpu
```

The `Makefile` adds `$HOME/.zisk/bin` to `PATH`.

The tests and the execution benchmark need no proving key.
The proving benchmarks need the proving key.
To install it, run the install command again without `--nokey`.

> [!NOTE]
> The ZisK v1.4.0-alpha binaries need the `libsodium.so.23` library to run.
> Ubuntu 26.10 has only the `libsodium.so.26` library.
> The binaries use only `crypto_generichash`, `randombytes_buf`, `randombytes_buf_deterministic`, `sodium_init`, and `sodium_memzero`, and `libsodium.so.26` exports all of them.
> On such a system, install `patchelf`, then run `patchelf --replace-needed libsodium.so.23 libsodium.so.26` on each binary in `$HOME/.zisk/bin` that needs `libsodium.so.23`.
> Then run `cargo-zisk toolchain install`, because the install command stops when the binaries cannot load.

## Tests

Run only the ZisK execution tests with this command:

```bash
make test-zisk
```

The ZisK execution tests only execute the guest program in the ZisK emulator.
They do not make proofs.
For each pure SLH-DSA vector, the test checks the verdict.
It also checks that the committed digest is equal to the digest that the host computes natively.
Then the test checks the same for one batch of all these vectors.

Use these recipes for the other ZisK checks:

| Recipe | Action |
| --- | --- |
| `make check-zisk` | Type-check the ZisK guest and host crates. |
| `make clippy-zisk` | Run clippy on the ZisK guest and host crates. |
| `make check-zisk-gpu` | Type-check the ZisK host with GPU proving. |
| `make guest-zisk` | Compile the ZisK guest programs with the ZisK toolchain. |

The host compiles the whole guest each time that it builds, which takes about 2 minutes.

## SLH-DSA

### Public values

ZisK has at most 256 bytes of public values.
The public key, the context string, and the message are up to 8,287 bytes for the known answer vectors.
So the ZisK guest makes a `VerificationClaimDigest` of 33 bytes for each signature:

1. One verdict byte: 1 for accepted, 0 for rejected.
2. The SHAKE256 digest, 32 bytes, of the bytes that follow the verdict in `VerificationClaim::to_public_values`.

These bytes are the public key, the length of the context string, the context string, and the message.

The guest verifies a batch of signatures in one execution.
It commits only `VerificationClaimDigest::aggregate` of the batch, which also has 33 bytes:

1. One verdict byte: 1 if every signature is accepted, 0 if not.
2. The SHAKE256 digest, 32 bytes, of the 33 bytes of each signature, in order.

The verifier computes the aggregate of the claims that it expects, and compares it with the committed one.

ZisK fills the rest of the public values with zero bytes.
If the guest refuses one of its inputs, it commits nothing.
Then the public values decode as a rejected verdict with an all-zero digest, which does not match the digest of the expected inputs.

### Execution cost

Run this command to measure the ZisK execution cost of verify for 100 signatures in one execution:

```bash
make bench-zisk-slh-dsa-execution
```

This benchmark only executes the guest, so you can run it on any machine.
The batch repeats the pure SLH-DSA vectors that must verify.
The benchmark prints the step count of the batch, and of one signature, which is the step count divided by 100.

| Metric | 100 signatures | Per signature |
| --- | ---: | ---: |
| Steps | 13044648 | 130446 |

ZisK counts steps after it transpiles the RISC-V program into its own instruction set.

The host does not report the ZisK cost, because the cost needs the proving key.
ZisK has no syscall count.

### Proving time

Run one of these commands on a proving machine to measure the time to make a VADCOP final STARK proof:

```bash
make bench-zisk-slh-dsa-prove-cpu
make bench-zisk-slh-dsa-prove-gpu
```

Both benchmarks need the proving key.
The GPU benchmark needs an NVIDIA GPU and a GPU build of ZisK, so install the toolchain without `--cpu`.

`Dockerfile` has all the prerequisites of the GPU benchmark.
The machine needs only an NVIDIA driver, Docker, and the NVIDIA Container Toolkit.
Run these commands from the root of the repository, on the machine with the GPU:

```bash
docker build -t pqc-bench-zisk -f zkvms/zisk/Dockerfile \
  --build-arg CUDA_ARCHS="$(nvidia-smi --query-gpu=compute_cap --format=csv,noheader | head -n1 | tr -d .)" .
docker run --rm --gpus all --ipc=host -v zisk-home:/root/.zisk pqc-bench-zisk 2>&1 | tee zisk-slh-dsa-gpu.log
```

`CUDA_ARCHS` is the compute capability of the GPU without the dot, such as `89` for an RTX 4090.
The first run downloads the proving key and generates its constant tree files into the `zisk-home` volume, and the next runs use them again.

Do not run the CPU benchmark on a machine with little memory.
CPU proving needs about 43 GB of memory.

Each proof is of 100 signatures.
Only two pure SLH-DSA vectors must verify, so the batch repeats them.
The benchmark first makes one proof, verifies it, and checks that the committed digest is equal to the digest that the host computes natively.
Then it makes 10 more proofs, and prints the minimum, median, and maximum proving time.
It prints each result for the 100 signatures, and for one signature, which is the result divided by 100.

VADCOP final STARK proofs on an NVIDIA GeForce RTX 4090 with 24 GB, in a machine with two AMD EPYC 7452 CPUs, 128 threads, and 1 TiB RAM:

| Metric | 100 signatures | Per signature |
| --- | ---: | ---: |
| Median proving time | 15.17 s | 151.7 ms |
| Minimum proving time | 14.94 s | 149.4 ms |
| Maximum proving time | 15.31 s | 153.1 ms |
| Proof size | 412,760 bytes | 4,127.6 bytes |
| Verification time | 3.21 ms | 32.1 µs |

The proving time is of one proof, from the start of the execution to the end of the VADCOP final proof.
It does not include the one-time setup of the program, which took 66 s.
Over the 10 proofs, the median execution takes 1.07 s, the witness contributions 2.00 s, the inner proofs 11.85 s, and the VADCOP final proof 0.20 s.
The proof size is the length of the proof's flat layout, without the random seed trailer.
It is equal to the size of an earlier proof of one signature, so the size of the proof does not grow with the batch.
The verifier checks the whole proof one time, on the CPU of the same machine.

24 GB of GPU memory is enough, but ZisK warns that the memory is short, and it uses smaller buffers.
A GPU with more memory can be faster.

The proving key is about 19 GiB on disk when it is installed, and about 95 GiB after the constant tree files are generated.
The first proof also generates the constant tree files of the recursion, so keep about 100 GiB of free disk for the proving key.

The proof is a VADCOP final STARK, which is hash-based.
The host does not wrap it into a SNARK.

### Usage

Use the `slh-dsa`, `slh-dsa-circuit`, and `slh-dsa-zisk-guest` crates to verify a signature inside your own ZisK guest program.

Add these dependencies to the `Cargo.toml` file of your ZisK guest program:

```toml
[dependencies]
slh-dsa = { git = "https://github.com/availproject/pqc-bench.git", default-features = false }
slh-dsa-circuit = { git = "https://github.com/availproject/pqc-bench.git" }
slh-dsa-zisk-guest = { git = "https://github.com/availproject/pqc-bench.git" }
ziskos = "=1.4.0-alpha"
```

`ZiskKeccak` runs each SHAKE256 permutation in the ZisK Keccak-f precompile.
This costs much less to prove than Keccak implemented with RISC-V instructions.

```rust
#![no_main]

use slh_dsa::Shake128s;
use slh_dsa_circuit::{VerificationClaimDigest, VerificationRequest};
use slh_dsa_zisk_guest::ZiskKeccak;

ziskos::entrypoint!(main);

fn main() {
    let public_key = ziskos::io::read_slice().to_vec();
    let message = ziskos::io::read_slice().to_vec();
    let context = ziskos::io::read_slice().to_vec();
    let signature = ziskos::io::read_slice().to_vec();
    let Ok(request) = VerificationRequest::new(public_key, message, context, signature) else {
        return;
    };
    let claim = request.evaluate::<Shake128s, ZiskKeccak>(ZiskKeccak);
    ziskos::io::commit_slice(&VerificationClaimDigest::new(&claim, ZiskKeccak).to_public_values());
}
```

This program verifies one signature.
`ZiskVerificationProgram` in `slh-dsa-zisk-guest` first reads the number of signatures as a `u64`, does the same for each signature, and commits the aggregate of the claim digests.

`VerificationRequest::new` returns an error when the context string is longer than 255 bytes.
`signatures/slh-dsa/README.md` describes the verdict for a public key or a signature with a wrong length.

On the host, write the four byte vectors in the same order as the guest reads them:

```rust
use zisk_sdk::ZiskStdin;

let stdin = ZiskStdin::new();
stdin.write_slice(&public_key);
stdin.write_slice(&message);
stdin.write_slice(&context);
stdin.write_slice(&signature);
```

To check a result, decode the public values with `VerificationClaimDigest::from_public_values`.
Then compare the digest with `VerificationClaimDigest::new` of the claim that you expect.
