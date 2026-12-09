# slh-dsa.zk

> [!IMPORTANT]
> **SLH-DSA-SHAKE-128s signature verification, proved on the Succinct Prover Network for 0.05 USD.**
>
> 🔗 <https://explorer.succinct.xyz/request/0x010c3f792dd61d5e8e2802a7f0e6749d123391fd2f85c89efe180308e27b2278>
>
> | Input | Cycles | Prover gas | Proof time | Cost |
> | :-- | --: | --: | --: | --: |
> | [ACVP case 337](signatures/slh-dsa/kats/slh-dsa-shake-128s-sigver.kat#L1) | 1,348,568 | 4,165,390 PGU | 13 s | 0.4569 PROVE |

> [!NOTE]
>
> - **Input:** public key 32 B, message 6408 B, context 141 B, signature 7856 B.
> - **Proof:** compressed STARK on SP1, with the verdict "accepted".
> - **Cost:** [base fee + PGU × price per PGU](https://docs.succinct.xyz/docs/sp1/prover-network/faq) = 0.455373 + 4165390 × 0.37 × 10⁻⁹ = 0.4569 PROVE.
> - **USD:** at [0.108795 USD per PROVE](https://www.coingecko.com/en/coins/succinct) on 2026-12-08 11:16 UTC.
> - **Reproduce:** see [Proving on the Succinct Prover Network](zkvms/sp1/README.md#proving-on-the-succinct-prover-network).

## Overview

This repository implements FIPS 205 (SLH-DSA) signature verification as a zkVM guest program.
`signatures/slh-dsa/README.md` describes the supported interfaces, the parameter set, the conformance tests, and the public values of the guest.

The supported zkVM is SP1 v6.10.0, with compressed STARK proofs.

## Prerequisites

You need these tools:

1. A stable Rust toolchain, version 1.96 or newer.
   CI uses Rust 1.100.1.
2. GNU Make, for the recipes in the `Makefile`.

Each zkVM needs its own toolchain.
`zkvms/sp1/README.md` describes the SP1 toolchain.

> [!NOTE]
> The recipe `make lint` also needs the local `rust-standards-check` tool.
> External contributors are advised to ignore it for now.

## Tests

Run all tests with this command:

```bash
make test
```

Each test checks that a vector gives the verdict that ACVP expects.
Most ACVP vectors have a changed signature, a changed message, or a signature with a wrong length, and these vectors must not verify.

Use these recipes for the other checks:

| Recipe | Action |
| --- | --- |
| `make check` | Type-check all crates and targets. |
| `make fmt-check` | Check the format of all Rust code. |
| `make clippy` | Run clippy with the workspace lint policy and `clippy.toml`. |
| `make lint` | Run `make clippy`, then the local `rust-standards-check` tool. |

Run `make help` to see all recipes.

## Benchmarks

`zkvms/sp1/README.md` describes the SP1 benchmarks, proving on the Succinct Prover Network, and the use of the crates in an SP1 guest program.
