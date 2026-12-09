# pqc-bench

This repository measures the cost to verify digital signatures inside zkVMs.
Each signature scheme has one zkVM-agnostic implementation, and each zkVM has a guest program and a host for each scheme.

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

## Results

| Scheme | Parameter set | zkVM | Proof | Cycles | Prover gas | CPU proof time | SPN cost |
| :-- | :-- | :-- | :-- | --: | --: | --: | --: |
| [leanXMSS](signatures/lean-xmss/README.md) | leanVM `7ae421f` | [leanVM](zkvms/leanvm/README.md) | Aggregate of 1200 signatures | 634,645 | n/a | 1.43 s ¹ | n/a |
| [leanXMSS](signatures/lean-xmss/README.md) | leanVM `7ae421f` | [leanVM](zkvms/leanvm/README.md) | GRANDPA justification, 801 of 1200 authorities | 463,759 | n/a | 1.20 s ¹ | n/a |
| [leanXMSS](signatures/lean-xmss/README.md) | leanVM `7ae421f` | [leanVM](zkvms/leanvm/README.md) | BABE header range, 64 headers, 1200 authorities | 2,871,741 | n/a | 2.90 s ¹ | n/a |
| [SLH-DSA](signatures/slh-dsa/README.md) | SHAKE-128s | [SP1 v6.10.0](zkvms/sp1/README.md) | Compressed STARK | 1,358,839 | 4,165,390 PGU | 94.8 s | 0.4569 PROVE |

The SLH-DSA cycles and prover gas are the median values for the vectors that must verify.
The SLH-DSA CPU proof time is from an **Intel(R) Xeon(R) Gold 5418Y** with 58.6 GB RAM.
¹ The leanVM rows prove many signatures in one proof, not one verification, and their CPU proof time is from an **Apple M1 Max** with 10 cores and 32 GB RAM, with the experimental prover at log inverse rate 2.
The README of each zkVM gives the full benchmark data and the commands to reproduce it.
[BENCHMARKS.md](BENCHMARKS.md) links every benchmark to its results, and [`bench/`](bench) keeps the raw results of each run.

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

Each test checks that a known answer test vector gives the expected verdict.
Many vectors have a changed signature, a changed message, or a signature with a wrong length, and these vectors must not verify.

Use these recipes for the other checks:

| Recipe | Action |
| --- | --- |
| `make check` | Type-check the crates of every scheme and zkVM. |
| `make fmt-check` | Check the format of all Rust code. |
| `make clippy` | Run clippy on the crates of every scheme and zkVM, with the workspace lint policy and `clippy.toml`. |
| `make lint` | Run `make clippy`, then the local `rust-standards-check` tool. |

Each scheme and each zkVM also has targeted recipes, such as `make test-slh-dsa` and `make test-sp1`.
The targeted recipes of a scheme need no zkVM toolchain.
`signatures/<scheme>/scheme.mk` and `zkvms/<zkvm>/zkvm.mk` define the targeted recipes, and the root `Makefile` includes them.

Run `make help` to see all recipes.

## Instructions for the contributors

### To add a signature scheme

1. Make the directory `signatures/<scheme>` with a `README.md`.
2. Add the zkVM-agnostic crates to it, such as `core`, `circuit`, and `kat`.
3. Add the known answer test vectors to `signatures/<scheme>/kats`, and record their source.
4. Add the crates to `members` and to `workspace.dependencies` in the root `Cargo.toml`.
5. Add `signatures/<scheme>/scheme.mk` with the recipes `check-<scheme>`, `clippy-<scheme>`, and `test-<scheme>`.
6. In `scheme.mk`, add `<scheme>` to `SCHEMES`.
7. Add `<scheme>` to the `scheme` matrix in `.github/workflows/ci.yml`.
8. For each zkVM, add a guest program and a host in `zkvms/<zkvm>/<scheme>`.
9. Add the new guest and host crates to `zkvms/<zkvm>/zkvm.mk`.
10. Add one row for each parameter set and zkVM to the results table.

### To add a zkVM

1. Make the directory `zkvms/<zkvm>` with a `README.md` that describes the toolchain.
2. For each signature scheme, add a guest program and a host in `zkvms/<zkvm>/<scheme>`.
3. Add `zkvms/<zkvm>/zkvm.mk` with the recipes `guest-<zkvm>`, `check-<zkvm>`, `clippy-<zkvm>`, and `test-<zkvm>`.
4. In `zkvm.mk`, add `<zkvm>` to `ZKVMS`.
5. Name each benchmark recipe `bench-<zkvm>-<scheme>-<benchmark>`, such as `bench-sp1-slh-dsa-execution`.
6. Name each example recipe `example-<zkvm>-<scheme>-<example>`, such as `example-sp1-slh-dsa-prove-on-spn`.
7. Add `.github/scripts/setup-<zkvm>.sh`, which installs the toolchain on the CI runner.
8. Add `<zkvm>` to the `zkvm` matrix in `.github/workflows/ci.yml`.
9. Add one row for each signature scheme to the results table.

The root `Makefile` includes each `scheme.mk` and `zkvm.mk` file automatically.
`make check`, `make clippy`, and `make test` run the recipes of every name in `SCHEMES` and `ZKVMS`.
