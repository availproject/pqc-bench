# pqc-bench

This repository measures the cost to verify digital signatures inside zkVMs.
Each signature scheme has one zkVM-agnostic implementation, and each zkVM has a guest program and a host for each scheme.

## Results

| Statement | Scheme | zkVM | Cycles | Proof size | Proving time | Verification time | Machine |
| :-- | :-- | :-- | --: | --: | --: | --: | :-- |
| Aggregate of 1200 signatures | [leanXMSS](signatures/lean-xmss/README.md#aggregation-cost-in-leanvm) | [leanVM `7ae421f`](zkvms/leanvm/README.md) | 634,645 | 203.7 KiB | 1.43 s | 8.72 ms | M1 Max |
| GRANDPA justification, 801 of 1200 authorities | [leanXMSS](signatures/lean-xmss/README.md#grandpa-justification-cost-in-leanvm) | [leanVM `7ae421f`](zkvms/leanvm/README.md) | 463,759 | 194.2 KiB | 1.20 s | 5.68 ms | M1 Max |
| BABE header range, 64 headers, 1200 authorities | [leanXMSS](signatures/lean-xmss/README.md#babe-header-range-cost-in-leanvm) | [leanVM `7ae421f`](zkvms/leanvm/README.md) | 2,871,741 | 201.5 KiB | 2.90 s | 7.06 ms | M1 Max |
| GRANDPA justification, 801 of 1200 authorities | [leanXMSS](signatures/lean-xmss/README.md#grandpa-justification-cost-in-leanvm) | [SP1 v6.10.0](zkvms/sp1/README.md#leanxmss-grandpa-justifications-and-babe-header-ranges) | 92,689,332 | 1.21 MiB | 23 s | 51.9 ms | SPN |
| BABE header range, 64 headers, 1200 authorities | [leanXMSS](signatures/lean-xmss/README.md#babe-header-range-cost-in-leanvm) | [SP1 v6.10.0](zkvms/sp1/README.md#leanxmss-grandpa-justifications-and-babe-header-ranges) | 12,527,491 | 1.21 MiB | 20 s | 41.8 ms | SPN |
| One signature verification | [SLH-DSA-SHAKE-128s](signatures/slh-dsa/README.md) | [SP1 v6.10.0](zkvms/sp1/README.md) | 1,358,839 | n/a | 94.8 s | n/a | Xeon Gold 5418Y |
| One signature verification | [SLH-DSA-TurboSHAKE-128s](signatures/slh-dsa/README.md#slh-dsa-turboshake-128s) (experimental) | [SP1 PR #3091](zkvms/sp1/README.md#slh-dsa-turboshake-128s) | 1,418,826 | n/a | n/a | n/a | Xeon Gold 5418Y |
| One signature verification | [SLH-DSA-SHAKE-128s](signatures/slh-dsa/README.md) | [ZisK v1.4.0-alpha](zkvms/zisk/README.md) | 229,143 | n/a | n/a | n/a | i7-1260P |

- **M1 Max:** Apple M1 Max, 10 cores, 32 GB RAM; leanVM's experimental prover at log inverse rate 2, compiled for the machine's CPU.
- **SPN:** the Succinct Prover Network (mainnet auction), compressed STARK; proving time is the network's created-to-fulfilled time, and verification ran on the M1 Max. SP1 cycles are RISC-V instructions, with each Keccak permutation in SP1's precompile.
- **Xeon Gold 5418Y:** Intel Xeon Gold 5418Y, 58.6 GB RAM; SP1 compressed STARK on the CPU.
- **i7-1260P:** Intel Core i7-1260P, 15.3 GiB RAM; ZisK emulator only, with no proof.
- The SLH-DSA cycles are the median over the vectors that must verify. Its prover gas and Succinct Prover Network cost are in the [SP1 README](zkvms/sp1/README.md).
- SLH-DSA-TurboSHAKE-128s needs the 12-round Keccak precompile of an unmerged SP1 PR. Its median prover gas is 0.674 times that of SLH-DSA-SHAKE-128s.
- On the Succinct Prover Network, a proof of one SLH-DSA verification costs 0.4569 PROVE, and the base fee is almost all of it.
  In a proof of 100 verifications, one verification costs 0.0065 PROVE.
- The ZisK cycles are ZisK steps, which ZisK counts after it transpiles RISC-V into its own instruction set, and not SP1 instructions.

Each row links to the README with the full results and the command that reproduces them.
[BENCHMARKS.md](BENCHMARKS.md) indexes every benchmark, and [`bench/`](bench) keeps the raw output of each run.

## Prerequisites

You need these tools:

1. A stable Rust toolchain, version 1.96 or newer.
   CI uses Rust 1.100.1.
2. GNU Make, for the recipes in the `Makefile`.

Each zkVM needs its own toolchain.
`zkvms/sp1/README.md` describes the SP1 toolchain.
`zkvms/zisk/README.md` describes the ZisK toolchain.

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
