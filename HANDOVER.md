# Handover: SLH-DSA-SHAKE-128s on ZisK

Branch `anjan/slh-dsa-shake-128s-for-zisk`, off `main` at `a8cc043`.
Goal: SLH-DSA-SHAKE-128s verification on ZisK, at feature parity with the SP1 implementation in `zkvms/sp1`.
Delete this file before opening the pull request.

## Commits so far

1. `slh-dsa-circuit`: `VerificationClaimDigest`, a verdict and a SHAKE256 digest of the inputs (see "Decisions").
2. ZisK guest `zkvms/zisk/slh-dsa/guest` (`slh-dsa-zisk-guest`): `ZiskKeccak`, `ZiskVerificationProgram`, the `slh_dsa_shake_128s` binary.
3. ZisK host `zkvms/zisk/slh-dsa/host` (`slh-dsa-zisk-host`): `ZiskExecutor`, `ZiskProver`, errors, and `tests/execution.rs`.
4. `zkvms/zisk/zkvm.mk`: `guest-zisk`, `check-zisk`, `clippy-zisk`, `test-zisk`.
5. Benchmarks `execution_cost` and `proving_time`, with the recipes `bench-zisk-slh-dsa-execution`, `bench-zisk-slh-dsa-prove-cpu`, `bench-zisk-slh-dsa-prove-gpu`, and `check-zisk-gpu`.
6. CI: `.github/scripts/setup-zisk.sh`, and `zisk` in the `zkvm` matrix of `.github/workflows/ci.yml`.

The commits are not signed.
Sign them on the new machine with `git rebase --exec 'git commit --amend --no-edit -S' main`, then force-push.

`make lint` on the new machine may remove or rewrite code comments.
This file records the reasons that some comments gave:
- `zisk_keccak.rs`: the call is sound because `KeccakState::lanes_mut` gives an exclusive borrow of a `[u64; 25]`.
  So the pointer is valid, aligned to 64 bits, and not aliased while the precompile permutes the state in place.
- Guest `Cargo.toml`: why `unsafe_code` is `deny` there, under "Decisions" below.
- `zisk_executor.rs` and `zisk_prover.rs`: one embedded client a process, under "ZisK gotchas" below.
- `zisk_prover.rs`: the proof is a STARK and is never wrapped into a SNARK.

## Decisions agreed with Anjan

- **ZisK v1.4.0-alpha**, the latest release, pinned as `=1.4.0-alpha` for `ziskos`, `zisk-sdk`, and `zisk-build`.
- **Unsafe code.**
  ZisK's Keccak-f precompile `ziskos::syscalls::syscall_keccak_f` is an `unsafe extern "C"` function, and `ziskos` has no safe wrapper for it.
  The workspace sets `unsafe_code = "forbid"`, which a crate cannot relax.
  So the guest `Cargo.toml` has its own `[lints]` table: a copy of the workspace lints with `unsafe_code = "deny"`.
  The single call in `zisk_keccak.rs` has `#[expect(unsafe_code, reason = ...)]` and a `SAFETY` comment.
  Keep that table in step with the workspace lints, and check it against the stricter rules on the new machine.
  The rejected alternative: ZisK's patched `tiny-keccak` through `[patch.crates-io]`, which would also change the `tiny-keccak` of other workspace crates.
- **Public values.**
  ZisK has at most 256 bytes of public output (64 slots of 32 bits).
  The SP1 guest commits verdict ‖ public key ‖ context length ‖ context ‖ message, which is up to 8,287 bytes for the known answer vectors.
  The ZisK guest commits 33 bytes: the verdict byte, then the SHAKE256 digest (32 bytes) of the bytes that follow the verdict in `VerificationClaim::to_public_values`.
  The verifier recomputes the digest from the inputs it expects.
  `VerificationClaimDigest::from_public_values` ignores the bytes after the 33, because ZisK pads its output with zeros.
  If the guest refuses a request (a context longer than 255 bytes), it commits nothing, and the zero bytes decode as "rejected" with an all-zero digest.
  A verifier detects this because the digest does not match.
- **Measure steps only.**
  ZisK steps are the counterpart of SP1 instructions.
  ZisK's cost, the counterpart of SP1 prover gas, needs the proving key, which is not installed, so the host does not report it.
  ZisK has no syscall count.
- **No proving runs.**
  The CPU and GPU proving recipes exist but have never been run.
  They need the proving key (`ziskup` without `--nokey`), and CPU proving peaks at about 43 GB of RAM.
- **STARK, not SNARK.**
  `ZiskProver` asks for `ProofKind::VadcopFinal`, ZisK's aggregated STARK.
  It is hash-based (Blake3), like SP1's compressed STARK.
  A PLONK or pilfflonk SNARK would need `.wrap(ProofKind::Snark)`, and the code never asks for one.
- **No prover network example.**
  ZisK has no public prover network like Succinct's, so `prove_on_spn` has no counterpart.

## Verified on the first machine

The first machine has an Intel Xeon Gold 5418Y, the same CPU as the SP1 proving row, with 56 GB RAM and Rust 1.100.1.

- `make test-slh-dsa` and `make clippy-slh-dsa` pass, including the five new `VerificationClaimDigest` tests.
  One of them checks the digest against `sha3::Shake256`.
- `make clippy-zisk` passes, and so does clippy of the host with `--features proving,gpu`.
- `make test-zisk` passes.
  All 14 external known answer vectors give the expected verdict in the ZisK emulator.
  For each vector, the committed digest equals the digest computed natively.
- `make bench-zisk-slh-dsa-execution`, over the two vectors that must verify:

  | Metric | Minimum | Median | Maximum |
  | --- | ---: | ---: | ---: |
  | Steps | 226,397 | 229,143 | 229,143 |

  SP1 v6.10.0 gives 1,358,839 instructions (median) for the same vectors.
  ZisK steps are counted after ZisK transpiles RISC-V into its own instruction set, so the two numbers are not the same unit.
  Say this in the README.

## Not verified

- `.github/scripts/setup-zisk.sh` has not run on a CI runner.
  The branch is pushed, but no pull request is open, so CI has not run.
- The proving benchmarks and `ZiskProver` have never run.
- `make check` and `make clippy` over the whole workspace were not run after the change, only the targeted recipes.

## What is left

1. Add `zkvms/zisk/README.md`, modeled on `zkvms/sp1/README.md`.
   It needs these parts:
   - Overview and crate table.
   - Prerequisites: the install command below, and the proving key for proving.
   - Tests and recipes.
   - SLH-DSA execution cost: the steps table above, with the note on units.
   - Proving time: recipes only, no results.
   - Usage: a guest that commits `VerificationClaimDigest`, and the host `ZiskStdin::write_slice` calls in the order the guest reads them.
2. Add `bench/zisk-slh-dsa.md`, with the machine, the command, the date, the commit, and the raw output of the execution benchmark.
3. Add a row to the `BENCHMARKS.md` table, and a row to the results table in the root `README.md`.
   That row's proving time, proof size, and verification time are n/a.
   In the root `README.md`, also say that `zkvms/zisk/README.md` describes the ZisK toolchain.
4. In `signatures/slh-dsa/README.md`, describe `VerificationClaimDigest` next to `VerificationClaim`, if that README lists the circuit types.
5. Open the pull request, check the `zisk` CI jobs, and fix `setup-zisk.sh` if it fails.
6. Sign the commits (see above).

## Set up ZisK on the new machine

ZisK needs Linux on x86_64 and Ubuntu 22.04 or newer.
Install the system packages listed in `.github/scripts/setup-zisk.sh`, then install the toolchain without a proving key:

```bash
curl -sSfL https://raw.githubusercontent.com/0xPolygonHermez/zisk/v1.4.0-alpha/ziskup/install.sh \
  | bash -s -- --version 1.4.0-alpha --nokey --cpu
```

`zkvm.mk` adds `$HOME/.zisk/bin` to `PATH`.
For the proving benchmarks, run the installer again without `--nokey`.

## ZisK gotchas

- **One embedded client a process.**
  `zisk_sdk` allows only one embedded client in a process.
  So there is one `ZiskExecutor` or one `ZiskProver` in each test or bench binary.
  The execution test is a single `#[test]` for this reason.
- **Executing needs no proving key; the full client does.**
  `ProverClient::embedded().build()` fails without `~/.zisk/provingKey`, even if you only execute.
  `ZiskExecutor` uses `ProverClient::embedded().execute_only()`, which loads no key but reports no cost.
- **Guest build output.**
  `cargo-zisk` builds the guest into `zkvms/zisk/slh-dsa/guest/target`, which `.gitignore` covers.
  It rebuilds the whole guest each time, which takes about 2 minutes.
  The host's `build.rs` calls `zisk_build::build_program("../guest")`, and `load_program!("slh_dsa_shake_128s")` reads the ELF path that it sets.
- **Harmless output.**
  The warning `unstable feature specified for -Ctarget-feature: unaligned-scalar-mem` comes from ZisK's own rustflags.
  The ZisK executor also prints `INFO` log lines.
- **Doc comments.**
  `clippy::doc_markdown` reads "ZisK" in a doc comment as a code identifier.
  The host uses `//` comments for this reason.
- **ZisK source.**
  The ZisK source at the release tag is the best reference; the docs do not cover the SDK.
  These are the useful files:
  - `sdk/src/embedded/execute_only.rs`
  - `prover-backend/src/output.rs`
  - `ziskos/entrypoint/src/io.rs`
  - `common/src/proof.rs` (`ProofKind`, `PublicValues`)
