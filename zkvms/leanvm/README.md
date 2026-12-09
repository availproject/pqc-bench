# leanVM

## Overview

This directory has the hosts for [leanVM](https://github.com/leanEthereum/leanVM), a minimal hash-based zkVM over Keccak-256, at the commit that the root `Cargo.toml` pins.

leanVM differs from the other zkVMs of this repository.
Its programs are written in zkDSL, a Python-shaped language over the binary field GF(2^128) with a native Keccak-256 instruction, not in Rust.
leanVM ships one fixed guest, `guests/lean_ethereum.py`, that verifies many leanXMSS and leanSPHINCS signatures and child proofs, and commits the `(public key, message)` claims.

This directory proves two statements:

- **Aggregation:** the host gives signatures to the fixed leanVM guest, and the proof attests that each public key signed its 32-byte message.
- **GRANDPA justification:** the zkDSL program `lean-xmss/guest/vectorx_justification.py` of this repository proves that more than two thirds of a committed authority set voted for one GRANDPA commit target or its descendants, linked to it by Keccak-256-hashed ancestry headers.
  It hashes the authority set and the precommit with Keccak-256 inside the proof, and checks that the signers have strictly increasing authority indices.
  Its leanXMSS verifier is copied from the fixed guest, at the commit that the root `Cargo.toml` pins.
- **BABE header range:** the zkDSL program `lean-xmss/guest/babe_header_range.py` proves that consecutive Avail headers, SCALE-encoded and hashed with Keccak-256, each pass BABE's header check against one committed epoch: the parent and number links, the slot, the `lean_vrf` slot claim, primary or secondary, and the leanXMSS seal on the pre-hash.
  Its leanXMSS verifier is the same copy, changed to read the signature from the seal's bytes.

| Directory | Crate | Content |
| --- | --- | --- |
| `lean-xmss/guest` | | The zkDSL GRANDPA justification and BABE header range programs. |
| `lean-xmss/host` | `lean-xmss-leanvm-host` | The hosts that prove and verify a leanVM aggregate of leanXMSS signatures, a GRANDPA justification, and a BABE header range, their tests, and their benchmarks. |

leanVM has two provers that make the same proof bytes: `stable`, the reference, and `experimental`, the fast one.
The host uses the stable prover, and the feature `experimental-prover` selects the experimental prover.

leanVM is not yet production ready, and its parameters are not final.

## Prerequisites

leanVM needs no toolchain besides the Rust toolchain in the root `README.md`.
Cargo fetches it as a git dependency.

## Tests

Run the leanVM tests with this command:

```bash
make test-leanvm
```

The tests prove and verify one aggregate of the leanXMSS vectors that must verify.
They check that the host refuses each vector that must not verify, because leanVM cannot prove an invalid signature.
They also prove and verify a GRANDPA justification of 3 of 4 authorities, and check that the program refuses a repeated signer and a signer outside the set even when the host's own checks are skipped.
They prove and verify a BABE header range of primary and secondary headers, and check that the program refuses, with the host's checks skipped, a seal by another authority, a VRF proof that does not open the root, a score above the threshold, a secondary claim by another authority, a slot outside the epoch, headers that do not link, and forged hints.

| Recipe | Action |
| --- | --- |
| `make check-leanvm` | Type-check the leanVM host with the stable and the experimental prover. |
| `make clippy-leanvm` | Run clippy on the leanVM host. |

## leanXMSS

### Aggregation cost

Run this command to prove one aggregate of the GRANDPA precommits of 1, 100, 600, and 1200 Avail validators:

```bash
make bench-leanvm-lean-xmss-aggregation
```

It uses the experimental prover and compiles for the CPU of the machine.
It prints the cycles, the proof size, the proving time, and the verification time of each aggregate.
