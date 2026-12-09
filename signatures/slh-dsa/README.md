# SLH-DSA

## Overview

This directory implements FIPS 205 (SLH-DSA) signature verification for zkVM guest programs.
It implements only these two interfaces:

1. `slh_verify`, the pure SLH-DSA verify function of the external interface, with a context string.
2. `slh_verify_internal`, the verify function of the internal interface.

It does not implement HashSLH-DSA, the pre-hash variant of the external interface.

The supported parameter set is SLH-DSA-SHAKE-128s.

The implementation passes the NIST ACVP signature verification vectors for SLH-DSA-SHAKE-128s, for the internal interface and for pure SLH-DSA.
`kats/README.md` records the source of these vectors for sake of reproduction.
The tests check these vectors natively, and they check the pure SLH-DSA vectors inside the executor of each zkVM.

## Layout

| Directory | Crate | Content |
| --- | --- | --- |
| `core` | `slh-dsa` | The `no_std` verify functions, generic over the parameter set and the Keccak permutation. |
| `circuit` | `slh-dsa-circuit` | The zkVM-agnostic guest logic: the verification request, the verdict, and the public values. |
| `kat` | `slh-dsa-kat` | The parser for the known answer test vectors. |
| `kats` | | The known answer test vectors and their source. |

The guest program and the host for each zkVM are in `zkvms/<zkvm>/slh-dsa`.

## Guest program

The guest program of each zkVM reads four byte-vectors from its input: the public key, the message, the context string, and the signature.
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

## Usage

Use the `slh-dsa` crate with `default-features = false` in a zkVM guest program.

The last argument of `verify` is the Keccak permutation for SHAKE256.
In a guest, use the permutation that calls the Keccak precompile of the zkVM, such as `Sp1Keccak` for SP1.
`zkvms/sp1/README.md` shows a full SP1 guest program.

`from_bytes` returns an error when the public key or the signature has a wrong length.
`Context::new` returns an error when the context string is longer than 255 bytes.
Use `Context::empty()` when the signer used no context string.
Use `verify_internal` only to verify a signature from the FIPS 205 internal interface, `slh_sign_internal`.
