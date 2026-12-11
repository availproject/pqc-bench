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

### SLH-DSA-TurboSHAKE-128s

`TurboShake128s` is an experimental parameter set, which is not in FIPS 205.
It is SLH-DSA-SHAKE-128s with TurboSHAKE256 of RFC 9861, with the domain separation byte `0x1F`, in place of SHAKE256.
TurboSHAKE256 with this byte is the SHAKE256 sponge over Keccak-p[1600, 12], the last 12 rounds of Keccak-f[1600].
Thus `TurboShake128s` has the parameters, key size, and signature size of `Shake128s`, and its verify function is the same code with a different permutation.

Verify a `TurboShake128s` signature with a 12-round permutation, such as `NativeKeccakP12` natively or `Sp1KeccakP12` in SP1.
The caller selects the permutation, and a 24-round permutation rejects each valid signature.
The tests check the sponge with `NativeKeccakP12` against the TurboSHAKE256 vectors of RFC 9861.
NIST has no vectors for this parameter set, so `kats/README.md` describes how this repository made its vectors.

## Layout

| Directory | Crate | Content |
| --- | --- | --- |
| `core` | `slh-dsa` | The `no_std` verify functions, generic over the parameter set and the Keccak permutation. |
| `circuit` | `slh-dsa-circuit` | The zkVM-agnostic guest logic: the verification request, the verdict, the public values, and their SHAKE256 digest. |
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

Some zkVMs cannot hold these public values.
For example, ZisK has at most 256 bytes of public values.
A guest for such a zkVM commits a `VerificationClaimDigest` of 33 bytes: the verdict byte, then the SHAKE256 digest of items 2 to 5.
The verifier computes the digest of the inputs that it expects, and compares it with the committed digest.
`zkvms/zisk/README.md` describes the ZisK public values.

A signature or public key with a wrong length gives a rejected verdict.
FIPS 205 permits a context string of at most 255 bytes.
`VerificationRequest::new` returns an error for a longer context string, so the host refuses it before the guest starts.
If the guest input has a longer context string, the guest commits no public values, and the decoding of the public values fails.
A ZisK guest also commits nothing, but ZisK pads its public values with zero bytes.
These bytes decode as a rejected verdict with an all-zero digest, which does not match the digest of the expected inputs.

## Usage

Use the `slh-dsa` crate with `default-features = false` in a zkVM guest program.

The last argument of `verify` is the Keccak permutation for SHAKE256.
In a guest, use the permutation that calls the Keccak precompile of the zkVM, such as `Sp1Keccak` for SP1 or `ZiskKeccak` for ZisK.
`zkvms/sp1/README.md` and `zkvms/zisk/README.md` show full guest programs.

`from_bytes` returns an error when the public key or the signature has a wrong length.
`Context::new` returns an error when the context string is longer than 255 bytes.
Use `Context::empty()` when the signer used no context string.
Use `verify_internal` only to verify a signature from the FIPS 205 internal interface, `slh_sign_internal`.
