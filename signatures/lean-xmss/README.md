# leanXMSS

## Overview

This directory has the zkVM-agnostic crates for leanXMSS, the stateful hash-based signature of [leanVM](https://github.com/leanEthereum/leanVM).
leanXMSS is one XMSS tree of height 32 over WOTS+C one-time keys, with Keccak-256 as the hash.
A public key is 32 bytes, a signature is 1556 bytes, and a message is 32 bytes.

The crates do not implement leanXMSS.
They wrap the `lean_xmss` crate of leanVM, at the commit that the root `Cargo.toml` pins.
The leanVM [leanXMSS specification](https://github.com/leanEthereum/leanVM/releases/download/doc-latest/leanXMSS.pdf) gives the parameters, and it says that they are not final.

## What is signed

The signed messages are the GRANDPA precommits of the [Avail](https://github.com/availproject/avail) validators.
Avail finalizes blocks with `pallet_grandpa`, with at most 1200 active validators, and its block number is a `u32`.
Each validator signs the localized payload of `sp_consensus_grandpa`:

```text
(Message::Precommit { target_hash: H256, target_number: u32 }, round: u64, set_id: u64).encode()
```

This payload has 53 bytes.
A leanXMSS key signs 32 bytes, so the message is Keccak-256 of the payload.
Avail hashes with `blake2_256`, but leanVM proves Keccak-256 natively and Blake2b would have to be built from bits in its field, so the message here uses Keccak-256.
`GrandpaPrecommit` in the `lean-xmss` crate makes the payload and the message.

## Layout

| Directory | Crate | Content |
| --- | --- | --- |
| `core` | `lean-xmss` | The `no_std` public key, signature, and verify function, and the GRANDPA precommit message. The feature `signing` adds pruned signing keys. |
| `kat` | `lean-xmss-kat` | The parser for the known answer test vectors, and the example that makes them. |
| `kats` | | The known answer test vectors and their source. |

The host for each zkVM is in `zkvms/<zkvm>/lean-xmss`.

## Keys

A key over all $2^{32}$ leaf indices hashes $2^{32}$ one-time keys.
The test vectors and the benchmarks use pruned keys over a small range of leaf indices.
A signature of a pruned key has the same size and the same verification cost as a signature of a full key, but its public key is not the public key of the full key.

A key must never sign two messages at the same leaf index.

## Native cost

Run this command to measure the native cost of key generation, signing, and verification:

```bash
make bench-lean-xmss-native
```

| Operation | Time |
| --- | ---: |
| Sign | 4.04 ms |
| Verify | 17.1 µs |
| Key generation, per leaf | 21.7 µs |

These are from an **Apple M1 Max** with 10 cores and 32 GB RAM, on one core.
At 17.1 µs each, the 1200 signatures of a full Avail validator set take about 20 ms to verify.
At 21.7 µs per leaf, a full key over $2^{32}$ leaf indices takes about 26 hours to generate on one core.

## Aggregation cost in leanVM

The [leanVM host](../../zkvms/leanvm/README.md) proves one aggregate of the GRANDPA precommits of N Avail validators.
Run this command to measure it:

```bash
make bench-leanvm-lean-xmss-aggregation
```

| Validators | Cycles | Cycles per signature | Proof size | Raw leanXMSS signatures | Proving time | Signatures per second | Verification time |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 16,781 | 16,781 | 154.6 KiB | 1.5 KiB | 0.077 s | 13 | 7.83 ms |
| 100 | 68,018 | 680 | 166.6 KiB | 152 KiB | 0.221 s | 452 | 8.19 ms |
| 600 | 325,481 | 542 | 197.4 KiB | 912 KiB | 0.797 s | 753 | 8.59 ms |
| 1200 | 634,645 | 528 | 203.7 KiB | 1.78 MiB | 1.428 s | 841 | 8.72 ms |

These are from an **Apple M1 Max** with 10 cores and 32 GB RAM, with the experimental prover, log inverse rate 2, and code compiled for the CPU of the machine.
The proving time is the mean of 3 proofs.
The whole run took 59 s and used at most 2.05 GiB RAM.

Each signature past the first adds about 530 cycles.
The first signature costs about 17,000 cycles and 155 KiB of proof, which the aggregate pays once.
The leanVM README gives 693,000 cycles for 1300 signatures, or about 533 per signature.

For the 1200 validators of Avail, one proof of 204 KiB replaces 1.78 MiB of raw leanXMSS signatures, about 9 times smaller.
It takes 1.43 s to prove and 8.7 ms to verify, and the verification time grows little with N.
The 1200 ed25519 signatures of Avail today take 75 KiB, so the aggregate is about 2.7 times larger than them.

These results are from one machine, and the leanVM parameters are not final.

## GRANDPA justification cost in leanVM

The [leanVM GRANDPA program](../../zkvms/leanvm/README.md) proves a full GRANDPA justification, not only the signatures.
It proves that M of N authorities, with M the fewest above two thirds of N, voted for one commit target or its descendants:

- the authority set and the commit's precommit are hashed with Keccak-256 inside the proof, into the public statement digest;
- each signer's authority index is greater than the one before and below N, so no authority counts twice;
- each signer's leanXMSS signature verifies, under the key at its index, on Keccak-256 of its own precommit's payload, at the commit's round and set id;
- each signer's precommit is the commit's, or one for a block that the ancestry headers link to the commit's target, by following parent hashes.

The program hashes each ancestry header with Keccak-256 and reads its parent hash from its first 32 bytes.
Avail hashes headers with Blake2b, so this assumes an Avail that hashes headers with Keccak-256 instead.
A justification may carry up to 64 ancestry headers of up to 35,087 bytes each.

Run this command to measure it:

```bash
make bench-leanvm-lean-xmss-vectorx
```

The benchmark proves each justification twice: once with every signer voting for the target, and once with every signer voting for the target's grandchild, through two ancestry headers of 1024 bytes.
A real justification falls between the two: most votes are for the target itself.

| Authorities | Signers | Votes for | Cycles | Cycles per signer | Proof size | Proving time | Verification time |
| ---: | ---: | :-- | ---: | ---: | ---: | ---: | ---: |
| 100 | 67 | target | 44,331 | 661 | 164.1 KiB | 0.143 s | 4.77 ms |
| 100 | 67 | grandchild | 57,901 | 864 | 154.0 KiB | 0.170 s | 4.97 ms |
| 600 | 401 | target | 235,177 | 586 | 185.4 KiB | 0.633 s | 5.48 ms |
| 600 | 401 | grandchild | 312,229 | 778 | 191.9 KiB | 0.644 s | 5.46 ms |
| 1200 | 801 | target | 463,759 | 578 | 194.2 KiB | 1.195 s | 5.68 ms |
| 1200 | 801 | grandchild | 616,923 | 770 | 199.3 KiB | 1.193 s | 5.46 ms |

These are from an **Apple M1 Max** with 10 cores and 32 GB RAM, with the experimental prover, log inverse rate 2, and code compiled for the CPU of the machine.
The proving time is the mean of 3 proofs, after one proof that also compiles the program.
The whole run took 65 s and used at most 1.8 GiB RAM.

At 1200 authorities a signer voting for the target costs 578 cycles, against 528 cycles a signature in the aggregation above, about 9% more.
The difference is the work the aggregation does not do: hashing the 1200 keys of the set and checking each signer's index.
A signer voting for the grandchild costs about 190 cycles more: its own payload, built from its target hash and eight range-checked bytes, one more Keccak permutation for its message, and two steps of the walk to the target.
The proving time barely changes at 600 and 1200 authorities, though the cycle count grows by a third.
The proof is also smaller and faster to verify than the aggregate proof.
The aggregation guest is a much larger program, which also verifies child proofs and leanSPHINCS signatures.

These results are from one machine, and the leanVM parameters are not final.

## Compared with Avail's GRANDPA

These checks match Avail, from its runtime and from [SP1 Vector](https://github.com/availproject/sp1-vector), Avail's SP1 proof of GRANDPA justifications:

| Check | Avail and SP1 Vector | This program |
| --- | --- | --- |
| Signed payload | `(Message::Precommit { target_hash, target_number: u32 }, round: u64, set_id: u64).encode()`, 53 bytes, tag `1` | The same 53 bytes |
| Weights | `pallet_grandpa` gives each authority weight 1 | Each authority counts once |
| Threshold | `3 * signers > 2 * authorities` | The same, so 801 of 1200 |
| Authorities | At most 1200 active validators (`MaxActiveValidators`) | Benchmarked at 100, 600, and 1200 |
| Distinct signers | A set of signer keys | Strictly increasing authority indices |
| Precommits for descendants | Each linked to the target by the `votes_ancestries` headers, through their parent hashes | The same, through the parent hash in each header's first 32 bytes |

These differ:

- **Signature scheme.** Avail's GRANDPA keys are ed25519, which sign the 53-byte payload itself.
  A leanXMSS key signs 32 bytes, so this program signs Keccak-256 of the payload.
  Avail validators would need leanXMSS GRANDPA keys, and leanXMSS is stateful: a validator must never sign twice at one leaf index, across restarts too.
- **Header hash.** SP1 Vector hashes the ancestry headers with Blake2b, as Avail does.
  This program hashes them with Keccak-256, which leanVM proves natively, so it needs an Avail that hashes headers with Keccak-256.
- **Binding a vote to its target.** The payload holds the target hash one byte in, across the program's 16-byte cells, while a header hash is two whole cells.
  The program rebuilds a signer's payload from the target's cells and eight hinted bytes, each range-checked as a byte, but does not check that the hinted bytes are the target's.
  A wrong byte changes a few bytes of the payload's target hash, so the signature then covers another hash: passing off a vote for another block needs that block's hash to agree with a header hash on the other bytes, a Keccak collision.
- **Malformed justifications.** SP1 Vector skips a precommit by a key outside the set and counts a repeated key once.
  This host refuses such a justification, so a real one would need those precommits removed first.
- **Authority set commitment.** SP1 Vector chains SHA-256 over the keys, `h = sha256(h ‖ pk)`.
  This program hashes all keys at once with Keccak-256, so its commitment is not the one the Vector contract holds.
- **Light client.** SP1 Vector also proves header ranges (decoding headers, linking them by Blake2b hash, and committing to them) and authority set rotations, from the consensus log of the epoch end header.
  This program proves one justification on a target hash it takes as input, and checks no header beyond the ancestry's links.

So the benchmark measures the signature work and the supermajority check of an Avail justification, with leanXMSS in place of ed25519.
It does not yet measure an Avail light client.
