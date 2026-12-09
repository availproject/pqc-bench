# Benchmark results

This page collects the benchmark results of this repository in one place.
Each section names the machine, the command that reproduces it, and the README that holds the full data.

## Summary

| Scheme | zkVM | What one proof proves | Cycles | CPU proof time | Proof size | Verification time |
| :-- | :-- | :-- | --: | --: | --: | --: |
| SLH-DSA-SHAKE-128s | SP1 v6.10.0 | One signature verifies | 1,358,839 | 94.8 s ¹ | compressed STARK | n/a |
| leanXMSS | leanVM `7ae421f` | 1200 signatures verify, each on its own message | 634,645 | 1.43 s ² | 203.7 KiB | 8.72 ms |
| leanXMSS | leanVM `7ae421f` | A GRANDPA justification: 801 of 1200 authorities voted for the target | 463,759 | 1.20 s ² | 194.2 KiB | 5.68 ms |
| leanXMSS | leanVM `7ae421f` | The same, every vote for the target's grandchild through two 1 KiB headers | 616,923 | 1.19 s ² | 199.3 KiB | 5.46 ms |

¹ Intel(R) Xeon(R) Gold 5418Y with 58.6 GB RAM.
² Apple M1 Max with 10 cores and 32 GB RAM, experimental prover, log inverse rate 2.

The rows are not directly comparable:

- **The units differ.** An SP1 cycle is one RISC-V instruction. A leanVM cycle is one instruction of leanVM's six-instruction machine over the field GF(2^128), and one of its instructions is a whole Keccak-f permutation.
- **The machines differ.** The SLH-DSA time is from a server CPU, the leanXMSS times from a laptop.
- **The statements differ.** The SLH-DSA row proves one verification, and the leanXMSS rows prove hundreds in one proof.

What the rows do show: leanXMSS on leanVM proves the signatures of a full Avail validator set in about 1.2 s on a laptop, where one SLH-DSA verification on SP1 takes about 95 s on a server.
Most of that gap likely comes from the design of the two, not the hardware: leanXMSS needs about 100 Keccak permutations a verification, and leanVM proves each in one instruction.

## SLH-DSA on SP1

Full data: [zkvms/sp1/README.md](zkvms/sp1/README.md#slh-dsa).

### Execution cost

The SP1 execution cost of verify for the pure SLH-DSA vectors that must verify:

```bash
make bench-sp1-slh-dsa-execution
```

| Metric | Minimum | Median | Maximum |
| --- | ---: | ---: | ---: |
| Instructions | 1,348,568 | 1,358,839 | 1,358,839 |
| Syscalls | 2,165 | 2,207 | 2,207 |
| Prover gas | 4,124,810 | 4,165,390 | 4,165,390 |

### Proving time

One compressed STARK proof on the CPU of an Intel(R) Xeon(R) Gold 5418Y with 58.6 GB RAM:

```bash
make bench-sp1-slh-dsa-prove-cpu
```

| Proof | Time |
| --- | ---: |
| Compressed STARK | 94.8 s (94.1 s to 95.5 s) |

### On the Succinct Prover Network

One verification of [ACVP case 337](signatures/slh-dsa/kats/slh-dsa-shake-128s-sigver.kat#L1), proved on the Succinct Prover Network: [request](https://explorer.succinct.xyz/request/0x010c3f792dd61d5e8e2802a7f0e6749d123391fd2f85c89efe180308e27b2278).

| Cycles | Prover gas | Proof time | Cost |
| ---: | ---: | ---: | ---: |
| 1,348,568 | 4,165,390 PGU | 13 s | 0.4569 PROVE, about 0.05 USD |

The root [README](README.md) gives how the cost is computed and how to reproduce it.

## leanXMSS

Full data: [signatures/lean-xmss/README.md](signatures/lean-xmss/README.md).

A leanXMSS public key is 32 bytes and a signature is 1556 bytes.
The signed message is Keccak-256 of the 53-byte payload of an Avail GRANDPA precommit.

### Native cost

On one core of an Apple M1 Max:

```bash
make bench-lean-xmss-native
```

| Operation | Time |
| --- | ---: |
| Sign | 4.04 ms |
| Verify | 17.1 µs |
| Key generation, per leaf | 21.7 µs |

The 1200 signatures of a full Avail validator set take about 20 ms to verify natively.
A full key over 2^32 leaf indices takes about 26 hours to generate on one core.

### Aggregation in leanVM

One proof that N validators each signed their message, with leanVM's own aggregation program:

```bash
make bench-leanvm-lean-xmss-aggregation
```

| Validators | Cycles | Cycles per signature | Proof size | Raw signatures | Proving time | Signatures per second | Verification time |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 16,781 | 16,781 | 154.6 KiB | 1.5 KiB | 0.077 s | 13 | 7.83 ms |
| 100 | 68,018 | 680 | 166.6 KiB | 152 KiB | 0.221 s | 452 | 8.19 ms |
| 600 | 325,481 | 542 | 197.4 KiB | 912 KiB | 0.797 s | 753 | 8.59 ms |
| 1200 | 634,645 | 528 | 203.7 KiB | 1.78 MiB | 1.428 s | 841 | 8.72 ms |

The whole run took 59 s and used at most 2.05 GiB RAM.

### GRANDPA justification in leanVM

One proof, with this repository's [zkDSL program](zkvms/leanvm/lean-xmss/guest/vectorx_justification.py), that the fewest authorities above two thirds of N voted for one commit target or its descendants, once with every vote for the target and once with every vote for its grandchild, through two ancestry headers of 1024 bytes:

```bash
make bench-leanvm-lean-xmss-vectorx
```

| Authorities | Signers | Votes for | Cycles | Cycles per signer | Proof size | Proving time | Verification time |
| ---: | ---: | :-- | ---: | ---: | ---: | ---: | ---: |
| 100 | 67 | target | 44,331 | 661 | 164.1 KiB | 0.143 s | 4.77 ms |
| 100 | 67 | grandchild | 57,901 | 864 | 154.0 KiB | 0.170 s | 4.97 ms |
| 600 | 401 | target | 235,177 | 586 | 185.4 KiB | 0.633 s | 5.48 ms |
| 600 | 401 | grandchild | 312,229 | 778 | 191.9 KiB | 0.644 s | 5.46 ms |
| 1200 | 801 | target | 463,759 | 578 | 194.2 KiB | 1.195 s | 5.68 ms |
| 1200 | 801 | grandchild | 616,923 | 770 | 199.3 KiB | 1.193 s | 5.46 ms |

The whole run took 65 s and used at most 1.8 GiB RAM.

## What the leanXMSS results show

- **Each signature is cheap after the first.**
  Aggregation costs about 530 cycles a signature past the first, and the first costs about 17,000 cycles and 155 KiB of proof.
  leanVM's own README gives 693,000 cycles for 1300 signatures, about 533 a signature, which matches.
- **The proof is constant in size.**
  For 1200 validators, one proof of about 200 KiB replaces 1.78 MiB of raw leanXMSS signatures, about 9 times smaller.
  It is still about 2.7 times the 75 KiB of the 1200 ed25519 signatures Avail uses today.
- **Verification hardly grows with N.**
  It takes 5 ms to 9 ms from 1 to 1200 signatures.
- **The full GRANDPA check costs about 9% more a signer than bare aggregation.**
  At 1200 authorities a signer voting for the target costs 578 cycles, against 528 a signature in aggregation.
  The extra pays for hashing the authority set and checking that no authority counts twice.
- **A vote for a descendant costs about 190 cycles more.**
  It pays for the signer's own payload and message, and for the walk through the ancestry headers to the target.
  With every one of 801 votes for a grandchild, the proof takes 617,000 cycles, and about the same 1.2 s to prove.

## Caveats

- Each result is from one machine, and each proving time is the mean of 3 proofs.
- leanVM's parameters are not final, and leanVM is not production ready.
- The leanXMSS keys of the benchmarks are pruned to one leaf.
  A signature of a pruned key has the same size and verification cost as one of a full key.
- The GRANDPA program hashes ancestry headers with Keccak-256, not Avail's Blake2b, and proves no header ranges or authority set rotations.
  [Compared with Avail's GRANDPA](signatures/lean-xmss/README.md#compared-with-avails-grandpa) lists every gap against Avail and SP1 Vector.
- There is no SP1 result for leanXMSS yet.
  leanVM's leanXMSS hashes with its own Keccak-256 crate, which SP1's Keccak precompile does not accelerate without a patch, so an unpatched SP1 run would mostly measure software Keccak.

## Machines

| Machine | Used for |
| --- | --- |
| Intel(R) Xeon(R) Gold 5418Y, 58.6 GB RAM | SLH-DSA proving on SP1 |
| Apple M1 Max, 10 cores, 32 GB RAM | leanXMSS native, aggregation, and GRANDPA benchmarks |
| Succinct Prover Network, mainnet auction | SLH-DSA network proof |
