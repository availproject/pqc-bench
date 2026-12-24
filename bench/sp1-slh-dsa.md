# SLH-DSA-SHAKE-128s on SP1 v6.10.0

- **Machine:** Intel(R) Xeon(R) Gold 5418Y, 58.6 GB RAM (CPU proving); the Succinct Prover Network (network proof)
- **Command:** `make bench-sp1-slh-dsa-execution; make bench-sp1-slh-dsa-prove-cpu; make example-sp1-slh-dsa-prove-on-spn`
- **Source:** recorded in [zkvms/sp1/README.md](../zkvms/sp1/README.md#slh-dsa); the network proofs on 2026-12-08 and 2026-12-10.

## Execution cost

The SP1 execution cost of verify for the pure SLH-DSA vectors that must verify:

```bash
make bench-sp1-slh-dsa-execution
```

| Metric | Minimum | Median | Maximum |
| --- | ---: | ---: | ---: |
| Instructions | 1,348,568 | 1,358,839 | 1,358,839 |
| Syscalls | 2,165 | 2,207 | 2,207 |
| Prover gas | 4,124,810 | 4,165,390 | 4,165,390 |

## Proving time

One compressed STARK proof of one verification on the CPU of an Intel(R) Xeon(R) Gold 5418Y with 58.6 GB RAM:

```bash
make bench-sp1-slh-dsa-prove-cpu
```

| Proof | Time |
| --- | ---: |
| Compressed STARK | 94.8 s (94.1 s to 95.5 s) |

This time came from the benchmark before it proved a batch.
The benchmark now proves 100 verifications in one proof, and there is no result for the batch yet.

## On the Succinct Prover Network

Two compressed proofs on the mainnet auction network of the Succinct Prover Network.
The values come from the `GetProofRequestDetails` call of the network RPC.

| Proof | Request | Date | Cycles | Prover gas | Proof time | Cost |
| :-- | :-- | :-- | --: | --: | --: | --: |
| One verification of [ACVP case 337](../signatures/slh-dsa/kats/slh-dsa-shake-128s-sigver.kat#L1) | [request](https://explorer.succinct.xyz/request/0x010c3f792dd61d5e8e2802a7f0e6749d123391fd2f85c89efe180308e27b2278) | 2026-12-08 | 1,348,568 | 4,165,390 PGU | 13 s | 0.4569 PROVE, about 0.05 USD |
| 100 verifications of ACVP cases 337 and 345, in turn | [request](https://explorer.succinct.xyz/request/0xd063d0fffda99779f5c18d8839ab44c48b385c95582b3494e45779b0cd175a61) | 2026-12-10 | 97,996,374 | 381,569,661 PGU | 23 s | 0.6472 PROVE |

The proof of one verification came from `prove_on_spn` before it proved a batch.

### Cost for each signature

The network charges a base fee for each request, and a gas price for each PGU:

```text
cost = base fee + prover gas × gas price
```

| Proof | Base fee | Gas price | Gas cost | Total cost | Cost for each signature |
| :-- | --: | --: | --: | --: | --: |
| One verification | 0.4554 PROVE | 0.37 PROVE for 10⁹ PGU | 0.0015 PROVE | 0.4569 PROVE | 0.4569 PROVE |
| 100 verifications | 0.4946 PROVE | 0.40 PROVE for 10⁹ PGU | 0.1526 PROVE | 0.6472 PROVE | 0.0065 PROVE |

The base fee is 99.7% of the cost of the proof of one verification.
In a batch of 100, the 100 signatures share one base fee.
Thus one signature costs 0.0065 PROVE in the batch, about 70 times less than in a proof of its own.
The gas cost for each signature is almost the same in both proofs: 0.0015 PROVE.

The batch also shows the fixed cost of one execution of a guest program.
In the batch, one verification takes 979,963 cycles and 3,815,696 PGU.
In a proof of its own, one verification takes 1,348,568 cycles and 4,165,390 PGU.
Thus each execution has a fixed cost of about 370,000 cycles.
