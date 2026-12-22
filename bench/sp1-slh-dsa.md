# SLH-DSA-SHAKE-128s on SP1 v6.10.0

- **Machine:** Intel(R) Xeon(R) Gold 5418Y, 58.6 GB RAM (CPU proving); the Succinct Prover Network (network proof)
- **Command:** `make bench-sp1-slh-dsa-execution; make bench-sp1-slh-dsa-prove-cpu`
- **Source:** recorded in [zkvms/sp1/README.md](../zkvms/sp1/README.md#slh-dsa); the network proof on 2026-12-08.

## Execution cost

The SP1 execution cost of verify for the pure SLH-DSA vectors that must verify:

```bash
make bench-sp1-slh-dsa-execution
```

| Metric | Minimum | Median | Maximum |
| --- | ---: | ---: | ---: |
| Instructions | 798,716 | 820,707 | 820,707 |
| Syscalls | 2,165 | 2,207 | 2,207 |
| Prover gas | 3,729,588 | 3,761,550 | 3,761,550 |

The proving time and the network proof below are from before this change.

## Proving time

One compressed STARK proof on the CPU of an Intel(R) Xeon(R) Gold 5418Y with 58.6 GB RAM:

```bash
make bench-sp1-slh-dsa-prove-cpu
```

| Proof | Time |
| --- | ---: |
| Compressed STARK | 94.8 s (94.1 s to 95.5 s) |

## On the Succinct Prover Network

One verification of [ACVP case 337](../signatures/slh-dsa/kats/slh-dsa-shake-128s-sigver.kat#L1), proved on the Succinct Prover Network: [request](https://explorer.succinct.xyz/request/0x010c3f792dd61d5e8e2802a7f0e6749d123391fd2f85c89efe180308e27b2278).

| Cycles | Prover gas | Proof time | Cost |
| ---: | ---: | ---: | ---: |
| 1,348,568 | 4,165,390 PGU | 13 s | 0.4569 PROVE, about 0.05 USD |

The root [README](../README.md) gives how the cost is computed and how to reproduce it.
