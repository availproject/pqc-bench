# SLH-DSA-TurboSHAKE-128s on SP1 PR #3091

- **Machine:** Intel(R) Xeon(R) Gold 5418Y, in Docker
- **Command:** `make docker-sp1-slh-dsa-turboshake`
- **SP1:** [PR #3091](https://github.com/succinctlabs/sp1/pull/3091) at commit `a8a29305c9b934e47671b925f30d0f5ffe5bc303`, v6.10.0 and the `KECCAK_PERMUTE_12` precompile
- **Date:** 2026-12-11
- **Source:** recorded in [zkvms/sp1/README.md](../zkvms/sp1/README.md#slh-dsa-turboshake-128s)

Execution only, with no proof.
Both parameter sets verify the external records that must verify, and the records of both have the same messages and context strings.

```text
## SP1 execution cost of SLH-DSA-SHAKE-128s verify over 2 vectors

| Metric       |      Minimum |       Median |      Maximum |
| ------------ | ------------ | ------------ | ------------ |
| Instructions |      1348572 |      1358843 |      1358843 |
| Syscalls     |         2165 |         2207 |         2207 |
| Prover gas   |      4124813 |      4165393 |      4165393 |

## SP1 execution cost of SLH-DSA-TurboSHAKE-128s verify over 2 vectors

| Metric       |      Minimum |       Median |      Maximum |
| ------------ | ------------ | ------------ | ------------ |
| Instructions |      1336012 |      1418826 |      1418826 |
| Syscalls     |         2177 |         2315 |         2315 |
| Prover gas   |      2640936 |      2805787 |      2805787 |

## Median of SLH-DSA-TurboSHAKE-128s over median of SLH-DSA-SHAKE-128s

| Metric       |        SHAKE |   TurboSHAKE |    Ratio |
| ------------ | ------------ | ------------ | -------- |
| Instructions |      1358843 |      1418826 |    1.044 |
| Syscalls     |         2207 |         2315 |    1.049 |
| Prover gas   |      4165393 |      2805787 |    0.674 |
```
