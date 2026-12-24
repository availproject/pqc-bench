# SLH-DSA-SHAKE-128s on ZisK v1.4.0-alpha

- **Machine:** NVIDIA GeForce RTX 4090, 24 GB, driver 595.112.13, compute capability 8.9; two AMD EPYC 7452 CPUs, 128 threads, 1 TiB RAM; Ubuntu 24.04.2, in the `nvidia/cuda:12.9.1-devel-ubuntu24.04` image with Rust 1.100.1 (proving time). The step count does not depend on the machine.
- **Command:** `make bench-zisk-slh-dsa-execution`; the `docker build` and `docker run` commands of [zkvms/zisk/README.md](../zkvms/zisk/README.md#proving-time)
- **Date:** 2026-12-23
- **Commit:** `d830e96`
- **Source:** recorded in [zkvms/zisk/README.md](../zkvms/zisk/README.md#slh-dsa)

## Execution cost

The ZisK execution cost of verify for the pure SLH-DSA vectors that must verify.
The benchmark executes the guest in the ZisK emulator, and it needs no proving key.

```bash
make bench-zisk-slh-dsa-execution
```

| Metric | 100 signatures | Per signature |
| --- | ---: | ---: |
| Steps | 13,044,648 | 130,446 |

## Proving time

VADCOP final STARK proofs of 100 signatures, on the RTX 4090.
The benchmark makes one proof, verifies it, and checks its digest, then makes 10 more proofs.

| Metric | 100 signatures | Per signature |
| --- | ---: | ---: |
| First proof | 15.464s | 154.643ms |
| Minimum proving time | 14.937s | 149.375ms |
| Median proving time | 15.171s | 151.713ms |
| Maximum proving time | 15.309s | 153.089ms |
| Proof verification | 3.207ms | 32.070µs |
| Proof size | 412760 bytes | 4127 bytes |

The benchmark divides the proof size with integers, so the exact size per signature is 4,127.6 bytes.

| Phase | First proof | Median of the 10 proofs |
| --- | ---: | ---: |
| Execution | 1.08 s | 1.07 s |
| Witness contributions | 1.96 s | 2.00 s |
| Inner proofs | 11.75 s | 11.85 s |
| VADCOP final proof | 0.24 s | 0.20 s |

The one-time setup of the program took 65.9 s, after the proving key and its constant tree files were installed.
ZisK warned that the GPU memory is short, and it kept one prefetch unit and three constant cache slots.
