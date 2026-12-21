# SLH-DSA-SHAKE-128s on ZisK v1.4.0-alpha

- **Machine:** 12th Gen Intel(R) Core(TM) i7-1260P, 15.3 GiB RAM, Ubuntu 26.10, Rust 1.100.1 (execution cost); Intel(R) Xeon(R) Gold 5418Y, 16 vCPUs, 58.6 GB RAM, Ubuntu 26.04.1, Rust 1.100.1 (proving time)
- **Command:** `make bench-zisk-slh-dsa-execution; make bench-zisk-slh-dsa-prove-cpu`
- **Date:** 2026-12-10
- **Commit:** `578a6de` (execution cost); `14f3875` with the changes of this branch (proving time)
- **Source:** recorded in [zkvms/zisk/README.md](../zkvms/zisk/README.md#slh-dsa)

## Execution cost

The ZisK execution cost of verify for the pure SLH-DSA vectors that must verify.
The benchmark executes the guest in the ZisK emulator, and it needs no proving key.

```bash
make bench-zisk-slh-dsa-execution
```

| Metric | Minimum | Median | Maximum |
| --- | ---: | ---: | ---: |
| Steps | 226,397 | 229,143 | 229,143 |

On 2026-12-21, the benchmark changed to 100 signatures in one execution, and the guest changed to commit one aggregate digest:

| Metric | 100 signatures | Per signature |
| --- | ---: | ---: |
| Steps | 22,826,514 | 228,265 |

## Proving time

One VADCOP final STARK proof on the CPU of an Intel(R) Xeon(R) Gold 5418Y with 16 vCPUs and 58.6 GB RAM:

```bash
make bench-zisk-slh-dsa-prove-cpu
```

| Proof | Proving time | Proof size | Verification time |
| --- | ---: | ---: | ---: |
| VADCOP final STARK | 611 s | 412,760 bytes | 2.13 ms |

The proving time is of one proof, from the start of the execution to the end of the VADCOP final proof, without the one-time setup of the program.
The run stopped after the first proof, so Criterion gave no statistics.

| Phase | Time |
| --- | ---: |
| Execution | 0.06 s |
| Witness contributions | 52.6 s |
| Inner proofs | 537.3 s |
| VADCOP final proof | 21.0 s |
