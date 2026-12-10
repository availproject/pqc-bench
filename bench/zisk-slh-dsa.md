# SLH-DSA-SHAKE-128s on ZisK v1.4.0-alpha

- **Machine:** 12th Gen Intel(R) Core(TM) i7-1260P, 15.3 GiB RAM, Ubuntu 26.10, Rust 1.100.1
- **Command:** `make bench-zisk-slh-dsa-execution`
- **Date:** 2026-12-10
- **Commit:** `578a6de`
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

## Proving time

No proving benchmark has run yet.
