# SLH-DSA-SHAKE-128s on ZisK v1.4.0-alpha

- **Machine:** 12th Gen Intel(R) Core(TM) i7-1260P, 15.3 GiB RAM, Ubuntu 26.10, Rust 1.100.1
- **Command:** `make bench-zisk-slh-dsa-execution`
- **Date:** 2026-12-10
- **Commit:** `578a6de`
- **Source:** recorded in [zkvms/zisk/README.md](../zkvms/zisk/README.md#slh-dsa)

### Execution cost

The ZisK execution cost of verify for the pure SLH-DSA vectors that must verify.
The benchmark executes the guest in the ZisK emulator, and it needs no proving key.

| Metric | Minimum | Median | Maximum |
| --- | ---: | ---: | ---: |
| Steps | 226,397 | 229,143 | 229,143 |

The raw output, without the `INFO` log lines of the ZisK emulator:

```text
## ZisK execution cost of SLH-DSA-SHAKE-128s verify over 2 vectors

| Metric       |      Minimum |       Median |      Maximum |
| ------------ | ------------ | ------------ | ------------ |
| Steps        |       226397 |       229143 |       229143 |
```

An earlier run on an Intel(R) Xeon(R) Gold 5418Y gave the same step counts.
The step count depends only on the guest program and its input, and not on the machine.

### Proving time

No proving benchmark has run yet.
