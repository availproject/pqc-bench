# leanXMSS aggregation in leanVM `7ae421f`

- **Machine:** Apple M1 Max, 10 cores, 32 GB RAM, experimental prover, log inverse rate 2
- **Command:** `make bench-leanvm-lean-xmss-aggregation`
- **Source:** recorded in [signatures/lean-xmss/README.md](../signatures/lean-xmss/README.md#aggregation-cost-in-leanvm).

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
