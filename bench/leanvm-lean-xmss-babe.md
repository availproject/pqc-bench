# BABE header range in leanVM `7ae421f`

- **Machine:** Apple M1 Max, 10 cores, 32 GB RAM, experimental prover, log inverse rate 2
- **Command:** `make bench-leanvm-lean-xmss-babe`
- **Source:** this run; summarized in [signatures/lean-xmss/README.md](../signatures/lean-xmss/README.md#babe-header-range-cost-in-leanvm).

Run on 2026-12-10 on top of commit `4f7a8ec`, with the BABE program: 60 s, at most 10.2 GiB RAM. Raw output:

```text
leanVM BABE header ranges (experimental, log inverse rate 2), 1200 authorities

| Authorities | Headers | Extension bytes |     Cycles | Cycles per header | Proof bytes |     Proving |    Verify |
|------------:|--------:|----------------:|-----------:|------------------:|------------:|------------:|----------:|
|        1200 |       1 |             139 |      81526 |             81526 |      155144 |       0.130 s |      6.11 ms |
|        1200 |      16 |             139 |     744109 |             46506 |      186840 |       0.790 s |      6.44 ms |
|        1200 |      64 |             139 |    2871741 |             44870 |      206296 |       2.895 s |      7.06 ms |
|        1200 |       1 |           24624 |     498256 |            498256 |      193376 |       0.487 s |      6.50 ms |
|        1200 |      16 |           24624 |    7411715 |            463232 |      228488 |       5.890 s |      6.95 ms |
```
