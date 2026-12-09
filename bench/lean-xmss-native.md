# leanXMSS native cost

- **Machine:** Apple M1 Max, 10 cores, 32 GB RAM, one core
- **Command:** `make bench-lean-xmss-native`
- **Source:** recorded in [signatures/lean-xmss/README.md](../signatures/lean-xmss/README.md#native-cost).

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
