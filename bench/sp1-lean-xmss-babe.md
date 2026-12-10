# BABE header range on SP1 v6.10.0

The statements of [leanvm-lean-xmss-babe.md](leanvm-lean-xmss-babe.md), verified in an SP1 guest that runs every
Keccak permutation in SP1's precompile. Summarized in
[zkvms/sp1/README.md](../zkvms/sp1/README.md#leanxmss-grandpa-justifications-and-babe-header-ranges).

## Execution

- **Machine:** Apple M1 Max, 10 cores, 32 GB RAM
- **Command:** `make bench-sp1-lean-xmss-babe`

Run on 2026-12-10 on commit `e086a95` with the SP1 leanXMSS crates not yet committed. Raw output:

```text
| Authorities | Headers | Extension bytes | Instructions |       Per header | Syscalls |   Prover gas |
| ----------- | ------- | --------------- | ------------ | ---------------- | -------- | ------------ |
|        1200 |       1 |             139 |      2207220 |          2207220 |      752 |      3524853 |
|        1200 |      16 |             139 |      4665059 |           291566 |     3212 |      8927481 |
|        1200 |      64 |             139 |     12527491 |           195742 |    11084 |     26293434 |
|        1200 |       1 |           24624 |      2524451 |          2524451 |     1292 |      4612009 |
|        1200 |      16 |           24624 |      8259734 |           516233 |     9152 |     21771257 |
```

## Proving on the Succinct Prover Network

- **Network:** mainnet auction, compressed STARK proofs, SP1 v6.10.0
- **Command:** `make example-sp1-lean-xmss-prove-on-spn ARGS="babe <headers> <extension rows>"`

Run on 2026-12-10, same code. Network proving is the request's created-to-fulfilled time as the network records it,
in whole seconds; wall time is what the example measured, from sending the request to downloading the proof. The gas
fee is gas used times the request's gas price, 0.4 gwei of PROVE a gas unit for every request. The total adds the
network's base fee of 0.455373 PROVE a request, which the SLH-DSA request of 2026-12-08 paid
([bench/sp1-slh-dsa.md](sp1-slh-dsa.md)); the network did not report a deduction amount for these requests. USD is at
0.10 USD a PROVE.

| Headers | Extension bytes | Instructions | Prover gas | Network proving | Wall time | Proof bytes | Verify time | Gas fee (PROVE) | Total (PROVE) | Total (USD) | Fulfiller | Request |
| --: | --: | --: | --: | --: | --: | --: | --: | --: | --: | --: | :-- | :-- |
| 1 | 139 | 2,207,220 | 3,524,853 | 20 s | 31.7 s | 1,272,601 | 39.97 ms | 0.0014 | 0.4568 | 0.046 | Aoraki 2 | [0x8556878b…](https://explorer.succinct.xyz/request/0x8556878be63138d123e5fcd5f6d166b998cd6858c9f072c41b3cfadf9e641420) |
| 16 | 139 | 4,665,059 | 8,927,481 | 24 s | 35.9 s | 1,272,601 | 39.09 ms | 0.0036 | 0.4590 | 0.046 | Mintair 3 | [0x9334e8d8…](https://explorer.succinct.xyz/request/0x9334e8d833ea45a9b9ef7bfaf0ea231b2d10304b16cc6dfe4ea6d940ee7664f2) |
| 64 | 139 | 12,527,491 | 26,293,434 | 20 s | 35.8 s | 1,272,601 | 41.75 ms | 0.0105 | 0.4659 | 0.047 | ZAN | [0xd6e7730f…](https://explorer.succinct.xyz/request/0xd6e7730fc68f08eb6a5f722583ed5db63f55c35a2933938f201a7c18d2a75b64) |
| 1 | 24624 | 2,524,451 | 4,612,009 | 16 s | 24.6 s | 1,272,601 | 50.74 ms | 0.0018 | 0.4572 | 0.046 | Alan 3 | [0x8550c972…](https://explorer.succinct.xyz/request/0x8550c9728c7ee526f040dd1eb68cf4c32672df868ea8ee46b1828e258e28888a) |
| 16 | 24624 | 8,259,734 | 21,771,257 | 30 s | 44.4 s | 1,272,601 | 53.67 ms | 0.0087 | 0.4641 | 0.046 | Aoraki 3 | [0x7c096e58…](https://explorer.succinct.xyz/request/0x7c096e588d6071e357326a3c96e983b39e7151e38e883451e56b169db9e08758) |

Every proof verified and attests the statement digest of its range.
