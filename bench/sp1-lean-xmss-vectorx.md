# GRANDPA justification (VectorX program) on SP1 v6.10.0

The statements of [leanvm-lean-xmss-vectorx.md](leanvm-lean-xmss-vectorx.md), verified in an SP1 guest that runs every
Keccak permutation in SP1's precompile. Summarized in
[zkvms/sp1/README.md](../zkvms/sp1/README.md#leanxmss-grandpa-justifications-and-babe-header-ranges).

## Execution

- **Machine:** Apple M1 Max, 10 cores, 32 GB RAM
- **Command:** `make bench-sp1-lean-xmss-vectorx`

Run on 2026-12-10 on commit `e086a95` with the SP1 leanXMSS crates not yet committed. Raw output:

```text
| Authorities | Signers |  Votes for | Instructions |       Per signer | Syscalls |   Prover gas |
| ----------- | ------- | ---------- | ------------ | ---------------- | -------- | ------------ |
|         100 |      67 |     target |      7787919 |           116237 |     6792 |     15999732 |
|         100 |      67 | grandchild |      8380959 |           125088 |     7864 |     18030463 |
|         600 |     401 |     target |     46402565 |           115717 |    40644 |     94992982 |
|         600 |     401 | grandchild |     49933636 |           124522 |    47060 |    107103477 |
|        1200 |     801 |     target |     92689332 |           115717 |    81185 |    189732734 |
|        1200 |     801 | grandchild |     99740442 |           124519 |    94001 |    213916292 |
```

## Proving on the Succinct Prover Network

- **Network:** mainnet auction, compressed STARK proofs, SP1 v6.10.0
- **Command:** `make example-sp1-lean-xmss-prove-on-spn ARGS="vectorx <authorities> <target|grandchild>"`

Run on 2026-12-10, same code. Network proving is the request's created-to-fulfilled time as the network records it,
in whole seconds; wall time is what the example measured, from sending the request to downloading the proof. The gas
fee is gas used times the request's gas price, 0.4 gwei of PROVE a gas unit for every request. The total adds the
network's base fee of 0.455373 PROVE a request, which the SLH-DSA request of 2026-12-08 paid
([bench/sp1-slh-dsa.md](sp1-slh-dsa.md)); the network did not report a deduction amount for these requests. USD is at
0.10 USD a PROVE.

| Authorities | Signers | Votes for | Instructions | Prover gas | Network proving | Wall time | Proof bytes | Verify time | Gas fee (PROVE) | Total (PROVE) | Total (USD) | Fulfiller | Request |
| --: | --: | :-- | --: | --: | --: | --: | --: | --: | --: | --: | --: | :-- | :-- |
| 100 | 67 | target | 7,787,919 | 15,999,732 | 14 s | 22.7 s | 1,272,601 | 38.66 ms | 0.0064 | 0.4618 | 0.046 | Aoraki 3 | [0x2ee03cfa…](https://explorer.succinct.xyz/request/0x2ee03cfab4b35440f6d9ab60333c7154a67c1182322563ddcbadd03cc75b6cb1) |
| 100 | 67 | grandchild | 8,380,959 | 18,030,463 | 15 s | 30.1 s | 1,272,601 | 39.35 ms | 0.0072 | 0.4626 | 0.046 | Alan 3 | [0x57c550f6…](https://explorer.succinct.xyz/request/0x57c550f6be68c99f9e22f131418c8157da7e223ae2b1f265820edd0aef3077fc) |
| 600 | 401 | target | 46,402,565 | 94,992,982 | 24 s | 57.4 s | 1,272,601 | 41.07 ms | 0.0380 | 0.4934 | 0.049 | Mintair 3 | [0x3293fe9c…](https://explorer.succinct.xyz/request/0x3293fe9c2e0e0831aa7abb9528303012b8e6b982050e5156c664ef84b6f0b5d7) |
| 600 | 401 | grandchild | 49,933,636 | 107,103,477 | 18 s | 36.0 s | 1,272,601 | 41.39 ms | 0.0428 | 0.4982 | 0.050 | Aoraki | [0xe09edf5c…](https://explorer.succinct.xyz/request/0xe09edf5c0fb5743da9a71d4d9c0d40a193c7d2fef61cc2d429f2064c4a9f1131) |
| 1200 | 801 | target | 92,689,332 | 189,732,734 | 23 s | 57.6 s | 1,272,601 | 51.91 ms | 0.0759 | 0.5313 | 0.053 | ZAN 2 | [0x5e195722…](https://explorer.succinct.xyz/request/0x5e19572267446db79633080a2e2fb5663273a13fc91d0b3db5f34b3314a70767) |
| 1200 | 801 | grandchild | 99,740,442 | 213,916,292 | 20 s | 45.4 s | 1,272,601 | 61.72 ms | 0.0856 | 0.5410 | 0.054 | ZAN | [0x59e4fe6a…](https://explorer.succinct.xyz/request/0x59e4fe6a34ae9abcd0b37a1638bb70ec537c1bb1389825e9e23dc57ac9d9f206) |

Every proof verified and attests the statement digest of its justification.
