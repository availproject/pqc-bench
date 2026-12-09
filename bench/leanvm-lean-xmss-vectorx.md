# GRANDPA justification (VectorX program) in leanVM `7ae421f`

- **Machine:** Apple M1 Max, 10 cores, 32 GB RAM, experimental prover, log inverse rate 2
- **Command:** `make bench-leanvm-lean-xmss-vectorx`
- **Source:** this run; summarized in [signatures/lean-xmss/README.md](../signatures/lean-xmss/README.md#grandpa-justification-cost-in-leanvm).

Run on 2026-12-10 with the code of commit `b298e55`: 65 s, at most 1.8 GiB RAM. Raw output:

```text
| Authorities | Signers |  Votes for |     Cycles | Cycles per signer | Proof bytes |  Proving time |  Verify time |
| ----------- | ------- | ---------- | ---------- | ----------------- | ----------- | ------------- | ------------ |
|         100 |      67 |     target |      44331 |               661 |      168008 |       0.143 s |      4.77 ms |
|         100 |      67 | grandchild |      57901 |               864 |      157648 |       0.170 s |      4.97 ms |
|         600 |     401 |     target |     235177 |               586 |      189880 |       0.633 s |      5.48 ms |
|         600 |     401 | grandchild |     312229 |               778 |      196560 |       0.644 s |      5.46 ms |
|        1200 |     801 |     target |     463759 |               578 |      198816 |       1.195 s |      5.68 ms |
|        1200 |     801 | grandchild |     616923 |               770 |      204128 |       1.193 s |      5.46 ms |
```

Rows per table:

- 100 authorities, votes for the target: XOR 7623, MUL 6092, SET 14925, DEREF 6916, JUMP 2049, KECCAK 6726
- 100 authorities, votes for the grandchild: XOR 8912, MUL 10203, SET 16785, DEREF 12714, JUMP 2478, KECCAK 6809
- 600 authorities, votes for the target: XOR 45587, MUL 36313, SET 61000, DEREF 39810, JUMP 12223, KECCAK 40244
- 600 authorities, votes for the grandchild: XOR 52555, MUL 60129, SET 71899, DEREF 72328, JUMP 14657, KECCAK 40661
- 1200 authorities, votes for the target: XOR 91056, MUL 72514, SET 116185, DEREF 79210, JUMP 24409, KECCAK 80385
- 1200 authorities, votes for the grandchild: XOR 104825, MUL 119929, SET 137996, DEREF 143728, JUMP 29243, KECCAK 81202
