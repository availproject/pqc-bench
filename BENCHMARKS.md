# Benchmarks

Each benchmark's results live in the README of what it measures, and the raw results of each run in [`bench/`](bench).

| Benchmark | Command | Results | Raw results |
| --- | --- | --- | --- |
| SLH-DSA-SHAKE-128s verification on SP1 | `make bench-sp1-slh-dsa-execution`, `make bench-sp1-slh-dsa-prove-cpu` | [zkvms/sp1/README.md](zkvms/sp1/README.md#slh-dsa) | [bench/sp1-slh-dsa.md](bench/sp1-slh-dsa.md) |
| SLH-DSA-SHAKE-128s verification on ZisK | `make bench-zisk-slh-dsa-execution` | [zkvms/zisk/README.md](zkvms/zisk/README.md#slh-dsa) | [bench/zisk-slh-dsa.md](bench/zisk-slh-dsa.md) |
| SLH-DSA-TurboSHAKE-128s verification on SP1 PR #3091 (experimental) | `make docker-sp1-slh-dsa-turboshake` | [zkvms/sp1/README.md](zkvms/sp1/README.md#slh-dsa-turboshake-128s) | [bench/sp1-slh-dsa-turboshake.md](bench/sp1-slh-dsa-turboshake.md) |
| SLH-DSA on the Succinct Prover Network | `make example-sp1-slh-dsa-prove-on-spn` | [zkvms/sp1/README.md](zkvms/sp1/README.md#proving-on-the-succinct-prover-network) | [bench/sp1-slh-dsa.md](bench/sp1-slh-dsa.md) |
| leanXMSS native sign, verify, and key generation | `make bench-lean-xmss-native` | [signatures/lean-xmss/README.md](signatures/lean-xmss/README.md#native-cost) | [bench/lean-xmss-native.md](bench/lean-xmss-native.md) |
| leanXMSS aggregation in leanVM | `make bench-leanvm-lean-xmss-aggregation` | [signatures/lean-xmss/README.md](signatures/lean-xmss/README.md#aggregation-cost-in-leanvm) | [bench/leanvm-lean-xmss-aggregation.md](bench/leanvm-lean-xmss-aggregation.md) |
| GRANDPA justification (VectorX program) in leanVM | `make bench-leanvm-lean-xmss-vectorx` | [signatures/lean-xmss/README.md](signatures/lean-xmss/README.md#grandpa-justification-cost-in-leanvm) | [bench/leanvm-lean-xmss-vectorx.md](bench/leanvm-lean-xmss-vectorx.md) |
| BABE header range in leanVM | `make bench-leanvm-lean-xmss-babe` | [signatures/lean-xmss/README.md](signatures/lean-xmss/README.md#babe-header-range-cost-in-leanvm) | [bench/leanvm-lean-xmss-babe.md](bench/leanvm-lean-xmss-babe.md) |
| GRANDPA justification (VectorX program) on SP1 | `make bench-sp1-lean-xmss-vectorx` | [zkvms/sp1/README.md](zkvms/sp1/README.md#leanxmss-grandpa-justifications-and-babe-header-ranges) | [bench/sp1-lean-xmss-vectorx.md](bench/sp1-lean-xmss-vectorx.md) |
| BABE header range on SP1 | `make bench-sp1-lean-xmss-babe` | [zkvms/sp1/README.md](zkvms/sp1/README.md#leanxmss-grandpa-justifications-and-babe-header-ranges) | [bench/sp1-lean-xmss-babe.md](bench/sp1-lean-xmss-babe.md) |
| GRANDPA and BABE on the Succinct Prover Network | `make example-sp1-lean-xmss-prove-on-spn ARGS="..."` | [zkvms/sp1/README.md](zkvms/sp1/README.md#results-on-the-succinct-prover-network) | [bench/sp1-lean-xmss-vectorx.md](bench/sp1-lean-xmss-vectorx.md), [bench/sp1-lean-xmss-babe.md](bench/sp1-lean-xmss-babe.md) |

The root [README](README.md#results) gives one headline row a benchmark.
How the leanVM GRANDPA program compares with Avail and SP1 Vector is in [Compared with Avail's GRANDPA](signatures/lean-xmss/README.md#compared-with-avails-grandpa), and the BABE program in [Compared with Avail's BABE](signatures/lean-xmss/README.md#compared-with-avails-babe).

To add a run, put its machine, command, date, commit, and raw output in a file of `bench/`, then update the README it belongs to.
