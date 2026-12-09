ZKVMS += leanvm
LEANVM_PACKAGES := -p lean-xmss-leanvm-host
# leanVM picks its Keccak and field backends at compile time, as its own `.cargo/config.toml` does.
LEANVM_BENCH_RUSTFLAGS := -C target-cpu=native

.PHONY: guest-leanvm
guest-leanvm: ## leanVM has one fixed aggregation guest, which the host compiles at setup: nothing to build
	@echo "leanVM compiles its aggregation guest in lean_vm::setup"

.PHONY: check-leanvm
check-leanvm: ## Type-check the leanVM host crates with the stable and the experimental prover
	cargo check $(LEANVM_PACKAGES) --all-targets
	cargo check $(LEANVM_PACKAGES) --all-targets --features experimental-prover

.PHONY: clippy-leanvm
clippy-leanvm: ## Run strict clippy on the leanVM host crates
	cargo clippy $(LEANVM_PACKAGES) --all-targets --features experimental-prover -- -D warnings

.PHONY: test-leanvm
test-leanvm: ## Prove and verify leanVM aggregates of the known answer vectors
	cargo test $(LEANVM_PACKAGES) --release

.PHONY: bench-leanvm-lean-xmss-aggregation
bench-leanvm-lean-xmss-aggregation: ## Benchmark leanVM aggregation of 1 to 1200 leanXMSS signatures on an Avail GRANDPA precommit
	RUSTFLAGS="$(LEANVM_BENCH_RUSTFLAGS)" cargo bench -p lean-xmss-leanvm-host --bench aggregation_cost --features experimental-prover

.PHONY: bench-leanvm-lean-xmss-vectorx
bench-leanvm-lean-xmss-vectorx: ## Benchmark leanVM proofs of GRANDPA justifications of 100, 600 and 1200 Avail authorities
	RUSTFLAGS="$(LEANVM_BENCH_RUSTFLAGS)" cargo bench -p lean-xmss-leanvm-host --bench vectorx_justification_cost --features experimental-prover

.PHONY: bench-leanvm-lean-xmss-babe
bench-leanvm-lean-xmss-babe: ## Benchmark leanVM proofs of BABE header ranges of 1, 16 and 64 Avail headers under 1200 authorities
	RUSTFLAGS="$(LEANVM_BENCH_RUSTFLAGS)" cargo bench -p lean-xmss-leanvm-host --bench babe_header_range_cost --features experimental-prover
