SHELL := /bin/bash
export PATH := $(HOME)/.sp1/bin:$(PATH)

.DEFAULT_GOAL := help

.PHONY: help
help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

.PHONY: check
check: ## Type-check all workspace crates and targets
	cargo check --workspace --all-targets

.PHONY: test
test: ## Run all workspace tests in release mode
	cargo test --workspace --release

.PHONY: fmt
fmt: ## Format all Rust code
	cargo fmt --all

.PHONY: fmt-check
fmt-check: ## Check the format of all Rust code
	cargo fmt --all -- --check

.PHONY: lint
lint: clippy ## Run the local rust-standards checker and strict clippy (local only, not in CI)
	rust-standards-check check-all .

.PHONY: clippy
clippy: sp1-guest ## Run strict clippy with the workspace lint policy (CI guard)
	cargo clippy --workspace --all-targets -- -D warnings

.PHONY: sp1-guest
sp1-guest: ## Compile the SP1 guest ELF with the succinct toolchain
	cd zkvms/sp1/slh-dsa/guest && cargo prove build

.PHONY: test-sp1
test-sp1: ## Execute every known answer vector inside the SP1 guest (no proving)
	cargo test -p slh-dsa-sp1-host --release

.PHONY: check-sp1-cuda
check-sp1-cuda: ## Type-check the SP1 host with the CUDA proving backend
	cargo check -p slh-dsa-sp1-host --all-targets --features cuda

.PHONY: check-sp1-network
check-sp1-network: ## Type-check the SP1 host with the prover network backend
	cargo check -p slh-dsa-sp1-host --all-targets --features network

.PHONY: bench-sp1-execution
bench-sp1-execution: ## Report SP1 instruction, syscall and gas cost of verify (no proving)
	cargo bench -p slh-dsa-sp1-host --bench execution_cost

.PHONY: bench-sp1-prove-cpu
bench-sp1-prove-cpu: ## Benchmark SP1 compressed proving time on CPU (run on a proving machine)
	cargo bench -p slh-dsa-sp1-host --bench proving_time --features proving

.PHONY: bench-sp1-prove-cuda
bench-sp1-prove-cuda: ## Benchmark SP1 compressed proving time on a CUDA GPU (run on a proving machine)
	cargo bench -p slh-dsa-sp1-host --bench proving_time --features proving,cuda

.PHONY: prove-sp1-spn
prove-sp1-spn: ## Send one proof request to the Succinct Prover Network and print the explorer link (needs NETWORK_PRIVATE_KEY)
	cargo run -p slh-dsa-sp1-host --release --features network --example prove_on_spn

.PHONY: clean
clean: ## Remove build artifacts
	cargo clean
