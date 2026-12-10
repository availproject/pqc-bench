ZKVMS += sp1
SP1_PACKAGES := -p slh-dsa-sp1-guest -p slh-dsa-sp1-host
SP1_GUESTS := zkvms/sp1/slh-dsa/guest

export PATH := $(HOME)/.sp1/bin:$(PATH)

.PHONY: guest-sp1
guest-sp1: ## Compile every SP1 guest ELF with the succinct toolchain
	@for guest in $(SP1_GUESTS); do (cd $$guest && cargo prove build) || exit 1; done

.PHONY: check-sp1
check-sp1: ## Type-check the SP1 guest and host crates
	cargo check $(SP1_PACKAGES) --all-targets

.PHONY: clippy-sp1
clippy-sp1: guest-sp1 ## Run strict clippy on the SP1 guest and host crates
	cargo clippy $(SP1_PACKAGES) --all-targets -- -D warnings

.PHONY: test-sp1
test-sp1: ## Execute every known answer vector inside the SP1 guests (no proving)
	cargo test $(SP1_PACKAGES) --release

.PHONY: check-sp1-cuda
check-sp1-cuda: ## Type-check the SP1 hosts with the CUDA proving backend
	cargo check -p slh-dsa-sp1-host --all-targets --features cuda

.PHONY: check-sp1-network
check-sp1-network: ## Type-check the SP1 hosts with the prover network backend
	cargo check -p slh-dsa-sp1-host --all-targets --features network

.PHONY: bench-sp1-slh-dsa-execution
bench-sp1-slh-dsa-execution: ## Report SP1 instruction, syscall and gas cost of SLH-DSA verify (no proving)
	cargo bench -p slh-dsa-sp1-host --bench execution_cost

.PHONY: bench-sp1-slh-dsa-prove-cpu
bench-sp1-slh-dsa-prove-cpu: ## Benchmark SP1 compressed proving time of SLH-DSA verify on CPU (run on a proving machine)
	cargo bench -p slh-dsa-sp1-host --bench proving_time --features proving

.PHONY: bench-sp1-slh-dsa-prove-cuda
bench-sp1-slh-dsa-prove-cuda: ## Benchmark SP1 compressed proving time of SLH-DSA verify on a CUDA GPU (run on a proving machine)
	cargo bench -p slh-dsa-sp1-host --bench proving_time --features proving,cuda

.PHONY: example-sp1-slh-dsa-prove-on-spn
example-sp1-slh-dsa-prove-on-spn: ## Prove 100 SLH-DSA verifies in one proof on the Succinct Prover Network and print the explorer link (needs NETWORK_PRIVATE_KEY)
	cargo run -p slh-dsa-sp1-host --release --features network --example prove_on_spn
