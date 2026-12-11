ZKVMS += sp1
SP1_PACKAGES := -p slh-dsa-sp1-guest -p slh-dsa-sp1-host -p lean-xmss-sp1-input -p lean-xmss-sp1-host
SP1_GUESTS := zkvms/sp1/slh-dsa/guest zkvms/sp1/lean-xmss/guest
# The leanXMSS guest is its own workspace (it patches leanVM's Keccak with SP1's precompile), checked on its own.
SP1_LEAN_XMSS_GUEST_MANIFEST := zkvms/sp1/lean-xmss/guest/Cargo.toml

export PATH := $(HOME)/.sp1/bin:$(PATH)

.PHONY: guest-sp1
guest-sp1: ## Compile every SP1 guest ELF with the succinct toolchain
	@for guest in $(SP1_GUESTS); do (cd $$guest && cargo prove build) || exit 1; done

.PHONY: check-sp1
check-sp1: ## Type-check the SP1 guest and host crates
	cargo check $(SP1_PACKAGES) --all-targets
	cargo check --manifest-path $(SP1_LEAN_XMSS_GUEST_MANIFEST) --workspace --all-targets

.PHONY: clippy-sp1
clippy-sp1: guest-sp1 ## Run strict clippy on the SP1 guest and host crates
	cargo clippy $(SP1_PACKAGES) --all-targets -- -D warnings
	cargo clippy -p lean-xmss-sp1-host --all-targets --features fixtures,proving,network -- -D warnings
	cargo clippy --manifest-path $(SP1_LEAN_XMSS_GUEST_MANIFEST) --workspace --all-targets -- -D warnings

.PHONY: test-sp1
test-sp1: ## Execute every known answer vector inside the SP1 guests (no proving)
	cargo test $(SP1_PACKAGES) --release

.PHONY: check-sp1-cuda
check-sp1-cuda: ## Type-check the SP1 hosts with the CUDA proving backend
	cargo check -p slh-dsa-sp1-host --all-targets --features cuda
	cargo check -p lean-xmss-sp1-host --all-targets --features fixtures,proving,cuda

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

.PHONY: bench-sp1-lean-xmss-vectorx
bench-sp1-lean-xmss-vectorx: ## Report SP1 instructions, syscalls and gas of GRANDPA justifications of 100, 600 and 1200 Avail authorities (no proving)
	cargo bench -p lean-xmss-sp1-host --bench vectorx_justification_cost --features fixtures

.PHONY: bench-sp1-lean-xmss-vectorx-prove-cpu
bench-sp1-lean-xmss-vectorx-prove-cpu: ## Also prove each GRANDPA justification with SP1 on the CPU (run on a proving machine)
	cargo bench -p lean-xmss-sp1-host --bench vectorx_justification_cost --features fixtures,proving

.PHONY: bench-sp1-lean-xmss-vectorx-prove-cuda
bench-sp1-lean-xmss-vectorx-prove-cuda: ## Also prove each GRANDPA justification with SP1 on a CUDA GPU (run on a proving machine)
	cargo bench -p lean-xmss-sp1-host --bench vectorx_justification_cost --features fixtures,proving,cuda

.PHONY: bench-sp1-lean-xmss-babe
bench-sp1-lean-xmss-babe: ## Report SP1 instructions, syscalls and gas of BABE header ranges of 1, 16 and 64 Avail headers under 1200 authorities (no proving)
	cargo bench -p lean-xmss-sp1-host --bench babe_header_range_cost --features fixtures

.PHONY: bench-sp1-lean-xmss-babe-prove-cpu
bench-sp1-lean-xmss-babe-prove-cpu: ## Also prove each BABE header range with SP1 on the CPU (run on a proving machine)
	cargo bench -p lean-xmss-sp1-host --bench babe_header_range_cost --features fixtures,proving

.PHONY: bench-sp1-lean-xmss-babe-prove-cuda
bench-sp1-lean-xmss-babe-prove-cuda: ## Also prove each BABE header range with SP1 on a CUDA GPU (run on a proving machine)
	cargo bench -p lean-xmss-sp1-host --bench babe_header_range_cost --features fixtures,proving,cuda

.PHONY: example-sp1-lean-xmss-prove-on-spn
example-sp1-lean-xmss-prove-on-spn: ## Prove one leanXMSS statement on the Succinct Prover Network (needs NETWORK_PRIVATE_KEY); ARGS="vectorx 1200 target" or ARGS="babe 64 1"
	cargo run -p lean-xmss-sp1-host --release --features network,fixtures --example prove_on_spn -- $(ARGS)

SP1_KECCAK_PERMUTE_12_IMAGE := pqc-bench-sp1-keccak-permute-12

.PHONY: docker-sp1-slh-dsa-turboshake
docker-sp1-slh-dsa-turboshake: ## In Docker, against SP1 PR #3091: test, clippy and report SP1 cost of SLH-DSA-TurboSHAKE-128s next to SHAKE-128s
	docker build -f zkvms/sp1/keccak-permute-12.Dockerfile -t $(SP1_KECCAK_PERMUTE_12_IMAGE) .
	docker run --rm --shm-size=16g -v $(SP1_KECCAK_PERMUTE_12_IMAGE)-target:/work/target -v $(SP1_KECCAK_PERMUTE_12_IMAGE)-sp1-target:/sp1/target -v $(SP1_KECCAK_PERMUTE_12_IMAGE)-registry:/usr/local/cargo/registry $(SP1_KECCAK_PERMUTE_12_IMAGE)
