ZKVMS += zisk
ZISK_PACKAGES := -p slh-dsa-zisk-guest -p slh-dsa-zisk-host
ZISK_GUESTS := zkvms/zisk/slh-dsa/guest

export PATH := $(HOME)/.zisk/bin:$(PATH)

.PHONY: guest-zisk
guest-zisk: ## Compile every ZisK guest ELF with the zisk toolchain
	@for guest in $(ZISK_GUESTS); do (cd $$guest && cargo-zisk build --release) || exit 1; done

.PHONY: check-zisk
check-zisk: ## Type-check the ZisK guest and host crates
	cargo check $(ZISK_PACKAGES) --all-targets

.PHONY: clippy-zisk
clippy-zisk: ## Run strict clippy on the ZisK guest and host crates
	cargo clippy $(ZISK_PACKAGES) --all-targets -- -D warnings

.PHONY: test-zisk
test-zisk: ## Execute every known answer vector inside the ZisK guests (no proving, no proving key)
	cargo test $(ZISK_PACKAGES) --release

.PHONY: check-zisk-gpu
check-zisk-gpu: ## Type-check the ZisK hosts with GPU proving
	cargo check -p slh-dsa-zisk-host --all-targets --features proving,gpu

.PHONY: bench-zisk-slh-dsa-execution
bench-zisk-slh-dsa-execution: ## Report ZisK step count of SLH-DSA verify (no proving, no proving key)
	cargo bench -p slh-dsa-zisk-host --bench execution_cost

.PHONY: bench-zisk-slh-dsa-prove-cpu
bench-zisk-slh-dsa-prove-cpu: ## Benchmark ZisK STARK proving time of SLH-DSA verify on CPU (needs the proving key; run on a proving machine)
	cargo bench -p slh-dsa-zisk-host --bench proving_time --features proving

.PHONY: bench-zisk-slh-dsa-prove-gpu
bench-zisk-slh-dsa-prove-gpu: ## Benchmark ZisK STARK proving time of SLH-DSA verify on a CUDA GPU (needs the proving key and a GPU build of ZisK)
	cargo bench -p slh-dsa-zisk-host --bench proving_time --features proving,gpu
