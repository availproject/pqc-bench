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
