SHELL := /bin/bash

.DEFAULT_GOAL := help

include $(sort $(wildcard signatures/*/scheme.mk))
include $(sort $(wildcard zkvms/*/zkvm.mk))

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-34s\033[0m %s\n", $$1, $$2}'

.PHONY: check
check: $(addprefix check-,$(SCHEMES) $(ZKVMS)) ## Type-check the crates of every scheme and zkVM

.PHONY: test
test: $(addprefix test-,$(SCHEMES) $(ZKVMS)) ## Run the tests of every scheme and zkVM in release mode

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
clippy: $(addprefix clippy-,$(SCHEMES) $(ZKVMS)) ## Run strict clippy on the crates of every scheme and zkVM (CI guard)

.PHONY: clean
clean: ## Remove build artifacts
	cargo clean
