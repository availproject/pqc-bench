SHELL := /bin/bash

.DEFAULT_GOAL := help

include $(sort $(wildcard signatures/*/scheme.mk))
include $(sort $(wildcard zkvms/*/zkvm.mk))

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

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

.PHONY: clean
clean: ## Remove build artifacts
	cargo clean
