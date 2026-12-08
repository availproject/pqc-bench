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
lint: ## Run the rust-standards checker and strict clippy
	rust-standards-check check-all .

.PHONY: clean
clean: ## Remove build artifacts
	cargo clean
