SCHEMES += slh-dsa
SLH_DSA_PACKAGES := -p slh-dsa -p slh-dsa-circuit -p slh-dsa-kat

.PHONY: check-slh-dsa
check-slh-dsa: ## Type-check the zkVM-agnostic SLH-DSA crates
	cargo check $(SLH_DSA_PACKAGES) --all-targets

.PHONY: clippy-slh-dsa
clippy-slh-dsa: ## Run strict clippy on the zkVM-agnostic SLH-DSA crates
	cargo clippy $(SLH_DSA_PACKAGES) --all-targets -- -D warnings

.PHONY: test-slh-dsa
test-slh-dsa: ## Run the native SLH-DSA known answer tests in release mode
	cargo test $(SLH_DSA_PACKAGES) --release
