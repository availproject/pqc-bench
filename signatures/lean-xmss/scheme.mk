SCHEMES += lean-xmss
LEAN_XMSS_PACKAGES := -p lean-xmss -p lean-xmss-kat

.PHONY: check-lean-xmss
check-lean-xmss: ## Type-check the zkVM-agnostic leanXMSS crates
	cargo check $(LEAN_XMSS_PACKAGES) --all-targets --features lean-xmss/signing

.PHONY: clippy-lean-xmss
clippy-lean-xmss: ## Run strict clippy on the zkVM-agnostic leanXMSS crates
	cargo clippy $(LEAN_XMSS_PACKAGES) --all-targets --features lean-xmss/signing -- -D warnings

.PHONY: test-lean-xmss
test-lean-xmss: ## Run the native leanXMSS known answer tests in release mode
	cargo test $(LEAN_XMSS_PACKAGES) --release

.PHONY: bench-lean-xmss-native
bench-lean-xmss-native: ## Benchmark native leanXMSS key generation, signing and verification
	cargo bench -p lean-xmss --features signing --bench native_cost

.PHONY: kats-lean-xmss
kats-lean-xmss: ## Regenerate the leanXMSS known answer test vectors
	cargo run -p lean-xmss-kat --release --example generate_vectors > signatures/lean-xmss/kats/lean-xmss-avail-grandpa-precommit.kat
