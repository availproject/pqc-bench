# Tests and measures SLH-DSA-TurboSHAKE-128s on SP1 with the 12-round Keccak precompile of SP1 PR #3091.
# A cargo [patch] in the image's global cargo config points every sp1-* and slop-* crate at a clone of the PR,
# so this repository's Cargo.toml and Cargo.lock stay on SP1 v6.10.0. Remove this file when an SP1 release has the
# precompile: then bump SP1 and drop the turboshake feature.
FROM rust:1.100.1-bookworm

# The last commit of https://github.com/succinctlabs/sp1/pull/3091 on 2026-12-11.
ARG SP1_PR_COMMIT=a8a29305c9b934e47671b925f30d0f5ffe5bc303

ENV RUSTUP_TOOLCHAIN=1.100.1
RUN rustup component add clippy \
    && apt-get update \
    && apt-get install -y --no-install-recommends protobuf-compiler libprotobuf-dev \
    && rm -rf /var/lib/apt/lists/*

RUN curl -sSfL https://raw.githubusercontent.com/succinctlabs/sp1/v6.10.0/sp1up/sp1up -o /tmp/sp1up \
    && bash /tmp/sp1up --version v6.10.0
ENV PATH=/root/.sp1/bin:$PATH

RUN git init -q /sp1 \
    && git -C /sp1 fetch -q --depth 1 https://github.com/succinctlabs/sp1 "$SP1_PR_COMMIT" \
    && git -C /sp1 checkout -q FETCH_HEAD
# Patch only the SP1 crates that Cargo.lock has: the clone also has crates outside the SP1 workspace.
COPY Cargo.lock /tmp/Cargo.lock
RUN { echo '[patch.crates-io]'; \
      for name in $(sed -n 's/^name = "\(\(sp1\|slop\)-[a-z0-9-]*\)"$/\1/p' /tmp/Cargo.lock | sort -u); do \
        manifest=$(grep -rlx --include=Cargo.toml "name = \"$name\"" /sp1 | head -n 1); \
        [ -n "$manifest" ] || { echo "$name is not in the SP1 clone" >&2; exit 1; }; \
        echo "$name = { path = \"$(dirname "$manifest")\" }"; \
      done; \
    } >> "$CARGO_HOME/config.toml" \
    && cat "$CARGO_HOME/config.toml"

WORKDIR /work
COPY . .

CMD ["sh", "-euc", "\
cargo test -p slh-dsa-sp1-host --release --features turboshake; \
cargo clippy -p slh-dsa-sp1-guest -p slh-dsa-sp1-host --all-targets --features turboshake -- -D warnings; \
cargo bench -p slh-dsa-sp1-host --bench execution_cost --features turboshake"]
