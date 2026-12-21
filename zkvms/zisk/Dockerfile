# Benchmarks ZisK proving of SLH-DSA verification on an NVIDIA GPU.
# zkvms/zisk/README.md has the commands. The build context is the repository root.

FROM nvidia/cuda:12.9.1-devel-ubuntu24.04

# The packages of .github/scripts/setup-zisk.sh without qemu, plus the tools that the CUDA image does not have.
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates cmake curl git libssl-dev llvm make pkg-config \
        xz-utils jq build-essential libomp-dev libgmp-dev \
        nlohmann-json3-dev protobuf-compiler libprotobuf-dev uuid-dev libgrpc++-dev \
        libsecp256k1-dev libsodium-dev libpqxx-dev nasm libopenmpi-dev \
        openmpi-bin openmpi-common libclang-dev clang gcc-riscv64-unknown-elf \
    && rm -rf /var/lib/apt/lists/*

ENV PATH=/root/.zisk/bin:/root/.cargo/bin:${PATH}

# The same Rust version as CI.
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
        | sh -s -- -y --profile minimal --default-toolchain 1.100.1

# ziskup comes from the release tag, because install.sh always downloads the ziskup of the main branch.
ENV ZISK_VERSION=1.4.0-alpha
RUN mkdir -p /root/.zisk/bin \
    && curl -sSfL "https://raw.githubusercontent.com/0xPolygonHermez/zisk/v${ZISK_VERSION}/ziskup/ziskup" -o /root/.zisk/bin/ziskup \
    && chmod +x /root/.zisk/bin/ziskup \
    && ziskup --version "${ZISK_VERSION}" --gpu --nokey --yes

WORKDIR /app
COPY . .

# The build sees no GPU. Without CUDA_ARCHS, it compiles the kernels for every major architecture, which is slow.
ARG CUDA_ARCHS=
RUN CUDA_ARCHS="${CUDA_ARCHS}" cargo bench --locked -p slh-dsa-zisk-host --bench proving_time --features proving,gpu --no-run \
    && find target/release/deps -name 'proving_time-*' -type f -executable -exec cp {} /usr/local/bin/proving_time \; \
    && test -x /usr/local/bin/proving_time

# nvidia-smi records the GPU, and stops the run before the key download if the container has no GPU.
# The marker file exists only after ziskup installs the key and its constant trees, so a stopped setup starts again.
CMD ["bash", "-euc", "\
    nvidia-smi --query-gpu=name,memory.total,driver_version,compute_cap --format=csv; \
    marker=/root/.zisk/.proving-key-$ZISK_VERSION; \
    [ -f \"$marker\" ] || { cd /root/.zisk; ziskup --version \"$ZISK_VERSION\" --gpu --provingkey --yes; touch \"$marker\"; cd /app; }; \
    exec proving_time"]
