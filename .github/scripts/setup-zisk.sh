#!/usr/bin/env bash
set -euo pipefail

readonly ZISK_VERSION="1.4.0-alpha"

sudo apt-get update
sudo apt-get install -y \
  xz-utils jq curl build-essential qemu-system libomp-dev libgmp-dev \
  nlohmann-json3-dev protobuf-compiler uuid-dev libgrpc++-dev \
  libsecp256k1-dev libsodium-dev libpqxx-dev nasm libopenmpi-dev \
  openmpi-bin openmpi-common libclang-dev clang gcc-riscv64-unknown-elf

# The tests and the execution benchmark run in the emulator, which needs no proving key.
curl -sSfL "https://raw.githubusercontent.com/0xPolygonHermez/zisk/v${ZISK_VERSION}/ziskup/install.sh" -o "${RUNNER_TEMP}/install-ziskup.sh"
bash "${RUNNER_TEMP}/install-ziskup.sh" --version "${ZISK_VERSION}" --nokey --cpu
echo "${HOME}/.zisk/bin" >> "${GITHUB_PATH}"
