#!/usr/bin/env bash
set -euo pipefail

readonly ZISK_VERSION="1.4.0-alpha"

sudo apt-get update
sudo apt-get install -y \
  xz-utils jq curl build-essential qemu-system libomp-dev libgmp-dev \
  nlohmann-json3-dev protobuf-compiler uuid-dev libgrpc++-dev \
  libsecp256k1-dev libsodium-dev libpqxx-dev nasm libopenmpi-dev \
  openmpi-bin openmpi-common libclang-dev clang gcc-riscv64-unknown-elf

# The runner image has more than one LLVM version.
# bindgen in zisk-zkvm-interface loads the newest libclang, but it runs the clang binary that it finds first.
# When the two versions are different, two clang stdint.h headers share one include guard, and uint8_t is not defined.
# Pin the clang binary and libclang to the same LLVM install.
llvm_dir="$(dirname "$(dirname "$(readlink -f "$(command -v clang)")")")"
echo "CLANG_PATH=${llvm_dir}/bin/clang" >> "${GITHUB_ENV}"
echo "LIBCLANG_PATH=${llvm_dir}/lib" >> "${GITHUB_ENV}"

# The tests and the execution benchmark run in the emulator, which needs no proving key.
# Do not use install.sh: it runs ziskup of the main branch from ~/.zisk/bin, and the release archive overwrites that file while bash reads it.
curl -sSfL "https://raw.githubusercontent.com/0xPolygonHermez/zisk/v${ZISK_VERSION}/ziskup/ziskup" -o "${RUNNER_TEMP}/ziskup"
bash "${RUNNER_TEMP}/ziskup" --version "${ZISK_VERSION}" --nokey --cpu
echo "${HOME}/.zisk/bin" >> "${GITHUB_PATH}"
