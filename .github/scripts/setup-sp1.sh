#!/usr/bin/env bash
set -euo pipefail

readonly SP1_VERSION="v6.10.0"

sudo apt-get update
sudo apt-get install -y protobuf-compiler

curl -sSfL "https://raw.githubusercontent.com/succinctlabs/sp1/${SP1_VERSION}/sp1up/sp1up" -o "${RUNNER_TEMP}/sp1up"
bash "${RUNNER_TEMP}/sp1up" --version "${SP1_VERSION}" --token "${GITHUB_TOKEN}"
echo "${HOME}/.sp1/bin" >> "${GITHUB_PATH}"
