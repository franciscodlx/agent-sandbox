#!/usr/bin/env bash
# Puerta de calidad local: formato, lints estrictos y tests. Debe quedar verde antes de commitear.
set -euo pipefail
cd "$(dirname "$0")/.."
# Enlazar en paralelo los binarios de Wasmtime agota la memoria de Docker Desktop (~8 GiB).
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-4}
scripts/cargo.sh fmt --all -- --check
scripts/cargo.sh clippy --workspace --all-targets -- -D warnings
scripts/cargo.sh test --workspace
