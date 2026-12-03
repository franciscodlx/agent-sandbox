#!/usr/bin/env bash
# Compila los programas invitados de ejemplo (Rust → wasm32-wasip1) a examples/guests/target/.
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/cargo.sh build --release --target wasm32-wasip1 --manifest-path examples/guests/Cargo.toml
echo "Módulos en examples/guests/target/wasm32-wasip1/release/:"
ls examples/guests/target/wasm32-wasip1/release/*.wasm
