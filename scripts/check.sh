#!/usr/bin/env bash
# Puerta de calidad local: formato, lints estrictos y tests. Debe quedar verde antes de commitear.
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/cargo.sh fmt --all -- --check
scripts/cargo.sh clippy --workspace --all-targets -- -D warnings
scripts/cargo.sh test --workspace
