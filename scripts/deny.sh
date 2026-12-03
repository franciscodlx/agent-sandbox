#!/usr/bin/env bash
# Auditoría de la cadena de suministro (ADR 0012): avisos de RustSec, licencias, crates
# prohibidos y orígenes, según deny.toml. Necesita red (descarga la base de avisos).
#
#   scripts/deny.sh                 # todas las comprobaciones
#   scripts/deny.sh advisories      # solo una
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=agent-sandbox-deny:0.22.3
docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -q -t "$IMAGE" -f docker/deny.Dockerfile docker >/dev/null
# El registro de cargo se comparte con scripts/cargo.sh; cargo-deny necesita los manifiestos.
exec docker run --rm \
  -v "$PWD":/work:ro \
  -v agent-sandbox-cargo-registry:/usr/local/cargo/registry \
  -e CARGO_HOME=/usr/local/cargo \
  "$IMAGE" --locked check "$@"
