#!/usr/bin/env bash
# Ejecuta cargo dentro de Docker cuando el host no tiene Rust instalado.
# Uso: scripts/cargo.sh test --workspace
set -euo pipefail
cd "$(dirname "$0")/.."
if command -v cargo >/dev/null 2>&1 && [[ "${FORCE_DOCKER:-0}" != "1" ]]; then
  exec cargo "$@"
fi
IMAGE=agent-sandbox-dev:1.100-wasi
docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -q -t "$IMAGE" -f docker/dev.Dockerfile docker >/dev/null
# DOCKER_ARGS permite, p. ej., publicar puertos: DOCKER_ARGS="-p 127.0.0.1:7780:7780" scripts/cargo.sh run ...
exec docker run --rm ${DOCKER_TTY:-} ${DOCKER_ARGS:-} \
  -v "$PWD":/work \
  -v agent-sandbox-cargo-registry:/usr/local/cargo/registry \
  -v agent-sandbox-target:/work/target \
  -e CARGO_TERM_COLOR="${CARGO_TERM_COLOR:-always}" \
  -e RUST_LOG -e RUST_BACKTRACE -e CARGO_BUILD_JOBS \
  "$IMAGE" cargo "$@"
