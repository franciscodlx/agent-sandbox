#!/usr/bin/env bash
# Fuzzing de la política con cargo-fuzz/libFuzzer en Docker (ADR 0012).
#
#   scripts/fuzz.sh                  # todos los objetivos, 60 s cada uno
#   scripts/fuzz.sh authorize 600    # un objetivo, 10 minutos
#
# Objetivos: authorize (política + petición arbitrarias contra las invariantes de
# sandbox_domain::invariants) y paths (GuestPath/RelativePath). Un fallo deja la entrada en
# fuzz/artifacts/<objetivo>/ y el script falla mientras exista: se reproduce con
# scripts/fuzz.sh <objetivo> 0 artifacts/<objetivo>/<archivo>, se corrige y se borra el archivo.
# El corpus (fuzz/corpus) se conserva entre corridas para no empezar de cero.
set -euo pipefail
cd "$(dirname "$0")/.."
TARGET=${1:-all}
SECONDS_PER_TARGET=${2:-60}
REPRO=${3:-}
IMAGE=agent-sandbox-fuzz:nightly-2026-12-01
docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -q -t "$IMAGE" -f docker/fuzz.Dockerfile docker >/dev/null

run() {
  docker run --rm \
    -v "$PWD":/work \
    -v agent-sandbox-cargo-registry:/usr/local/cargo/registry \
    -v agent-sandbox-fuzz-target:/work/fuzz/target \
    -e CARGO_TERM_COLOR="${CARGO_TERM_COLOR:-always}" \
    "$IMAGE" "$@"
}

targets=(authorize paths)
[[ "$TARGET" != all ]] && targets=("$TARGET")
for target in "${targets[@]}"; do
  if [[ -n "$REPRO" ]]; then
    run cargo fuzz run "$target" "$REPRO"
    continue
  fi
  echo "▸ fuzz $target (${SECONDS_PER_TARGET}s)"
  mkdir -p "fuzz/corpus/$target"
  extra=()
  [[ -f "fuzz/$target.dict" ]] && extra+=("-dict=$target.dict")
  run cargo fuzz run "$target" -- -max_total_time="$SECONDS_PER_TARGET" -max_len=256 "${extra[@]}" \
    2>&1 | grep -E -A3 "^(#[0-9]+.*DONE|Done|SUMMARY|thread .* panicked|INFO: seed|.*Test unit written)" || true
  # grep oculta el ruido; el código de salida real lo da un fallo guardado en artifacts.
  if compgen -G "fuzz/artifacts/$target/*" >/dev/null; then
    echo "✗ $target encontró entradas que rompen una invariante:" >&2
    ls "fuzz/artifacts/$target" >&2
    exit 1
  fi
  echo "✓ $target sin fallos"
done
