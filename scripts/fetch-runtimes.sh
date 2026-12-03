#!/usr/bin/env bash
# Descarga e instala los runtimes de runtimes/runtimes.lock en runtimes/<nombre>/ (ADR 0011).
# Idempotente. Falla si un SHA-256 no coincide: nunca se instala un artefacto no verificado.
#   scripts/fetch-runtimes.sh [destino]     (por defecto runtimes/)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
DEST=${1:-$ROOT/runtimes}
LOCK=$ROOT/runtimes/runtimes.lock
CACHE=$DEST/.cache
mkdir -p "$CACHE"

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

grep -vE '^\s*(#|$)' "$LOCK" | while read -r name version sha url; do
  file="$CACHE/$(basename "$url")"
  if [[ ! -f "$file" || "$(sha256 "$file")" != "$sha" ]]; then
    echo "↓ $name $version"
    curl -fsSL --retry 3 -o "$file.part" "$url"
    mv "$file.part" "$file"
  fi
  actual=$(sha256 "$file")
  if [[ "$actual" != "$sha" ]]; then
    rm -f "$file"
    echo "✗ $name: sha256 $actual ≠ $sha (artefacto descartado)" >&2
    exit 1
  fi
  target="$DEST/$name"
  rm -rf "$target" && mkdir -p "$target"
  case "$file" in
    *.zip) unzip -q "$file" -d "$target" ;;
    *.wasm) cp "$file" "$target/" ;;
    *) echo "✗ $name: formato no soportado: $file" >&2; exit 1 ;;
  esac
  echo "✓ $name $version → ${target#"$ROOT"/}"
done
