#!/usr/bin/env bash
# Recorrido de volúmenes (iteración 3): volumen ro del tenant, espacio de trabajo efímero con
# archivos de entrada, artefactos, cuota de disco e intentos de escape.
set -uo pipefail
cd "$(dirname "$0")/.."
G=examples/guests/target/wasm32-wasip1/release
[[ -f "$G/wordcount.wasm" ]] || scripts/build-guests.sh >/dev/null
scripts/cargo.sh build -q -p sandbox-infrastructure --example run

# El operador prepara el volumen 'poemas' del tenant 'local' (directorio tenant-<hex del id>).
ROOT=.demo/volumes
rm -rf .demo && mkdir -p "$ROOT/poemas/tenant-6c6f63616c" .demo/artefactos
cp examples/data/volumes/poemas/tenant-61636d65/*.txt "$ROOT/poemas/tenant-6c6f63616c/"
VOLUMES=(--volume-root "poemas=$ROOT/poemas")

run() {
  echo
  echo "━━━ $1"
  shift
  scripts/cargo.sh run -q -p sandbox-infrastructure --example run -- "$@"
  echo "    (código de salida del ejecutor: $?)"
}

run "Volumen ro + espacio de trabajo con config + informe como artefacto" \
  "$G/wordcount.wasm" "${VOLUMES[@]}" --volume poemas:/data:ro --workspace /work \
  --file config.txt=examples/data/config.txt --artifacts .demo/artefactos
echo "    informe recuperado en el host:"; sed 's/^/      /' .demo/artefactos/out/report.md
echo "    ¿quedó algo en el volumen ro? $(ls "$ROOT/poemas/tenant-6c6f63616c")"

run "Sin pedir el volumen, /data no existe para el invitado" \
  "$G/wordcount.wasm" --workspace /work

run "Volumen que el operador no configuró en este host → rechazado" \
  "$G/wordcount.wasm" --volume poemas:/data:ro --workspace /work

run "Bomba de disco → cuota de 3 MiB" \
  "$G/disk_bomb.wasm" --workspace /work --disk-kib 3072

run "Intento de escape desde el espacio de trabajo" \
  "$G/sneaky.wasm" --workspace /work

run "Archivos de entrada sin espacio de trabajo → la política lo rechaza" \
  "$G/hello.wasm" --file config.txt=examples/data/config.txt
