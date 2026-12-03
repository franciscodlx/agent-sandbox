#!/usr/bin/env bash
# Recorrido del motor (iteración 2): cada caso muestra una garantía del sandbox.
# Requiere los invitados compilados: scripts/build-guests.sh
set -uo pipefail
cd "$(dirname "$0")/.."
G=examples/guests/target/wasm32-wasip1/release
[[ -f "$G/hello.wasm" ]] || scripts/build-guests.sh >/dev/null
scripts/cargo.sh build -q -p sandbox-infrastructure --example run

run() {
  echo
  echo "━━━ $1"
  shift
  scripts/cargo.sh run -q -p sandbox-infrastructure --example run -- "$@"
  echo "    (código de salida del ejecutor: $?)"
}

run "WAT mínimo, sin toolchain"                       examples/wat/hello.wat
run "Importación fuera de WASI → rechazado"           examples/wat/escape.wat
run "Rust: args, env concedido y stdin"               "$G/hello.wasm" --stdin "hola sandbox" --env LANG=es_MX -- uno dos
run "Cómputo puro (mira el combustible)"              "$G/fib.wasm" -- 27
run "Bucle infinito → sin combustible"                "$G/spin.wasm" --fuel 100000000
run "Bucle infinito con combustible de sobra → tiempo" "$G/spin.wasm" --fuel 100000000000 --wall-ms 300
run "Bomba de memoria → límite de 8 MiB"              "$G/memory_bomb.wasm" --memory-mib 8
run "Intento de escape (sin capacidades)"             "$G/sneaky.wasm"
run "Intento de escape (con reloj y azar reales)"     "$G/sneaky.wasm" --clock --random
run "Salida truncada a 60 bytes"                      "$G/hello.wasm" --output 60
