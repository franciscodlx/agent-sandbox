#!/usr/bin/env bash
# Runtimes de lenguaje (ADR 0011): el agente envía código Python o JavaScript, no binarios.
#   scripts/fetch-runtimes.sh && docker compose up -d --build && scripts/demo-runtimes.sh
set -euo pipefail
cd "$(dirname "$0")/.."
URL=${SANDBOX_URL:-http://localhost:7780/mcp}
TOKEN=${SANDBOX_TOKEN:-sbx_dev_solo_para_desarrollo_local_no_usar_en_prod}
command -v jq >/dev/null || { echo "necesito jq"; exit 1; }

call() { # call <herramienta> <argumentos-json> [tenant]
  local tenant=${3:-acme}
  local meta="{\"io.mcp-gateway/identity\":{\"tenantId\":\"$tenant\",\"subject\":\"demo@$tenant.dev\"}}"
  jq -n --arg tool "$1" --argjson args "$2" --argjson meta "$meta" \
    '{jsonrpc:"2.0", id:1, method:"tools/call", params:{name:$tool, arguments:$args, _meta:$meta}}' |
  curl -sf "$URL" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -H "Accept: application/json, text/event-stream" -H "MCP-Protocol-Version: 2025-06-18" --data @- |
  jq '.result'
}
script() { # script <runtime> <código> [extra-json]
  call run "$(jq -n --arg r "$1" --arg s "$2" --argjson extra "${3:-{\}}" '{script:{runtime:$r, source:$s}} + $extra')"
}
title() { echo; echo "━━━ $1"; }
show() { jq -r '.structuredContent | if .error then "  [\(.error.code)] \(.error.message)" + (.error.details // [] | map("\n    - " + .) | join("")) else
  "  \(.termination.message) · \(.usage.wall_ms) ms · combustible \(.usage.fuel_consumed) · memoria pico \(.usage.peak_memory_bytes / 1048576 | floor) MiB",
  (.stdout.content | split("\n") | map(select(. != "")) | map("  │ " + .) | join("\n")),
  (.stderr.content | split("\n") | map(select(. != "")) | .[-3:] | map("  ! " + .) | join("\n")) end'; }

title "describe_policy: runtimes que acme puede usar"
call describe_policy '{}' | jq -c '.structuredContent.runtimes'

title "Python: estadísticas de stdin y un artefacto en el espacio de trabajo (sin subir nada)"
PY_STATS='import json, os, statistics, sys
datos = [int(x) for x in sys.stdin.read().split()]
resumen = {"n": len(datos), "media": statistics.mean(datos), "mediana": statistics.median(datos),
           "desviacion": round(statistics.pstdev(datos), 3), "python": sys.version.split()[0]}
os.makedirs("/work/out", exist_ok=True)
with open("/work/out/resumen.json", "w") as f:
    json.dump(resumen, f, ensure_ascii=False, indent=2)
print(json.dumps(resumen, ensure_ascii=False))'
RESULT=$(script python "$PY_STATS" '{stdin:"4 8 15 16 23 42", capabilities:{workspace:"/work"},
  limits:{fuel:5000000000, memory_mib:128, wall_ms:5000}}')
show <<<"$RESULT"
jq -r '.structuredContent.artifacts[]? | "  artefacto \(.path): \(.content | gsub("\n"; " "))"' <<<"$RESULT"

title "Python: el mismo intérprete, ahora caché caliente (el intérprete ya está compilado y fijado)"
script python 'print(sum(range(10**6)))' '{limits:{fuel:5000000000, memory_mib:128, wall_ms:5000}}' | show

title "Python intenta salir de la caja"
PY_ESCAPE='import os, socket
intentos = [
    ("abrir un socket", lambda: socket.create_connection(("1.1.1.1", 80), timeout=1)),
    ("leer /etc/passwd", lambda: open("/etc/passwd").read()),
    ("modificar la biblioteca estándar", lambda: open("/runtime/lib/python3.15/os.py", "a").write("#")),
    ("reescribir su propio script", lambda: open("/runtime/src/main.py", "w").write("#")),
    ("listar /", lambda: os.listdir("/")),
]
for nombre, intento in intentos:
    try:
        print(f"{nombre}: PERMITIDO -> {str(intento())[:60]}")
    except Exception as e:
        print(f"{nombre}: bloqueado ({type(e).__name__})")'
script python "$PY_ESCAPE" '{limits:{fuel:5000000000, memory_mib:128, wall_ms:5000}}' | show

title "Python: bucle infinito → límite de combustible (resultado, no error)"
script python 'while True: pass' '{limits:{fuel:2000000000, memory_mib:128, wall_ms:5000}}' | show

title "JavaScript (QuickJS)"
script javascript 'const xs = [3, 1, 4, 1, 5, 9, 2, 6];
console.log(JSON.stringify({ suma: xs.reduce((a, b) => a + b, 0), max: Math.max(...xs), ordenados: [...xs].sort((a, b) => a - b) }));' | show

title "Política: globex no tiene runtimes; un script vacío o un runtime inexistente se rechazan"
call run '{"script":{"runtime":"python","source":"print(1)"}}' globex | show
script ruby 'puts 1' | show
script python '' | show
