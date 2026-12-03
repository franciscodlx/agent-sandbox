#!/usr/bin/env bash
# Recorrido del servidor MCP (iteración 4) con curl, como lo haría el MCP Gateway:
# credencial de servicio en Authorization + identidad del usuario en _meta.
#   docker compose up -d --build && scripts/demo-mcp.sh
set -euo pipefail
cd "$(dirname "$0")/.."
URL=${SANDBOX_URL:-http://localhost:7780/mcp}
TOKEN=${SANDBOX_TOKEN:-sbx_dev_solo_para_desarrollo_local_no_usar_en_prod}
TENANT=${TENANT:-acme}
G=examples/guests/target/wasm32-wasip1/release
[[ -f "$G/wordcount.wasm" ]] || scripts/build-guests.sh >/dev/null
command -v jq >/dev/null || { echo "necesito jq"; exit 1; }

id=0
call() { # call <herramienta> <argumentos-json> [tenant]
  id=$((id + 1))
  local meta="{\"io.mcp-gateway/identity\":{\"tenantId\":\"${3:-$TENANT}\",\"subject\":\"demo@${3:-$TENANT}.dev\"}}"
  jq -n --arg tool "$1" --argjson args "$2" --argjson meta "$meta" --argjson id "$id" \
    '{jsonrpc:"2.0", id:$id, method:"tools/call", params:{name:$tool, arguments:$args, _meta:$meta}}' |
  curl -sf "$URL" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -H "Accept: application/json, text/event-stream" -H "MCP-Protocol-Version: 2025-06-18" --data @- |
  jq '.result'
}
upload() { jq -n --rawfile w <(base64 < "$1" | tr -d '\n') '{wasm_base64:$w}' | { read -r -d '' args || true; call upload_module "$args" "${2:-$TENANT}"; } | jq -r '.structuredContent.module'; }
title() { echo; echo "━━━ $1"; }

title "Sin credencial de servicio → 401"
curl -s -o /dev/null -w "HTTP %{http_code}\n" -X POST "$URL"

title "describe_policy ($TENANT)"
call describe_policy '{}' | jq -c '.structuredContent | {volumes, workspace, env, wall_clock, random, limits_max}'

title "upload_module wordcount.wasm"
WC=$(upload "$G/wordcount.wasm"); echo "$WC"

title "run: volumen poemas (ro) + espacio de trabajo con config.txt → informe como artefacto"
call run "$(jq -n --arg m "$WC" '{module:$m, files:[{path:"config.txt", content:"top=4"}],
  capabilities:{workspace:"/work", mounts:[{volume:"poemas", path:"/data"}]}}')" |
  jq -r '.structuredContent | "terminación: \(.termination.message)\nstdout:\n\(.stdout.content)artefacto \(.artifacts[0].path):\n\(.artifacts[0].content)"'

title "run: bucle infinito → límite de combustible (resultado, no error)"
SPIN=$(upload "$G/spin.wasm")
call run "$(jq -n --arg m "$SPIN" '{module:$m, limits:{fuel:50000000}}')" | jq -c '{isError, termination: .structuredContent.termination}'

title "run: pedir de más → policy_denied con todas las violaciones"
call run "$(jq -n --arg m "$WC" '{module:$m, limits:{memory_mib:4096}, capabilities:{wall_clock:true, env:{AWS_SECRET_ACCESS_KEY:"x"}, mounts:[{volume:"poemas", path:"/data", access:"rw"}]}}')" |
  jq '.structuredContent.error'

title "run: otro tenant con el mismo digest → module_not_found"
call run "$(jq -n --arg m "$WC" '{module:$m}')" globex | jq -c '.structuredContent.error'

title "Bitácora (últimos eventos, sin contenido)"
if docker compose ps -q agent-sandbox >/dev/null 2>&1 && [[ -n "$(docker compose ps -q agent-sandbox)" ]]; then
  # La imagen no tiene shell (ADR 0012): se copia la bitácora fuera en lugar de ejecutar nada dentro.
  docker compose cp agent-sandbox:/var/lib/agent-sandbox/journal.jsonl - 2>/dev/null | tar -xO | tail -n 5 | jq -c '{event, tenant: .who.tenant, module, result: (.result.termination // .violations)}'
else
  tail -n 5 .data/journal.jsonl | jq -c '{event, tenant: .who.tenant, module, result: (.result.termination // .violations)}'
fi
