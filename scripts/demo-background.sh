#!/usr/bin/env bash
# Ejecuciones largas (iteración 10, ADR 0013): start_run → get_run (offsets + espera) → cancel_run.
#   docker compose up -d --build && scripts/demo-background.sh
set -euo pipefail
cd "$(dirname "$0")/.."
URL=${SANDBOX_URL:-http://localhost:7780/mcp}
TOKEN=${SANDBOX_TOKEN:-sbx_dev_solo_para_desarrollo_local_no_usar_en_prod}
TENANT=${TENANT:-acme}
G=examples/guests/target/wasm32-wasip1/release
[[ -f "$G/progress.wasm" ]] || scripts/build-guests.sh >/dev/null
command -v jq >/dev/null || { echo "necesito jq"; exit 1; }

id=0
call() { # call <herramienta> <argumentos-json> [tenant]
  id=$((id + 1))
  # requestId único por llamada (como el del gateway): cruza cada evento con quien lo pidió.
  local meta="{\"io.mcp-gateway/identity\":{\"tenantId\":\"${3:-$TENANT}\",\"subject\":\"demo@${3:-$TENANT}.dev\",\"requestId\":\"demo-$1-$RANDOM$RANDOM\"}}"
  jq -n --arg tool "$1" --argjson args "$2" --argjson meta "$meta" --argjson id "$id" \
    '{jsonrpc:"2.0", id:$id, method:"tools/call", params:{name:$tool, arguments:$args, _meta:$meta}}' |
  curl -sf "$URL" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -H "Accept: application/json, text/event-stream" -H "MCP-Protocol-Version: 2025-06-18" --data @- |
  jq '.result'
}
upload() { jq -n --rawfile w <(base64 < "$1" | tr -d '\n') '{wasm_base64:$w}' | { read -r -d '' args || true; call upload_module "$args"; } | jq -r '.structuredContent.module'; }
title() { echo; echo "━━━ $1"; }

PROGRESS=$(upload "$G/progress.wasm")

title "start_run: 6 pasos de 700 ms (≈4 s) → responde al instante con el id"
START=$(call start_run "$(jq -n --arg m "$PROGRESS" '{module:$m, args:["6","700"], limits:{wall_ms:20000}}')")
echo "$START" | jq -c '.structuredContent'
RUN=$(echo "$START" | jq -r '.structuredContent.execution_id')

title "get_run en bucle: wait_ms=3000 y offsets → solo lo nuevo, sin sondear a ciegas"
offset=0
while :; do
  STATUS=$(call get_run "$(jq -n --arg r "$RUN" --argjson o "$offset" '{execution_id:$r, stdout_offset:$o, wait_ms:3000}')")
  state=$(echo "$STATUS" | jq -r '.structuredContent.state')
  if [[ "$state" == "finished" ]]; then
    echo "$STATUS" | jq -r '.structuredContent.result | "terminó: \(.termination.message) · wall \(.usage.wall_ms) ms"'
    break
  fi
  echo "$STATUS" | jq -r '.structuredContent | "  [\(.elapsed_ms) ms] +\(.stdout.next_offset - .stdout.offset) B: \(.stdout.content | gsub("\n"; " ⏎ "))"'
  offset=$(echo "$STATUS" | jq -r '.structuredContent.stdout.next_offset')
done

title "Otro tenant con el mismo id → run_not_found (no sabe que existe)"
call get_run "$(jq -n --arg r "$RUN" '{execution_id:$r}')" globex | jq -c '.structuredContent.error'

title "Trabajo de 30 pasos → cancel_run tras ~1.5 s"
LONG=$(call start_run "$(jq -n --arg m "$PROGRESS" '{module:$m, args:["30","500"], limits:{wall_ms:60000}}')" | jq -r '.structuredContent.execution_id')
call get_run "$(jq -n --arg r "$LONG" '{execution_id:$r, stdout_offset:0, wait_ms:0}')" >/dev/null
sleep 1.5
call cancel_run "$(jq -n --arg r "$LONG" '{execution_id:$r}')" | jq -c '.structuredContent'
call cancel_run "$(jq -n --arg r "$LONG" '{execution_id:$r}')" | jq -c '.structuredContent' # idempotente
for _ in 1 2 3 4 5; do
  FINAL=$(call get_run "$(jq -n --arg r "$LONG" '{execution_id:$r, stdout_offset:999999, wait_ms:2000}')")
  [[ "$(echo "$FINAL" | jq -r '.structuredContent.state')" == "finished" ]] && break
done
echo "$FINAL" | jq -r '.structuredContent.result | "terminación: \(.termination.kind) (\(.termination.message)) · salida conservada: \(.stdout.content | gsub("\n"; " ⏎ "))"'

title "Bitácora de la ejecución cancelada"
journal() {
  if [[ -n "$(docker compose ps -q agent-sandbox 2>/dev/null)" ]]; then
    docker compose cp agent-sandbox:/var/lib/agent-sandbox/journal.jsonl - 2>/dev/null | tar -xO
  else
    cat .data/journal.jsonl 2>/dev/null || true   # p. ej. bajo seccomp-trace.sh: queda en su contenedor
  fi
}
journal | jq -c --arg r "$LONG" 'select(.execution_id == $r) | {event, reason, correlation_id, termination: .result.termination.kind}'

title "Métricas (si el servidor las publica)"
curl -sf "${METRICS_URL:-http://localhost:7781/metrics}" 2>/dev/null |
  grep -E '^sandbox_(cancellations_total|executions_total\{.*cancelled)' || echo "  (sin /metrics)"
