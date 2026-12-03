#!/usr/bin/env bash
# Rendimiento y operación (ADR 0010) sobre el compose local:
#   docker compose up -d --build && scripts/demo-ops.sh
# Caché de módulos, control de admisión (overloaded), métricas Prometheus y trazas en Jaeger.
set -euo pipefail
cd "$(dirname "$0")/.."
URL=${SANDBOX_URL:-http://localhost:7780/mcp}
METRICS=${METRICS_URL:-http://localhost:7781/metrics}
PROMETHEUS=${PROMETHEUS_URL:-http://localhost:7790}
JAEGER=${JAEGER_URL:-http://localhost:7786}
TOKEN=${SANDBOX_TOKEN:-sbx_dev_solo_para_desarrollo_local_no_usar_en_prod}
G=examples/guests/target/wasm32-wasip1/release
[[ -f "$G/fib.wasm" && -f "$G/sleeper.wasm" ]] || scripts/build-guests.sh >/dev/null
command -v jq >/dev/null || { echo "necesito jq"; exit 1; }

call() { # call <herramienta> <argumentos-json> <tenant>
  local meta="{\"io.mcp-gateway/identity\":{\"tenantId\":\"$3\",\"subject\":\"ops@$3.dev\",\"requestId\":\"ops-$RANDOM$RANDOM\"}}"
  jq -n --arg tool "$1" --argjson args "$2" --argjson meta "$meta" \
    '{jsonrpc:"2.0", id:1, method:"tools/call", params:{name:$tool, arguments:$args, _meta:$meta}}' |
  curl -sf "$URL" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -H "Accept: application/json, text/event-stream" -H "MCP-Protocol-Version: 2025-06-18" --data @- |
  jq '.result'
}
upload() { jq -n --rawfile w <(base64 < "$1" | tr -d '\n') '{wasm_base64:$w}' | { read -r -d '' args || true; call upload_module "$args" "$2"; } | jq -r '.structuredContent.module'; }
title() { echo; echo "━━━ $1"; }
metric() { curl -sf "$METRICS" | grep -E "^$1" | sed 's/^/  /' || true; }

title "Caché de módulos: la subida compila; las ejecuciones reutilizan el código compilado"
FIB=$(upload "$G/fib.wasm" acme)
for i in $(seq 1 20); do
  call run "$(jq -n --arg m "$FIB" '{module:$m, args:["18"]}')" acme | jq -r '.structuredContent.usage.wall_ms' 
done | awk '{s+=$1; n++} END {m=s/n; if (m < 1) print "  20 ejecuciones de fib(18): < 1 ms cada una (tiempo del invitado)"; else printf "  20 ejecuciones de fib(18): %.1f ms de media\n", m}'
metric 'sandbox_module_cache_total'
metric 'sandbox_compile_duration_seconds_count'

title "Control de admisión: globex admite 1 ejecución a la vez y espera 500 ms; llegan 6 de 800 ms"
SLEEPER=$(upload "$G/sleeper.wasm" globex)
for i in $(seq 1 6); do
  call run "$(jq -n --arg m "$SLEEPER" '{module:$m, args:["800"], limits:{wall_ms:1000}}')" globex |
    jq -r 'if .isError then "\(.structuredContent.error.code): \(.structuredContent.error.details[0])" else "ejecutada: \(.structuredContent.stdout.content | rtrimstr("\n"))" end' &
done | sort | uniq -c | sed 's/^/  /'
wait
metric 'sandbox_admission_rejections_total'
metric 'sandbox_executions_in_flight'

title "Métricas derivadas de la bitácora (lo auditado y lo contado no pueden divergir)"
metric 'sandbox_executions_total'

title "Prometheus: reglas de grabación (esperando una evaluación)"
sleep 6
for rule in sandbox:module_cache_hit_ratio:rate5m sandbox:admission_rejection_ratio:rate5m; do
  curl -sf "$PROMETHEUS/api/v1/query" --data-urlencode "query=$rule" |
    jq -r --arg r "$rule" '.data.result[] | "  \($r)\(if .metric.tenant then "{tenant=\(.metric.tenant)}" else "" end) = \(.value[1] | tonumber * 1000 | round / 1000)"'
done
curl -sf "$PROMETHEUS/api/v1/rules?type=alert" | jq -r '.data.groups[].rules[] | "  alerta \(.name): \(.state)"'

title "Jaeger: la última traza de sandbox.run"
sleep 2
curl -sf "$JAEGER/api/traces?service=agent-sandbox&operation=sandbox.run&limit=1" |
  jq -r '.data[0] | . as $t | .spans | sort_by(.startTime)[] |
    "  \(.operationName)  \(.duration / 1000 | round) ms  " +
    ([.tags[] | select(.key | IN("tenant","correlation_id","cache_hit","termination","execution_id")) | "\(.key)=\(.value)"] | join(" "))'
echo "  UI: $JAEGER  ·  Prometheus: $PROMETHEUS  ·  métricas: $METRICS"
