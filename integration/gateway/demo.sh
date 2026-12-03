#!/usr/bin/env bash
# Un agente real usa el sandbox A TRAVÉS del MCP Gateway (ADR 0008) y el código que corre en
# el sandbox llama herramientas del gateway (ADR 0009). Requiere integration/gateway/up.sh.
#
#   agente ──OAuth 2.1──▶ gateway (rol, cuotas, auditoría) ──credencial de Vault + _meta──▶ sandbox (política, Wasm)
#   módulo Wasm ──agent_sandbox_tools──▶ sandbox (concesión, presupuesto, bitácora) ──client_credentials──▶ gateway
source "$(dirname "$0")/lib.sh"
require
G="$ROOT/examples/guests/target/wasm32-wasip1/release"
[[ -f "$G/wordcount.wasm" && -f "$G/invoice_audit.wasm" && -f "$G/progress.wasm" ]] || "$ROOT/scripts/build-guests.sh" >/dev/null

say "Carol inicia sesión (OAuth 2.1 + PKCE contra el gateway) y su agente lista herramientas"
CAROL=$(user_token carol@acme.test "tools:read tools:call")
mcp "$CAROL" tools/list | jq -r '.result.tools[] | select(.name|startswith("sandbox.")) | "  \(.name): \(.description[0:90])…"'

say "sandbox.describe_policy: qué puede pedir su tenant"
call_tool "$CAROL" sandbox.describe_policy '{}' | jq -c '.structuredContent | {tenant, volumes, workspace, env, tools, limits_max}'

say "sandbox.upload_module wordcount.wasm (pasa por el gateway: ≤ 1 MB de cuerpo)"
UPLOAD_ARGS=$(jq -n --rawfile w <(base64 < "$G/wordcount.wasm" | tr -d '\n') '{wasm_base64:$w}')
MODULE=$(call_tool "$CAROL" sandbox.upload_module "$UPLOAD_ARGS" | jq -r '.structuredContent.module')
echo "  $MODULE"

say "sandbox.run: volumen poemas (ro) + espacio de trabajo con config.txt"
RUN=$(call_tool "$CAROL" sandbox.run "$(jq -n --arg m "$MODULE" '{module:$m,
  files:[{path:"config.txt", content:"top=3"}],
  capabilities:{workspace:"/work", mounts:[{volume:"poemas", path:"/data"}]}}')")
jq -r '.structuredContent | "  ejecución \(.execution_id): \(.termination.message)\n  artefacto \(.artifacts[0].path):\n\(.artifacts[0].content | split("\n") | map("    " + .) | join("\n"))"' <<<"$RUN"
EXECUTION=$(jq -r '.structuredContent.execution_id' <<<"$RUN")

say "Doble autorización 1/2 — el GATEWAY niega a Bob (sin rol sandbox-user): nunca llega al sandbox"
BOB=$(user_token bob@acme.test "tools:read tools:call")
call_tool "$BOB" sandbox.run "$(jq -n --arg m "$MODULE" '{module:$m}')" | jq -r '.content[0].text' | sed 's/^/  /'

say "Doble autorización 2/2 — el gateway deja pasar a Carol, pero el SANDBOX aplica la política de su tenant"
call_tool "$CAROL" sandbox.run "$(jq -n --arg m "$MODULE" '{module:$m, limits:{memory_mib:4096},
  capabilities:{wall_clock:true, mounts:[{volume:"poemas", path:"/data", access:"rw"}]}}')" |
  jq -r '.structuredContent.error | "  [\(.code)] \(.message)", (.details[] | "    - \(.)")'

say "sandbox.start_run → get_run → cancel_run (ADR 0013): trabajo largo sin bloquear la llamada del gateway"
PROGRESS=$(call_tool "$CAROL" sandbox.upload_module "$(jq -n --rawfile w <(base64 < "$G/progress.wasm" | tr -d '\n') '{wasm_base64:$w}')" |
  jq -r '.structuredContent.module')
BG=$(call_tool "$CAROL" sandbox.start_run "$(jq -n --arg m "$PROGRESS" '{module:$m, args:["20","400"], limits:{wall_ms:10000}}')" |
  jq -r '.structuredContent.execution_id')
echo "  ejecución en segundo plano: $BG"
call_tool "$CAROL" sandbox.get_run "$(jq -n --arg r "$BG" '{execution_id:$r, wait_ms:3000}')" |
  jq -r '.structuredContent | "  [\(.state), \(.elapsed_ms) ms] stdout: \(.stdout.content | gsub("\n"; " ⏎ "))"'
call_tool "$CAROL" sandbox.cancel_run "$(jq -n --arg r "$BG" '{execution_id:$r}')" | jq -c '.structuredContent' | sed 's/^/  /'
for _ in 1 2 3; do
  FINAL=$(call_tool "$CAROL" sandbox.get_run "$(jq -n --arg r "$BG" '{execution_id:$r, stdout_offset:999999, wait_ms:3000}')")
  [[ "$(jq -r '.structuredContent.state' <<<"$FINAL")" == finished ]] && break
done
jq -r '.structuredContent.result | "  terminación: \(.termination.kind) · \(.stdout.content | split("\n") | map(select(. != "")) | length) pasos conservados"' <<<"$FINAL"
echo "  bitácora del sandbox (cada evento con el requestId de la llamada del gateway que lo causó):"
sandbox_journal | jq -c --arg r "$BG" 'select(.execution_id == $r) | {event, reason, correlation_id, termination: .result.termination.kind}' | sed 's/^/    /'

say "Red interna: ni siquiera desde dentro del compose se llama al sandbox sin la credencial"
"${COMPOSE[@]}" exec -T gateway sh -c \
  'wget -qS -O- --header="content-type: application/json" --post-data="{}" http://agent-sandbox:7700/mcp 2>&1 | grep -m1 "HTTP/"' |
  sed 's/^ */  gateway → sandbox sin credencial: /' || true

say "Auditorías cruzadas: requestId del gateway = correlation_id del sandbox"
AUDITOR=$(user_token alice@acme.test "audit:read")
GW=$(api GET "/audit?resource=sandbox.run&limit=10" "$AUDITOR" |
  jq -c '[.events[] | {requestId, outcome, actor: .actor.id, reason}]')
SBX=$(sandbox_journal |
  jq -sc --arg id "$EXECUTION" '[.[] | select(.event=="finished" and .execution_id==$id)][0]')
CORRELATION=$(jq -r '.correlation_id' <<<"$SBX")
echo "  sandbox  → finished  execution=$EXECUTION  correlation_id=$CORRELATION  $(jq -c '.result.termination' <<<"$SBX")"
jq -r --arg c "$CORRELATION" '.[] | select(.requestId==$c) | "  gateway  → tool.call  requestId=\(.requestId)  outcome=\(.outcome)  actor=\(.actor)"' <<<"$GW"
echo "  (Bob en la auditoría del gateway, nunca en la del sandbox:)"
jq -r '.[] | select(.actor=="usr_bob") | "  gateway  → tool.call  outcome=\(.outcome)  reason=\(.reason)  actor=\(.actor)"' <<<"$GW"
{ sandbox_journal | grep -c usr_bob || true; } | sed 's/^/  eventos de usr_bob en el sandbox: /'

say "Herramientas desde el invitado (ADR 0009): invoice_audit.wasm llama finance.* a través del gateway"
UPLOAD_ARGS=$(jq -n --rawfile w <(base64 < "$G/invoice_audit.wasm" | tr -d '\n') '{wasm_base64:$w}')
AUDIT_MODULE=$(call_tool "$CAROL" sandbox.upload_module "$UPLOAD_ARGS" | jq -r '.structuredContent.module')
TOOLS_RUN=$(call_tool "$CAROL" sandbox.run "$(jq -n --arg m "$AUDIT_MODULE" '{module:$m, limits:{wall_ms:5000},
  capabilities:{workspace:"/work", tools:["finance.list_overdue_invoices","finance.get_invoice"]}}')")
jq -r '.structuredContent | "  ejecución \(.execution_id): \(.termination.message) · \(.usage.tool_calls) llamadas a herramientas",
  (.stdout.content | split("\n") | map(select(. != "")) | map("  │ " + .) | join("\n")),
  "  artefacto \(.artifacts[0].path):", (.artifacts[0].content | split("\n") | map("    " + .) | join("\n"))' <<<"$TOOLS_RUN"
TOOLS_EXECUTION=$(jq -r '.structuredContent.execution_id' <<<"$TOOLS_RUN")

say "Pedir una herramienta que la política no permite: el sandbox la rechaza antes de ejecutar"
call_tool "$CAROL" sandbox.run "$(jq -n --arg m "$AUDIT_MODULE" '{module:$m, capabilities:{tools:["finance.approve_payment"]}}')" |
  jq -r '.structuredContent.error | "  [\(.code)] \(.message)", (.details[] | "    - \(.)")'

say "Auditorías cruzadas de las herramientas: X-Request-Id <ejecución>.t<n> en el gateway"
sandbox_journal |
  jq -r --arg id "$TOOLS_EXECUTION" 'select(.execution_id==$id and (.event|startswith("tool_"))) |
    "  sandbox  → \(.event)  #\(.sequence) \(.tool)  " + (if .event=="tool_requested" then "granted=\(.granted)" else "status=\(.status) \(.elapsed_ms)ms" end)'
api GET "/audit?limit=50" "$AUDITOR" |
  jq -r --arg id "$TOOLS_EXECUTION" '.events[] | select((.requestId // "") | startswith($id + ".t")) |
    "  gateway  → \(.action)  requestId=\(.requestId)  \(.resource)  outcome=\(.outcome)  actor=\(.actor.id)"' | sort

say "Runtimes de lenguaje (ADR 0011): Carol pide un script de Python, sin subir binarios"
call_tool "$CAROL" sandbox.run "$(jq -n --arg s 'import statistics, sys
datos = [int(x) for x in sys.stdin.read().split()]
print(f"python {sys.version.split()[0]} · media {statistics.mean(datos)} · mediana {statistics.median(datos)}")' \
  '{script:{runtime:"python", source:$s}, stdin:"4 8 15 16 23 42", limits:{fuel:5000000000, memory_mib:128, wall_ms:5000}}')" |
  jq -r '.structuredContent | if .error then "  [\(.error.code)] \(.error.message)" else "  \(.termination.message) · \(.usage.wall_ms) ms\n  │ \(.stdout.content | rtrimstr("\n"))" end'
