# Funciones comunes de la integración con el MCP Gateway. Se carga con `source`.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
GATEWAY_REPO=${GATEWAY_REPO:-$(cd "$ROOT/../mcp-gateway" 2>/dev/null && pwd || true)}
GATEWAY_URL=${GATEWAY_URL:-http://localhost:7400}
VAULT_URL=${VAULT_URL:-http://localhost:7820}
VAULT_TOKEN=${VAULT_TOKEN:-dev-root-token}   # Vault del compose del gateway en modo dev
STATE="$ROOT/.data/integration"
COMPOSE=(docker compose -f "$ROOT/integration/gateway/docker-compose.yml" --env-file "$STATE/compose.env")

# Ruta del secreto en Vault y referencia que guarda el gateway (nunca el valor).
VAULT_PATH=mcp-gateway/tnt_acme/sandbox
VAULT_REF="vault:secret/$VAULT_PATH#authorization"

# Bitácora del sandbox. La imagen no tiene shell (ADR 0012): se copia fuera, no se ejecuta nada dentro.
sandbox_journal() { "${COMPOSE[@]}" cp agent-sandbox:/var/lib/agent-sandbox/journal.jsonl - 2>/dev/null | tar -xO; }
say() { printf '\n\033[1m━━━ %s\033[0m\n' "$*"; }
die() { printf '✗ %s\n' "$*" >&2; exit 1; }

require() {
  for tool in docker jq curl pnpm shasum; do command -v "$tool" >/dev/null || die "falta '$tool' en el PATH"; done
  [[ -n "$GATEWAY_REPO" && -f "$GATEWAY_REPO/docker-compose.yml" ]] || die "no encuentro el repo del gateway en ../mcp-gateway (o GATEWAY_REPO)"
  [[ -f "$GATEWAY_REPO/.data/jwt.pem" && -f "$GATEWAY_REPO/.data/secrets-master.key" ]] ||
    die "faltan las llaves del gateway: ejecuta 'pnpm bootstrap' en $GATEWAY_REPO"
}

# Access token OAuth real de un usuario demo del gateway (flujo PKCE completo).
user_token() { # user_token <email> <scopes>
  (cd "$GATEWAY_REPO" && GATEWAY_URL="$GATEWAY_URL" pnpm --silent auth:token acme "$1" "$2")
}

api() { # api <método> <ruta> <token> [cuerpo-json]
  local args=(-sS -X "$1" "$GATEWAY_URL/admin/v1$2" -H "Authorization: Bearer $3")
  [[ $# -ge 4 ]] && args+=(-H 'content-type: application/json' -d "$4")
  curl "${args[@]}"
}

mcp_id=0
mcp() { # mcp <token> <método> [params-json] → respuesta JSON-RPC
  mcp_id=$((mcp_id + 1))
  jq -n --arg m "$2" --argjson p "${3:-{\}}" --argjson id "$mcp_id" '{jsonrpc:"2.0", id:$id, method:$m, params:$p}' |
    curl -sS "$GATEWAY_URL/mcp" -H "Authorization: Bearer $1" -H 'content-type: application/json' \
      -H 'accept: application/json, text/event-stream' -H 'mcp-protocol-version: 2025-06-18' --data @- |
    sed -n 's/^data: //p; /^{/p' | head -n 1
}

call_tool() { # call_tool <token> <herramienta> <argumentos-json> → result
  mcp "$1" tools/call "$(jq -n --arg n "$2" --argjson a "$3" '{name:$n, arguments:$a}')" | jq '.result // .error'
}
