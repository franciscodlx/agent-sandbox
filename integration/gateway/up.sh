#!/usr/bin/env bash
# Levanta gateway + sandbox y conecta el sandbox como upstream del gateway. Idempotente.
source "$(dirname "$0")/lib.sh"
require

say "Credencial de servicio del sandbox"
mkdir -p "$STATE" && chmod 700 "$STATE"
if [[ ! -s "$STATE/service-token" ]]; then
  # 256 bits del SO. Solo la conocen Vault (para el gateway) y este archivo local (chmod 600).
  (umask 077 && printf 'sbx_%s' "$(openssl rand -hex 32)" > "$STATE/service-token")
  echo "generada en .data/integration/service-token"
else
  echo "reutilizo .data/integration/service-token"
fi
TOKEN=$(cat "$STATE/service-token")
printf 'SANDBOX_SERVICE_TOKEN_SHA256=%s\n' "$(printf %s "$TOKEN" | shasum -a 256 | cut -d' ' -f1)" > "$STATE/compose.env"
echo "el sandbox recibe solo el hash (SANDBOX_SERVICE_TOKEN_SHA256)"

say "Cliente de servicio del gateway para las herramientas del invitado (ADR 0009)"
# El gateway no tiene API para dar de alta clientes de servicio: su seed demo trae uno
# (svc-reporting-bot, rol finance-analyst) en tnt_acme. Se lee del repo del gateway para no
# copiar su secreto aquí. En producción: un cliente dedicado por tenant con el rol mínimo.
GATEWAY_CLIENT_SECRET=${SANDBOX_GATEWAY_SECRET_TNT_ACME:-$(
  sed -n "/DEMO_SERVICE_CLIENT = {/,/};/s/.*clientSecret: '\([^']*\)'.*/\1/p" "$GATEWAY_REPO/src/main/demo-seed.ts"
)}
[[ -n "$GATEWAY_CLIENT_SECRET" ]] || die "no encontré el secreto del cliente demo del gateway (define SANDBOX_GATEWAY_SECRET_TNT_ACME)"
printf 'SANDBOX_GATEWAY_SECRET_TNT_ACME=%s\n' "$GATEWAY_CLIENT_SECRET" >> "$STATE/compose.env"
chmod 600 "$STATE/compose.env"
echo "tnt_acme → svc-reporting-bot (secreto por SANDBOX_GATEWAY_SECRET_TNT_ACME, nunca en sandbox.toml)"

say "Stack: postgres, redis, vault, idp, upstream demo, gateway y agent-sandbox"
for port in 7400 7820 7402; do
  if lsof -nP -iTCP:$port -sTCP:LISTEN >/dev/null 2>&1 && ! "${COMPOSE[@]}" ps -q gateway 2>/dev/null | grep -q .; then
    die "el puerto $port está ocupado (¿el compose propio del gateway? 'docker compose down' en $GATEWAY_REPO)"
  fi
done
"${COMPOSE[@]}" up -d --build --wait

say "El cliente de servicio obtiene token (client_credentials, scope tools:call)"
curl -sSf -u "svc-reporting-bot:$GATEWAY_CLIENT_SECRET" -d grant_type=client_credentials -d scope=tools:call \
  "$GATEWAY_URL/token" | jq -r '"  token \(.token_type) por \(.expires_in)s, scope \(.scope)"'

say "Credencial en Vault (el gateway la resuelve al conectar; en su base solo hay una referencia)"
curl -sSf -X POST "$VAULT_URL/v1/secret/data/$VAULT_PATH" -H "X-Vault-Token: $VAULT_TOKEN" \
  -d "$(jq -n --arg v "Bearer $TOKEN" '{data:{authorization:$v}}')" >/dev/null
echo "secret/$VAULT_PATH#authorization"

say "Registro del sandbox como upstream de acme (admin: alice)"
ADMIN=$(user_token alice@acme.test "admin:write")
EXISTING=$(api GET /upstreams "$ADMIN" | jq -r '.upstreams[] | select(.namespace=="sandbox") | .id')
if [[ -z "$EXISTING" ]]; then
  api POST /upstreams "$ADMIN" "$(jq -n --arg ref "$VAULT_REF" '{
    namespace: "sandbox",
    displayName: "Agent Sandbox (Wasm aislado)",
    url: "http://agent-sandbox:7700/mcp",
    headers: { authorization: $ref },
    defaultRiskLevel: "medium",
    riskOverrides: { describe_policy: "low" },
    timeoutMs: 30000
  }')" >/dev/null
  echo "registrado"
else
  api POST "/upstreams/$EXISTING/sync" "$ADMIN" '{}' | jq -c '{resincronizado: .upstream, total, added, removed}'
fi
api GET /upstreams "$ADMIN" | jq -c '.upstreams[] | select(.namespace=="sandbox") | {id, url, credencial: .secretSources}' 
api GET /tools "$ADMIN" | jq -r '.tools[] | select(.name|startswith("sandbox.")) | "  \(.name)  riesgo=\(.riskLevel)  habilitada=\(.enabled)"'

say "Rol sandbox-user (sandbox.*) asignado a Carol, sin quitarle sus roles"
api PUT /roles/sandbox-user "$ADMIN" \
  '{"description":"Ejecutar código en el Agent Sandbox","grants":[{"pattern":"sandbox.*","effect":"allow"}]}' | jq -c '{name, grants}'
CAROL=$(api GET /users "$ADMIN" | jq '.users[] | select(.email=="carol@acme.test")')
ACCESS=$(jq -c '{roles: ((.roles + ["sandbox-user"]) | unique), grants}' <<<"$CAROL")
api PUT "/users/$(jq -r .id <<<"$CAROL")/access" "$ADMIN" "$ACCESS" >/dev/null
api GET /users "$ADMIN" | jq -c '.users[] | select(.email=="carol@acme.test") | {id, roles}'

say "Listo"
echo "Gateway en $GATEWAY_URL · el sandbox NO está publicado al host (solo el gateway lo alcanza)."
echo "Siguiente: integration/gateway/demo.sh"
