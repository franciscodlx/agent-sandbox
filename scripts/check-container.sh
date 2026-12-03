#!/usr/bin/env bash
# Verifica la imagen endurecida tal como la despliega el compose (ADR 0012):
#   1. arranca y queda healthy con seccomp, sin capacidades, raíz de solo lectura y uid 10001;
#   2. `agent-sandbox self-check` confirma cada capa en el proceso real;
#   3. el recorrido MCP completo funciona dentro de ese confinamiento.
# Uso: scripts/check-container.sh   (construye la imagen; deja el compose detenido al terminar)
set -euo pipefail
cd "$(dirname "$0")/.."
trap 'docker compose down >/dev/null 2>&1 || true' EXIT
docker compose up -d --build --wait --wait-timeout 180 agent-sandbox
echo "▸ confinamiento del proceso"
docker compose exec -T agent-sandbox agent-sandbox self-check
echo "▸ configuración declarada"
docker inspect "$(docker compose ps -q agent-sandbox)" --format \
  'read_only={{.HostConfig.ReadonlyRootfs}} cap_drop={{.HostConfig.CapDrop}} pids_limit={{.HostConfig.PidsLimit}} user={{.Config.User}}'
echo "▸ recorrido MCP bajo seccomp"
scripts/demo-mcp.sh >/dev/null
echo "✓ imagen endurecida operativa"
