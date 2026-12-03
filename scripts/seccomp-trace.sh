#!/usr/bin/env bash
# Mide las syscalls reales del servidor y las compara con ops/seccomp/agent-sandbox.json (ADR 0012).
#
#   docker compose build && scripts/seccomp-trace.sh                       # traza con demo-mcp.sh
#   scripts/seccomp-trace.sh scripts/demo-mcp.sh scripts/demo-ops.sh       # con otras cargas
#
# Arranca el binario de la imagen bajo `strace -f` (mismos montajes que el compose, puertos
# 7780/7781), ejecuta las cargas, lo detiene con SIGTERM (cierre ordenado incluido) y falla si
# se usó alguna syscall que el perfil no permite. Hay que correrlo tras cambiar dependencias que
# hagan E/S (Wasmtime, Tokio, reqwest, glibc de la imagen) y antes de tocar el perfil.
set -euo pipefail
cd "$(dirname "$0")/.."
PROFILE=ops/seccomp/agent-sandbox.json
OUT=$(mktemp -d)
NAME=agent-sandbox-seccomp-trace
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true; rm -rf "$OUT"' EXIT
(( $# )) || set -- scripts/demo-mcp.sh

docker compose ps -q agent-sandbox 2>/dev/null | grep -q . && { echo "✗ para el compose primero (usa los mismos puertos)"; exit 1; }
docker build -q -t agent-sandbox-trace -f ops/seccomp/trace.Dockerfile ops/seccomp >/dev/null
chmod 777 "$OUT"
docker run -d --name "$NAME" --user 10001:10001 --cap-add SYS_PTRACE --security-opt seccomp=unconfined \
  -p 127.0.0.1:7780:7700 -p 127.0.0.1:7781:9700 \
  -v "$PWD/config/sandbox.docker.toml:/etc/agent-sandbox/sandbox.toml:ro" \
  -v "$PWD/examples/data/volumes:/srv/volumes:ro" -v "$OUT:/trace" \
  -e SANDBOX_CONFIG=/etc/agent-sandbox/sandbox.toml -e SANDBOX_LISTEN=0.0.0.0:7700 -e LOG_FORMAT=json \
  agent-sandbox-trace strace -f -qq -o /trace/syscalls agent-sandbox serve >/dev/null
for _ in $(seq 1 60); do curl -sf -o /dev/null http://127.0.0.1:7781/metrics && break; sleep 1; done
# El healthcheck corre en otro proceso (docker exec): también se mide.
docker exec "$NAME" strace -f -qq -o /trace/healthcheck agent-sandbox healthcheck --listen 127.0.0.1:7700
for workload in "$@"; do echo "▸ $workload"; "$workload" >/dev/null; done
docker stop -t 15 "$NAME" >/dev/null

cat "$OUT"/syscalls "$OUT"/healthcheck | grep -oE '^[0-9]+ +[a-z_0-9]+\(' | sed -E 's/^[0-9]+ +//; s/\($//' | sort -u > "$OUT/observed"
python3 - "$PROFILE" "$OUT/observed" <<'PY'
import json, sys
profile = json.load(open(sys.argv[1]))
allowed = {n for rule in profile["syscalls"] if rule["action"] == "SCMP_ACT_ALLOW" for n in rule["names"]}
observed = set(open(sys.argv[2]).read().split())
missing = sorted(observed - allowed)
print(f"{len(observed)} syscalls observadas · {len(allowed)} permitidas por el perfil")
print("permitidas sin observar (justificadas en el perfil):", " ".join(sorted(allowed - observed)))
if missing:
    print("✗ usadas y NO permitidas:", " ".join(missing))
    sys.exit(1)
print("✓ el perfil cubre todo lo observado")
PY
