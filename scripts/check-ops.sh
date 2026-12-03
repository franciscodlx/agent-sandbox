#!/usr/bin/env bash
# Valida la configuración y las reglas de Prometheus con promtool (en Docker).
set -euo pipefail
cd "$(dirname "$0")/.."
docker run --rm --entrypoint promtool -v "$PWD/ops/prometheus":/p:ro prom/prometheus:v3.1.0 check rules /p/rules.yml
