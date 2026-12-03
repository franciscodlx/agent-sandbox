#!/usr/bin/env bash
# Baja el stack conjunto. Con --volumes borra también datos (Postgres, módulos, bitácora).
source "$(dirname "$0")/lib.sh"
[[ -f "$STATE/compose.env" ]] || die "no hay estado de integración (.data/integration)"
"${COMPOSE[@]}" down "$@"
