# Sandbox detrás del MCP Gateway

Un agente nunca habla con el sandbox: habla con el [MCP Gateway](../../../mcp-gateway), que
autentica (OAuth 2.1), autoriza por rol, aplica cuotas, audita y llama al sandbox con una
credencial de servicio guardada en Vault. Detalle en el [ADR 0008](../../docs/adr/0008-integracion-con-el-mcp-gateway.md).

Y en sentido contrario: el módulo que corre en el sandbox puede llamar herramientas del gateway
(`finance.*`) con la ABI `agent_sandbox_tools`; el sandbox las pide como cliente de servicio del
tenant ([ADR 0009](../../docs/adr/0009-herramientas-desde-el-invitado.md)).

```
agente ──OAuth 2.1──▶ gateway :7400 ──Bearer (Vault) + _meta{tenantId, subject, requestId}──▶ agent-sandbox:7700
                      rol sandbox-user                                                       política del tenant
                      auditoría (requestId)  ◀──────────── correlation_id ────────────────▶  bitácora JSONL
                      ◀── client_credentials (svc-reporting-bot) + X-Request-Id <ejecución>.t<n> ── módulo Wasm
```

## Requisitos

- El repo del gateway en `../mcp-gateway` (o `GATEWAY_REPO=<ruta>`), con sus llaves: `pnpm bootstrap` ahí, una vez.
- Docker, `jq`, `curl`, `openssl`, `pnpm` (los tokens OAuth se piden con `pnpm auth:token` del gateway).
- Los puertos 7400, 7402 y 7820 libres (si el compose propio del gateway está arriba, bájalo).

## Uso

```bash
integration/gateway/up.sh      # credencial → stack → Vault → upstream "sandbox" → rol para Carol
integration/gateway/demo.sh    # recorrido de un agente real
integration/gateway/down.sh    # baja el stack (añade --volumes para borrar datos)
```

`up.sh` es idempotente: la segunda vez reutiliza la credencial, resincroniza el upstream y no
duplica nada.

## Qué muestra el demo

| Paso | Quién decide | Resultado |
|---|---|---|
| Carol lista herramientas | gateway (rol `sandbox-user`) | ve `sandbox.describe_policy`, `sandbox.upload_module`, `sandbox.run`, `sandbox.start_run`, `sandbox.get_run`, `sandbox.cancel_run` |
| Sube y ejecuta `wordcount` con volumen + espacio de trabajo | ambos | informe como artefacto |
| Bob llama a `sandbox.run` | **gateway** | `[forbidden]`; el sandbox nunca se entera |
| Carol pide 4 GiB, reloj real y el volumen en `rw` | **sandbox** | `policy_denied` con los 3 motivos |
| El gateway llama al sandbox sin credencial desde la red interna | sandbox | 401 |
| Auditorías | ambos | `requestId` del gateway = `correlation_id` del sandbox |
| Carol lanza `progress.wasm` con `sandbox.start_run`, lo sigue con `get_run` y lo detiene con `cancel_run` (ADR 0013) | sandbox (solo el dueño la ve) | ninguna llamada espera más de 3 s; `cancelled` con los pasos hechos; `started`/`cancel_requested`/`finished` con el `requestId` de cada llamada |
| `invoice_audit.wasm` llama `finance.list_overdue_invoices` y `finance.get_invoice` | sandbox (concesión) + gateway (rol del cliente) | informe de facturas vencidas como artefacto |
| El mismo módulo intenta `finance.approve_payment` | **sandbox** (no concedida) | `denied` dentro del módulo; no sale |
| Carol pide `capabilities.tools: ["finance.approve_payment"]` | **sandbox** (política) | `policy_denied` |
| Auditorías de herramientas | ambos | `tool_requested`/`tool_completed` en el sandbox; `requestId=<ejecución>.t<n>` con actor `svc-reporting-bot` en el gateway |

| Carol ejecuta un script de Python (`script: {runtime, source}`) | sandbox (runtime permitido) | sin subir binarios: unos cientos de bytes por el gateway |

> El upstream ve al cliente de servicio (`requestedBy: svc-reporting-bot`), no a Carol: el gateway
> no tiene *token exchange* todavía. Por eso la política solo permite herramientas de lectura.
> Ver las consecuencias del ADR 0009.

## Datos

- Credencial: `.data/integration/service-token` (chmod 600, ignorado por git).
- Hash para el sandbox y secreto del cliente de servicio: `.data/integration/compose.env` (chmod 600, ignorado).
  El secreto es el del cliente demo del seed del gateway; `up.sh` lo lee de `src/main/demo-seed.ts`
  (o de `SANDBOX_GATEWAY_SECRET_TNT_ACME` si lo defines).
- Bitácora del sandbox (la imagen no tiene shell, ADR 0012: se copia fuera): `docker compose -f integration/gateway/docker-compose.yml --env-file .data/integration/compose.env cp agent-sandbox:/var/lib/agent-sandbox/journal.jsonl - | tar -xO`.
