# ADR 0009 — Herramientas desde el invitado: ABI propia, sesión por ejecución y cliente de servicio por tenant

**Estado:** aceptado · **Fecha:** 2026-12-03

## Contexto

El código que genera un agente necesita datos y acciones del mundo (facturas, tickets,
repositorios), pero el sandbox no tiene red (ADR 0003). La única salida prevista son las
herramientas del MCP Gateway, que ya autoriza, limita, pide aprobación humana y audita con
cadena de hashes. Hay que decidir:

1. cómo pide el módulo una herramienta (WASI p1 no tiene nada para esto);
2. quién decide si la llamada sale y cuántas puede hacer;
3. con qué identidad llega al gateway, sin modificar el gateway (es otro repo).

Restricciones verificadas en el gateway:

- `tools/call` funciona sin `initialize` en su `/mcp` sin sesión (ADR 004 del gateway).
- No hay *token exchange* (RFC 8693) ni delegación: los tokens son de un usuario
  (`authorization_code` + PKCE, interactivo) o de un cliente de servicio (`client_credentials`),
  atado a **un** tenant y con roles propios.
- Los clientes de servicio los crea un administrador; no hay API para hacerlo (el seed demo trae
  `svc-reporting-bot`, rol `finance-analyst`, en `tnt_acme`).
- Respeta un `X-Request-Id` entrante (`[A-Za-z0-9._-]{8,128}`) y lo guarda como `requestId` en su
  auditoría.

## Opciones consideradas

| Opción | A favor | En contra |
|---|---|---|
| **ABI propia `agent_sandbox_tools` (2 funciones)** | Mínima, fácil de envolver desde cualquier lenguaje que compile a Wasm; el host controla cada byte | Hay que documentarla y versionarla |
| Herramientas como archivos o sockets virtuales en WASI | Sin imports nuevos | Semántica forzada (¿cuándo termina una llamada?), difícil de acotar y auditar |
| Component Model / WIT | Tipado, futuro de WASI | Exige WASI p2 y otro toolchain para los invitados; el motor es p1 (ADR 0005) |
| **Identidad: cliente de servicio por tenant** | Funciona hoy sin tocar el gateway; el token queda atado al tenant; el gateway vuelve a autorizar con el rol del cliente | El upstream ve al cliente de servicio, no al usuario |
| Reenviar el token del usuario | El gateway aplicaría los permisos del usuario | El sandbox nunca recibe el token (solo `_meta`); guardarlo lo convertiría en un objetivo valioso |
| Token exchange (RFC 8693) | Identidad del usuario + actor sandbox: lo correcto a largo plazo | No existe en el gateway; implementarlo es un cambio en ese repo |

## Decisión

**ABI del invitado** (módulo de importación `agent_sandbox_tools`, `wasm/tools.rs`):

```text
call(name_ptr, name_len, args_ptr, args_len, result_len_ptr) -> status
read_result(buf_ptr, buf_len) -> bytes | -1 (sin resultado) | -2 (búfer chico, se conserva)
```

- `status`: `0 ok` · `1 tool_error` · `2 denied` · `3 budget_exhausted` · `4 invalid_request` ·
  `5 unavailable`. Estable: es contrato con los invitados.
- El resultado siempre es JSON: el resultado MCP tal cual (`ok`, `tool_error`) o
  `{"error": "<status>", "message": "…"}`. Punteros inválidos dan `invalid_request`, no trap.
- La lista blanca de importaciones acepta WASI y estas dos funciones; `agent_sandbox::*`
  (contabilidad de disco) sigue reservado a la instrumentación.
- Envoltura de ejemplo para Rust en `examples/guests/src/tools.rs`.

**Decisión de cada llamada** (`ToolSession`, capa de aplicación; el motor no decide nada):

1. **Presupuesto** `LimitKind::ToolCalls` (por defecto 8 en config; máximo absoluto 1000): cuenta
   **todo** intento, también los negados, para que no se pueda sondear en bucle.
2. **Forma**: `ToolName` válido y argumentos ≤ 64 KiB (`MAX_ARGUMENT_BYTES`).
3. **Concesión**: la herramienta está en el `Grant` de la ejecución. Doble *deny-by-default*: la
   política del tenant la permite **y** el `run` la pide en `capabilities.tools`.
4. **Auditoría previa** `ToolRequested` (con `granted`): sin ella la llamada no sale.
5. **Gateway**: el adaptador obtiene un token `client_credentials` (scope `tools:call`, en caché
   hasta 30 s antes de vencer) del cliente de servicio **de ese tenant**, y llama `tools/call`. El
   gateway vuelve a autorizar con el rol del cliente, limita la tasa, pide aprobación si aplica
   y audita.
6. **Auditoría posterior** `ToolCompleted` (estado, bytes, duración, detalle para operadores). Si
   no se puede registrar, el invitado recibe `unavailable` aunque la herramienta haya corrido.

**Trazabilidad**: `X-Request-Id: <ejecución>.t<n>` → `requestId` en la auditoría del gateway; en
`_meta["io.agent-sandbox/origin"]` van ejecución, secuencia, `correlationId` (el `requestId` de la
llamada original a `sandbox.run`) y sujeto. Ambas bitácoras se cruzan en los dos sentidos.

**Robustez**: `tools/call` no se reintenta (puede no ser idempotente), salvo un 401: con el token
vencido el gateway no ejecutó nada, así que se renueva y se repite una vez. 429 →
`unavailable`. Respuestas con tope (`max_response_kib`) leídas por partes; timeout por petición
(`call_timeout_ms`) y, por encima, el tiempo real de la ejecución: **la espera cuenta** contra
`wall_ms`.

**Configuración**: `[gateway] url` (base, sin `/mcp`) y, por tenant con herramientas,
`[tenants.gateway_client] client_id` + `client_secret_env` (el secreto nunca va en el archivo).
Herramientas permitidas sin gateway o sin cliente es un error al arrancar.

## Consecuencias

- Un módulo puede leer facturas o abrir tickets sin red ni credenciales propias: el secreto del
  cliente vive en el proceso del sandbox, no en el invitado.
- **Límite conocido: no hay delegación del usuario.** El techo efectivo es
  `política del tenant ∩ capacidades del run ∩ rol del cliente de servicio`. Un usuario con
  permiso para `sandbox.run` puede hacer que el módulo llame herramientas que la política permite
  aunque **él** no tenga permiso para ellas en el gateway; y el upstream ve al cliente de
  servicio, no al usuario (la demo lo muestra: `requestedBy: svc-reporting-bot`). Mitigaciones
  actuales: permitir en la política solo herramientas que cualquier usuario con `sandbox-user`
  podría usar (en la integración, solo lectura de finanzas; nunca `approve_payment`), clientes de
  servicio dedicados con el rol mínimo y la auditoría cruzada. Solución: *token exchange*
  (RFC 8693) en el gateway, con el sandbox como actor; cuando exista, el adaptador cambia y el
  resto no.
- La integración reutiliza el cliente demo `svc-reporting-bot` porque el gateway no tiene API para
  crear clientes de servicio. En producción: uno por tenant (`svc-agent-sandbox-<tenant>`).
- Las herramientas que piden aprobación humana responden `tool_error` con el id de aprobación:
  un módulo no puede esperar a un humano dentro de su tiempo real.
- La imagen incluye `ca-certificates`: `rustls` verifica TLS hacia el gateway con el almacén del
  sistema.
- `usage.tool_calls` en la salida de `run`; `limits.tool_calls` en límites, políticas y
  `describe_policy` (junto con `tools`).
