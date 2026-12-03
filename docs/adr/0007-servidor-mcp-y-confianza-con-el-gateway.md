# ADR 0007 — Servidor MCP sin sesión, confianza delegada en el MCP Gateway y operación

**Estado:** aceptado · **Fecha:** 2026-12-03

## Contexto

Los agentes llegan al sandbox a través del [MCP Gateway](../../../mcp-gateway), que ya resuelve
OAuth 2.1, SSO, permisos por herramienta, aprobación humana, cuotas y auditoría con cadena de
hashes. El sandbox se registra en él como un **upstream** MCP más. Hay que decidir:

- el transporte y el modelo de sesión;
- en quién confía el sandbox y cómo sabe quién llama;
- cómo ve el agente los errores;
- de dónde salen las políticas;
- qué se audita y dónde se guardan los módulos.

## Opciones consideradas

| Tema | Opción | A favor | En contra |
|---|---|---|---|
| Autenticación | OAuth propio en el sandbox | Independiente del gateway | Duplica lo que el gateway ya hace bien; dos lugares para revocar acceso. |
| | **Credencial de servicio + identidad en `_meta`** | Es el contrato que el gateway ya usa con sus upstreams (`McpUpstreamInvoker`); un solo punto de autorización | Quien tenga la credencial puede afirmar cualquier identidad: se protege como un secreto de alto valor. |
| | mTLS entre gateway y sandbox | Sin secretos compartidos | Infraestructura de certificados; se evalúa en el endurecimiento. |
| Sesiones | Con sesión (Streamable HTTP clásico) | Notificaciones del servidor | Estado por réplica; el gateway ya opera sin sesión (su ADR 004). |
| | **Sin sesión** | Cualquier réplica atiende cualquier petición; escalar es añadir réplicas | Sin notificaciones del servidor durante la ejecución (no se necesitan aún). |
| Políticas | Base de datos | Edición en caliente | Otro sistema que operar; las políticas cambian poco. |
| | **TOML validado al arrancar** | Revisable en PR, versionado en git, falla rápido | Recargar exige reiniciar (rápido: sin estado). |

## Decisión

1. **SDK oficial `rmcp` 3.12** sobre axum. Transporte Streamable HTTP en `/mcp` **sin sesión**
   (`NeverSessionManager`, `legacy_session_mode = false`) y respuestas JSON. `/healthz` es
   abierto.
2. **Herramientas** sin prefijo (el gateway las califica: `sandbox.run`):
   - `describe_policy`: qué puede pedir el tenant.
   - `upload_module`: base64 → `sha256:…`, idempotente.
   - `run`: ejecuta con capacidades y límites; artefactos en la respuesta.
   Llevan anotaciones MCP (`read_only_hint`, `open_world_hint = false`…) para que el gateway y
   los clientes clasifiquen el riesgo.
3. **Confianza**:
   - Toda petición a `/mcp` exige `Authorization: Bearer <credencial de servicio>`. En la
     configuración solo está su SHA-256, comparado en tiempo constante.
   - La identidad (`tenantId`, `subject`) se lee de `_meta["io.mcp-gateway/identity"]`. Sin
     identidad no se ejecuta nada (`identity_required`).
   - El sandbox **vuelve a autorizar**: aunque el gateway permita la herramienta, la política
     del tenant decide capacidades y límites. Así hay defensa en profundidad entre dos sistemas.
4. **Errores**: los fallos de negocio son resultados `isError` con `{code, message, details}`.
   - Códigos estables: `identity_required`, `no_policy`, `policy_denied`, `invalid_input`,
     `module_not_found`, `module_rejected`, `unsupported_import`, `capability_unavailable`,
     `module_too_large`, `overloaded` (reintentable, ADR 0010), `runtime_unavailable` (ADR 0011),
     `run_not_found` (`get_run`/`cancel_run`, ADR 0013), `internal`.
   - Agotar un límite **no** es error: es un `run` exitoso con `termination`.
   - Los errores internos no exponen detalles al agente: van al log del operador.
5. **Entradas estrictas**: `deny_unknown_fields` en la entrada de las herramientas (pedir
   `network: true` falla en lugar de ignorarse) y en la configuración (un error de tipeo en
   una política no abre ni cierra nada en silencio). Los errores de validación se reportan
   todos juntos.
6. **Persistencia**:
   - Módulos en disco direccionados por contenido: `<datos>/modules/tenant-<hex>/<sha256>.wasm`,
     con escritura atómica.
   - Bitácora JSONL con `fsync` configurable: quién, módulo, autorización completa (nombres de
     env, nunca valores) y resultado. Nunca args, stdin, salidas ni archivos.
   - La bitácora no reemplaza la auditoría encadenada del gateway: la complementa con lo que
     solo el sandbox sabe (límites efectivos, consumo, cómo terminó).
7. **Operación**:
   - Binario `agent-sandbox` con `serve`, `check-config` y `token generate|hash`.
   - Imagen con usuario sin privilegios; el compose corre con sistema de archivos de solo
     lectura, `cap_drop: ALL` y `no-new-privileges`.

## Consecuencias

- Registrar el sandbox en el gateway es dar de alta un upstream con la URL y la credencial
  como cabecera secreta (Vault en el gateway). Es la iteración 5.
- La credencial de servicio es el secreto crítico: rotarla es añadir el hash nuevo, cambiarla
  en el gateway y quitar el viejo (la configuración admite varias a la vez).
- Las réplicas son intercambiables, salvo que comparten el directorio de datos (módulos). Para
  varias réplicas, un volumen compartido o un almacén de objetos detrás de `ModuleRepository`.
- Cambiar una política exige reiniciar. Se acepta hasta que haga falta edición en caliente.
