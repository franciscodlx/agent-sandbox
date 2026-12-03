# ADR 0001 — Arquitectura hexagonal con fronteras impuestas por crates

**Estado:** aceptado · **Fecha:** 2026-12-03

## Contexto

Un sandbox mezcla dos cosas con ritmos de cambio muy distintos: las **reglas de seguridad**
(qué capacidades se conceden, qué límites aplican, quién puede ejecutar qué) y la
**maquinaria de aislamiento** (Wasmtime, WASI, sistema de archivos, MCP). Wasmtime publica
una versión mayor al mes; las reglas deben ser estables, auditables y probables sin compilar
un runtime. Si se mezclan, un cambio de API de Wasmtime arriesga la política de seguridad.

## Decisión

Workspace de Cargo donde el compilador impone la dirección de dependencias:

| Crate | Contiene | Depende de |
|---|---|---|
| `sandbox-domain` | Identidad, digest de módulos, capacidades, límites, política, resultados. Puro: sin IO, sin async. | `thiserror` |
| `sandbox-application` | Casos de uso (`UploadModule`, `RunInSandbox`) y **puertos**: motor Wasm, repositorio de módulos, políticas, bitácora, ids. | dominio, `async-trait` |
| `sandbox-infrastructure` *(iteración 2+)* | Adaptadores: Wasmtime/WASI, almacén en disco, políticas TOML, bitácora, cliente del gateway. | aplicación, dominio |
| `sandbox-server` *(iteración 4+)* | Servidor MCP (Streamable HTTP) y raíz de composición. Binario `agent-sandbox`. | todos |

Reglas de construcción:
- Tipos validados en el borde (`TenantId::parse`, `GuestPath::parse`…): dentro del dominio un
  valor inválido no es representable.
- Lo que solo la política puede conceder (`Authorization`, `Grant`) no tiene constructor público.
- `unsafe_code = "forbid"` en todo el workspace; clippy `pedantic` con `-D warnings`.

## Consecuencias

- Un `use wasmtime` en el dominio no compila: la frontera no depende de disciplina.
- La política se prueba con tests unitarios deterministas en milisegundos; los casos de uso,
  con dobles (`crates/sandbox-application/tests/support`).
- Cambiar de motor (p. ej. a otro runtime Wasm) es un adaptador nuevo detrás de `WasmEngine`.
- Costo: más tipos de traducción entre capas. Se acepta: es donde se esconden los bugs de
  seguridad y conviene que sean explícitos.
