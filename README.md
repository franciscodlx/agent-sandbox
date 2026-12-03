# Agent Sandbox

Ejecución aislada del código y las herramientas que generan los agentes: **WebAssembly con
Wasmtime y WASI**, **capacidades explícitas**, **límites de CPU y memoria**, y conexión al
**[MCP Gateway](../mcp-gateway)**.

`Rust` · `WebAssembly` · `WASI` · `MCP`

```
agente ─▶ MCP Gateway ─▶ agent-sandbox ─▶ [ política → autorización → Wasmtime (fuel + épocas + memoria) ] ─▶ resultado
          (OAuth, auditoría)                 deny-by-default · sin red · auditoría antes y después
```

## Qué resuelve

| Riesgo de ejecutar código de un agente | Cómo |
|---|---|
| Lee secretos o archivos del host | Sin autoridad ambiental: solo volúmenes con nombre concedidos, `ro`/`rw` (ADR 0003). |
| Exfiltra datos por red | No existe capacidad de red; la salida es solo vía herramientas del MCP Gateway, que autoriza y audita. |
| Bucle infinito | Combustible (determinista) + épocas (tiempo real) (ADR 0004). |
| Agota la memoria | Limitador de memoria por ejecución. |
| Inunda la salida | Búferes acotados con marca `truncated`. |
| Un tenant usa módulos de otro | Almacén direccionado por contenido y particionado por tenant. |
| "¿Quién ejecutó qué, con qué permisos?" | Bitácora: subida, rechazo, inicio (con autorización completa) y fin. |

## Estado y roadmap

Se construye por iteraciones; cada una deja `scripts/check.sh` en verde.

| # | Iteración | Estado |
|---|---|---|
| 1 | Fundamentos: workspace hexagonal, dominio (capacidades, límites, política), casos de uso con puertos, ADRs 0001–0004 | ✅ |
| 2 | Motor Wasmtime: ejecución WASI p1, combustible, épocas, limitador de memoria, captura de stdout/stderr | ⏳ |
| 3 | Capacidades WASI: volúmenes con directorios preabiertos, env, reloj/aleatoriedad deterministas | |
| 4 | Servidor MCP (Streamable HTTP, `:7700`): herramientas `sandbox.upload_module`, `sandbox.run` | |
| 5 | Integración con MCP Gateway: identidad en `_meta`, credencial de servicio, registro como upstream, demo E2E | |
| 6 | Herramientas desde el invitado: llamadas a herramientas MCP vía gateway con capacidad explícita | |
| 7 | Rendimiento y operación: caché de módulos compilados, pooling allocator, control de admisión, OpenTelemetry + Prometheus | |
| 8 | Runtimes de lenguaje: JavaScript/Python compilados a Wasm para código generado por agentes | |
| 9 | Endurecimiento: contenedor sin privilegios, seccomp, fuzzing de la política, CI | |

## Desarrollo

No hace falta Rust en el host: `scripts/cargo.sh` corre cargo en Docker.

```bash
scripts/check.sh                           # fmt + clippy pedantic (-D warnings) + tests
scripts/cargo.sh test -p sandbox-domain    # solo reglas de dominio
```

## Documentación

- [Arquitectura](docs/ARCHITECTURE.md) — capas, flujo de ejecución, invariantes de seguridad.
- [ADRs](docs/adr/) — decisiones y alternativas descartadas.
