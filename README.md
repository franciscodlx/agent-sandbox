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
| Lee secretos o archivos del host | Sin autoridad ambiental: solo volúmenes con nombre concedidos, `ro`/`rw`, por tenant; ni `..` ni enlaces salen de ellos (ADR 0003, 0006). |
| Llena el disco | Cuota exacta: las escrituras se contabilizan **antes** de ocurrir (módulo instrumentado, ADR 0006). |
| Deja basura entre ejecuciones | Espacio de trabajo efímero: entra con archivos de entrada, sale como artefactos, se borra. |
| Exfiltra datos por red | No existe capacidad de red; la salida es solo vía herramientas del MCP Gateway, que autoriza y audita. |
| Bucle infinito | Combustible (determinista) + épocas (tiempo real) (ADR 0004). |
| Agota la memoria | Limitador de memoria por ejecución. |
| Inunda la salida | Búferes acotados con marca `truncated`. |
| Necesita un compilador para ejecutar Python/JS | Runtimes del operador: el agente envía el código; intérprete verificado por SHA-256, de solo lectura bajo `/runtime` (ADR 0011). |
| Acapara el host con ejecuciones simultáneas | Admisión con cupo por tenant y global, espera acotada y `overloaded` reintentable (ADR 0010). |
| Un tenant usa módulos de otro | Almacén direccionado por contenido y particionado por tenant. |
| Usa herramientas que no debe, o sin parar | Solo las que la política permite **y** el `run` pide; presupuesto `tool_calls` que cuenta cada intento; el gateway vuelve a autorizar (ADR 0009). |
| Un trabajo largo choca con los timeouts, no muestra avance y no se puede parar | `start_run` responde al instante; `get_run` da la salida nueva por desplazamientos (espera hasta 20 s); `cancel_run` la corta en milisegundos conservando lo hecho (ADR 0013). |
| "¿Quién ejecutó qué, con qué permisos?" | Bitácora: subida, rechazo, inicio (con autorización completa), cada herramienta pedida y su resultado, y fin. |

## Empezar

```bash
scripts/fetch-runtimes.sh        # Python 3.15.2 y QuickJS, verificados contra runtimes/runtimes.lock
docker compose up -d --build     # /mcp en 127.0.0.1:7780 · /metrics :7781 · Jaeger :7786 · Prometheus :7790
scripts/build-guests.sh          # invitados de ejemplo (Rust → wasm32-wasip1)
scripts/demo-mcp.sh              # describe_policy → upload_module → run, denegaciones, aislamiento entre tenants
scripts/demo-ops.sh              # caché de módulos, overloaded, métricas, reglas/alertas y trazas
scripts/demo-runtimes.sh         # Python y JavaScript sin subir binarios; intentos de escape; límites
scripts/demo-background.sh       # start_run → get_run con offsets y espera → cancel_run, bitácora y métricas
```

### Detrás del MCP Gateway (como se usa de verdad)

```bash
integration/gateway/up.sh        # gateway + sandbox; credencial en Vault; upstream "sandbox" y rol registrados
integration/gateway/demo.sh      # un usuario con OAuth usa sandbox.*; el módulo llama finance.* por el gateway
```

Ver [integration/gateway/README.md](integration/gateway/README.md).

## Herramientas MCP (`POST /mcp`, Streamable HTTP sin sesión)

| Herramienta | Para |
|---|---|
| `describe_policy` | Qué puede pedir tu tenant: límites por defecto y máximos, volúmenes, espacio de trabajo, env, reloj, azar, herramientas. |
| `upload_module` | `{wasm_base64}` → `{module: "sha256:…"}`. Idempotente. |
| `run` | `{module \| script: {runtime, source}, args, stdin, files, capabilities, limits}` → `termination`, stdout/stderr, `artifacts`, consumo. Agotar un límite no es error. |
| `start_run` | Lo mismo que `run`, pero responde al arrancar: `{execution_id, state: "running", limits}`. |
| `get_run` | `{execution_id, stdout_offset, stderr_offset, wait_ms}` → mientras corre, la salida nueva con `next_offset`; al terminar, `result` (= respuesta de `run`). Solo el dueño la ve. |
| `cancel_run` | `{execution_id}` → `requested` \| `already_requested` \| `already_finished`; termina con `termination.kind = "cancelled"`. |

Cada petición necesita `Authorization: Bearer <credencial de servicio>` (la del MCP Gateway) y la
identidad en `_meta["io.mcp-gateway/identity"] = {tenantId, subject}`. Los fallos llegan como
`isError` con `error.code` estable (`policy_denied`, `module_not_found`, …). Detalle en el ADR 0007.

### Herramientas desde el módulo (ADR 0009)

Con `capabilities.tools: ["finance.get_invoice"]` (y la herramienta permitida en la política),
el módulo puede llamarla importando `agent_sandbox_tools`:

```text
call(name_ptr, name_len, args_ptr, args_len, result_len_ptr) -> status   # 0 ok · 1 tool_error · 2 denied
read_result(buf_ptr, buf_len) -> bytes | -1 | -2                          # 3 budget_exhausted · 4 invalid_request · 5 unavailable
```

El resultado es el JSON MCP de la herramienta (o `{"error","message"}`). Envoltura para Rust:
`examples/guests/src/tools.rs`; ejemplo completo: `examples/guests/src/bin/invoice_audit.rs`. El
sandbox llama al gateway como cliente de servicio del tenant (`[gateway]` +
`[tenants.gateway_client]` en la configuración): **el upstream ve a ese cliente, no al usuario**
(sin *token exchange* en el gateway todavía; ver consecuencias del ADR 0009).

## Estado y roadmap

Se construye por iteraciones; cada una deja `scripts/check.sh` en verde.

| # | Iteración | Estado |
|---|---|---|
| 1 | Fundamentos: workspace hexagonal, dominio (capacidades, límites, política), casos de uso con puertos, ADRs 0001–0004 | ✅ |
| 2 | Motor Wasmtime: ejecución WASI p1 async, combustible, épocas + timeout, limitador de memoria, stdout/stderr acotados, reloj/azar deterministas, ADR 0005 | ✅ |
| 3 | Volúmenes `ro`/`rw` por tenant, espacio de trabajo efímero con archivos de entrada y artefactos, cuota de disco exacta por instrumentación del módulo, ADR 0006 | ✅ |
| 4 | Servidor MCP (rmcp, Streamable HTTP sin sesión, host `:7780`): `describe_policy`, `upload_module`, `run`; credencial de servicio + identidad en `_meta`; políticas TOML; almacén y bitácora; Docker endurecido; ADR 0007 | ✅ |
| 5 | Integración con MCP Gateway: stack conjunto (sandbox no publicado), credencial en Vault, upstream + rol por API, doble autorización, auditorías cruzadas por `requestId`, ADR 0008 | ✅ |
| 6 | Herramientas desde el invitado: ABI `agent_sandbox_tools`, `ToolSession` (concesión, presupuesto `tool_calls`, auditoría antes y después), cliente de servicio por tenant con `client_credentials`, `X-Request-Id` cruzado, ADR 0009 | ✅ |
| 7 | Rendimiento y operación: caché de módulos compilados por digest (p50 24 ms → 0.2 ms), pool de instancias, admisión por tenant + global (`overloaded`), métricas Prometheus derivadas de la bitácora, trazas OTLP con `traceparent` hacia el gateway, alertas validadas con promtool, ADR 0010 | ✅ |
| 8 | Runtimes de lenguaje: Python 3.15 y QuickJS (WASI) instalados por el operador con SHA-256 fijado; `run` con `script`; `/runtime` reservada y de solo lectura; intérpretes fijados en caché; ADR 0011 | ✅ |
| 9 | Endurecimiento: imagen distroless sin shell, seccomp medido con `strace` (filtros de `socket`/`clone`/`ioctl`), `self-check` del confinamiento real, invariantes de la política con proptest + cargo-fuzz, cargo-deny, CI en el hub, ADR 0012 | ✅ |
| 10 | Ejecuciones largas: `start_run`/`get_run`/`cancel_run`, salida en vivo por desplazamientos con espera acotada, `Termination::Cancelled` auditada, cupo retenido hasta el final, retención por tenant, apagado ordenado, ADR 0013 | ✅ |

## Desarrollo

No hace falta Rust en el host: `scripts/cargo.sh` corre cargo en Docker.

```bash
scripts/check.sh                           # fmt + clippy pedantic (-D warnings) + tests
scripts/cargo.sh test -p sandbox-domain    # solo reglas de dominio
scripts/build-guests.sh                    # compila los invitados de ejemplo (Rust → wasm32-wasip1)
scripts/demo-engine.sh                     # recorrido: límites, traps, intento de escape
scripts/demo-volumes.sh                    # volumen ro, espacio de trabajo, artefactos, cuota de disco
scripts/check-ops.sh                       # promtool: reglas y alertas de ops/prometheus
scripts/fuzz.sh                            # cargo-fuzz (nightly en Docker): authorize y paths, 60 s cada uno
scripts/deny.sh                            # cargo-deny: avisos RustSec, licencias, orígenes (deny.toml)
scripts/check-container.sh                 # imagen endurecida: healthy + self-check + recorrido MCP bajo seccomp
scripts/seccomp-trace.sh                   # remide syscalls con strace y las compara con el perfil seccomp
scripts/cargo.sh run --release -q -p sandbox-infrastructure --example bench -- \
  examples/guests/target/wasm32-wasip1/release/fib.wasm --runs 200 --concurrency 4 -- 20   # sin caché / caché / pool
scripts/cargo.sh run -q -p sandbox-server -- check-config --config config/sandbox.example.toml
scripts/cargo.sh run -q -p sandbox-server -- token generate   # credencial de servicio + hash
DOCKER_ARGS="-p 127.0.0.1:7780:7780" scripts/cargo.sh run -q -p sandbox-server -- serve \
  --config config/sandbox.example.toml --listen 0.0.0.0:7780   # servidor sin compose
```

Ejecutar un módulo propio (`.wasm` o `.wat`):

```bash
scripts/cargo.sh run -q -p sandbox-infrastructure --example run -- examples/wat/hello.wat
scripts/cargo.sh run -q -p sandbox-infrastructure --example run -- \
  examples/guests/target/wasm32-wasip1/release/hello.wasm --stdin hola --env LANG=es_MX --fuel 1000000 -- a b
```

Los invitados de ejemplo están en `examples/guests/src/bin/`: `hello`, `fib`, `spin` (bucle
infinito), `memory_bomb`, `disk_bomb`, `wordcount` (lee un volumen y deja un informe) y `sneaky`
(intenta leer archivos, entorno, red, reloj y azar del host, y escapar del espacio de trabajo).

Archivos con el ejecutor: `--workspace /work --file config.txt=./local.txt --artifacts ./salida`
y volúmenes con `--volume-root datos=./dir --volume datos:/data:ro` (el directorio real del
tenant `local` es `./dir/tenant-6c6f63616c`).

## Documentación

- [Arquitectura](docs/ARCHITECTURE.md) — capas, flujo de ejecución, invariantes de seguridad.
- [ADRs](docs/adr/) — decisiones y alternativas descartadas.
