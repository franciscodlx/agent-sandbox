# CLAUDE.md — Agent Sandbox

Sandbox de agentes en Rust (edición 2024, toolchain 1.100 fijado): ejecuta código y herramientas
generadas por agentes como módulos WebAssembly en Wasmtime/WASI, con capacidades explícitas,
límites de CPU/memoria y conexión al MCP Gateway (`../mcp-gateway`). Docs: `README.md`,
`docs/ARCHITECTURE.md`, `docs/adr/`.

## Comandos

- Sin Rust en el host: `scripts/cargo.sh <args>` (cargo en Docker, imagen `docker/dev.Dockerfile`). Con Rust local usa cargo directo.
- Verde antes de terminar: `scripts/check.sh` (fmt --check + clippy `-D warnings` + tests).
- Invitados de ejemplo (Rust → `wasm32-wasip1`, fuera del workspace): `scripts/build-guests.sh`; recorridos: `scripts/demo-engine.sh`, `scripts/demo-volumes.sh` (datos en `.demo/`, ignorado); un módulo suelto: `scripts/cargo.sh run -q -p sandbox-infrastructure --example run -- <.wasm|.wat> [--fuel N --memory-mib N --wall-ms N --env K=V --clock --random --stdin T] [-- args]`.
- Servidor: `docker compose up -d --build` (host `127.0.0.1:7780` → contenedor 7700, config `config/sandbox.docker.toml`; también `/metrics` :7781, Jaeger :7786, Prometheus :7790) + `scripts/demo-mcp.sh` + `scripts/demo-ops.sh`. Reglas de Prometheus: `scripts/check-ops.sh`. Rendimiento: `--example bench` (ver README). Sin compose: `DOCKER_ARGS="-p 127.0.0.1:7780:7780" scripts/cargo.sh run -q -p sandbox-server -- serve --config config/sandbox.example.toml --listen 0.0.0.0:7780` (datos en `.data/`, ignorado).
- Con el gateway (ADR 0008, 0009): `integration/gateway/up.sh` (idempotente; necesita `../mcp-gateway` con sus llaves; usa el cliente de servicio demo `svc-reporting-bot` leyendo su secreto del seed del gateway), `demo.sh` (incluye `invoice_audit.wasm` llamando `finance.*`), `down.sh`. No modificar el repo del gateway desde aquí: se integra por su API de admin y su compose se incluye tal cual. Los tenants son los ids internos del gateway (`tnt_acme`).
- Runtimes (ADR 0011): `scripts/fetch-runtimes.sh` (descarga y verifica contra `runtimes/runtimes.lock`; los binarios no se versionan) + `scripts/demo-runtimes.sh`. Actualizar un intérprete = cambiar el lock **y** el `sha256` del `.wasm` en cada config.
- Endurecimiento (ADR 0012): `scripts/check-container.sh` (imagen healthy + `self-check` + demo bajo seccomp), `scripts/seccomp-trace.sh` (remide syscalls con strace; para el compose antes), `scripts/fuzz.sh [authorize|paths|all] [s]` (nightly en Docker; fallos en `fuzz/artifacts/`), `scripts/deny.sh` (cargo-deny con `deny.toml`). CI: `rust-ci.yml` del hub `~/Dev/ci/github-franciscodlx` + stub `callers/agent-sandbox` (no editar CI en este repo).
- Ejecuciones largas (ADR 0013): `scripts/demo-background.sh` (con el compose arriba). Invitado de ejemplo `progress.wasm` (`[pasos] [ms]`).
- `agent-sandbox check-config --config <ruta>` (también verifica el sha256 de cada runtime) · `agent-sandbox token generate` · `token hash` (stdin). Credencial de desarrollo: comentada en `config/sandbox.example.toml`; nunca una real en git.
- Puertos: 7780 en el host (7700 lo ocupa `~/Dev/muse/muse-council`); 7700 dentro del contenedor; 7781 métricas, 7786 Jaeger, 7790 Prometheus. Detrás del gateway el sandbox no se publica.

## Reglas

- Capas: `sandbox-domain` (puro: sin IO, sin async, sin Wasmtime) → `sandbox-application` (casos de uso + puertos) → `sandbox-infrastructure` / `sandbox-server`. No agregues dependencias de IO al dominio.
- Deny-by-default: una capacidad nueva entra como campo de `CapabilityRequest`, permiso en `SandboxPolicy`, violación en `PolicyViolation`, fila en la tabla del ADR 0003 y test de "denegada por defecto".
- `Authorization` y `Grant` solo los construye `SandboxPolicy::authorize`. No añadas constructores públicos.
- Nunca recortar en silencio: pedir de más es `PolicyViolation`, y se reportan todas.
- No existe capacidad de red; la salida al exterior es solo vía herramientas del MCP Gateway.
- Agotar un límite o un trap es `ExecutionOutcome`, no `Err`. `EngineError` es solo para fallos del sistema.
- Todo puerto de datos recibe `TenantId`; un recurso de otro tenant responde igual que uno inexistente.
- Sin auditoría de inicio no hay ejecución (`JournalEntry::Started` antes del motor).
- Valores de env, args, stdin y salidas no van a logs ni trazas (`Debug` manual).
- Un puerto nuevo o cambio de puerto: actualizar los dobles de `crates/sandbox-application/tests/support`.
- Motor (ADR 0005): un `Store` por ejecución; nada de `inherit_*` en `WasiCtxBuilder`; sin capacidad = reloj virtual y azar con semilla. Una capacidad concedida que el motor no sabe entregar es `CapabilityUnavailable`, nunca se ignora.
- Archivos (ADR 0006): el agente nombra volúmenes, el operador mapea raíces; directorio de tenant `tenant-<hex>`. Rutas del host nunca vienen de la petición. Toda función WASI nueva que pueda hacer crecer archivos o reasignar descriptores debe entrar en `TARGETS` de `instrument.rs` con su test.
- Las importaciones de `agent_sandbox::*` solo las añade la instrumentación; la lista blanca que valida módulos es WASI + `agent_sandbox_tools::{call, read_result}` (ABI de herramientas, ADR 0009). Los códigos de `ToolStatus` son contrato con los invitados: no renumerar.
- Herramientas (ADR 0009): el motor no decide nada; toda llamada pasa por `ToolSession` (presupuesto → forma → concesión → `ToolRequested` → gateway → `ToolCompleted`). Sin auditoría previa la llamada no sale. `tools/call` no se reintenta salvo un 401. Secretos de clientes de servicio solo por `client_secret_env`, nunca en TOML ni en logs (`Secret`).
- Tests del motor con módulos WAT en `crates/sandbox-infrastructure/tests` (el crate `wat` solo es dev-dependency: producción acepta solo binarios).
- Versión de Wasmtime fijada exacta; actualizarla es un cambio propio que revisa sus avisos de seguridad.
- Cada decisión de arquitectura nueva: ADR en `docs/adr/` (plantilla `0000-plantilla.md`) y enlace en `docs/ARCHITECTURE.md`.
- MCP (ADR 0007): fallos de negocio = `isError` con código estable de `mcp/errors.rs` (añadir código nuevo ahí y en el ADR); errores internos sin detalle al agente. Entradas y config con `deny_unknown_fields`. La identidad solo de `_meta` y solo tras `auth.rs`.
- Tests del servidor con `tower::oneshot` sobre `router()` (sin red); flujo real con `scripts/demo-mcp.sh`.
- La correlación (`requestId` del gateway → `correlation_id`) debe llegar a todo evento nuevo de `JournalEntry`.
- Rendimiento y operación (ADR 0010): la caché de módulos se indexa con el digest **recalculado** de los bytes (nunca el declarado). La admisión va después de política y módulo, y el permiso vive hasta que termina el motor. Con `[engine.pooling]`, mantener `admission.max_concurrent ≤ max_instances` y techos de memoria ≤ ranura (lo valida la config). Métricas de negocio solo desde `MeteredJournal` (un evento nuevo de `JournalEntry` decide allí qué cuenta); etiquetas de baja cardinalidad, nunca ids ni contenido; nombres de herramienta no concedidos como `-`. Alerta nueva → `ops/prometheus/rules.yml` + `scripts/check-ops.sh`.
- Runtimes (ADR 0011): todo lo de un runtime vive bajo `/runtime` (reservada en la política, validada en la config) y es de solo lectura; su `env` prevalece sobre el del agente; el código de un script nunca va a la bitácora (solo runtime, tamaño y SHA-256). Los intérpretes se fijan en la caché con `WasmEngine::preload`. Tests con intérprete de juguete en WAT (`tests/language_runtimes.rs`); los reales, con `demo-runtimes.sh`.
- Endurecimiento (ADR 0012): la imagen final es distroless sin shell; nada de `exec sh` en scripts (lee archivos con `docker compose cp … -`). Una syscall nueva solo entra a `ops/seccomp/agent-sandbox.json` medida con `seccomp-trace.sh` o con su motivo en el `comment` del grupo; nunca volver al perfil por defecto. Tras subir Wasmtime/Tokio/reqwest/imagen base: `docker compose build && scripts/seccomp-trace.sh`. Una regla nueva de la política se refleja en `sandbox_domain::invariants` (`justified`, `check_granted`, `check_reported`) y en el generador si añade una dimensión; un fallo de fuzzing se convierte en test de ejemplo antes de corregirlo. Licencia o fuente nueva: decisión explícita en `deny.toml`.
- Ejecuciones largas (ADR 0013): `start_run` reutiliza `RunInSandbox::prepare` (nada de un camino paralelo que se salte política, cupo o `Started`); el `AdmissionPermit` viaja en `PreparedRun` hasta que termina el motor. Lo que comunica a quien sigue la ejecución con el motor pasa por `RunControl` (salida en vivo y cancelación), nunca por estado del motor. Cancelar es `Termination::Cancelled`, no un error, y se audita `CancelRequested` antes de dar la señal. Una ejecución es de su principal (tenant **y** sujeto): para cualquier otro, `run_not_found`. Toda espera nueva del motor (fuera del invitado) debe cortarse con la cancelación (`select!`). La espera de `get_run` queda por debajo de `MAX_WAIT` (20 s) por los timeouts del gateway.
- Prosa y comentarios en español; identificadores en inglés.
