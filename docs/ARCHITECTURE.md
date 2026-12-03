# Arquitectura

## Vista general

```
agente ──MCP──▶ MCP Gateway ──MCP (Streamable HTTP)──▶ agent-sandbox ──▶ Wasmtime (módulo aislado)
                (OAuth, permisos,                      │                     │ capacidades concedidas:
                 auditoría, cuotas)                    │                     │ volúmenes, env, reloj,
                       ▲                               │                     │ aleatoriedad, herramientas
                       └──── herramientas MCP ◀────────┴─────────────────────┘ (vuelven por el gateway)
                             client_credentials del tenant · X-Request-Id <ejecución>.t<n>   (ADR 0009)
```

El sandbox es un **upstream** más del MCP Gateway (ADR 0008): recibe la identidad del usuario en
`_meta["io.mcp-gateway/identity"]` y una credencial de servicio (guardada en Vault del lado del
gateway) en `Authorization`. No se publica al host: solo el gateway lo alcanza. Cada evento de su
bitácora lleva el `requestId` del gateway como `correlation_id`.

| Capa | Decide | Rechazo típico |
|---|---|---|
| Gateway | quién puede llamar qué herramienta (OAuth, rol `sandbox-user`, aprobación, cuotas) | `[forbidden]` |
| Sandbox | qué puede hacer esa llamada (capacidades y límites del tenant) | `policy_denied` |
| Wasmtime | lo que el módulo hace de verdad (memoria, combustible, tiempo, disco, sin red) | `termination` |
| Sandbox → gateway | cada herramienta que pide el módulo (concesión, presupuesto) y luego el rol del cliente de servicio | `denied` / `tool_error` al invitado |

## Capas (ADR 0001)

```
crates/
├── sandbox-domain/         puro: reglas de seguridad
│   ├── identity.rs         TenantId, Subject, Principal
│   ├── module.rs           ModuleDigest (sha256, direccionamiento por contenido)
│   ├── capability.rs       GuestPath, RelativePath, VolumeName, Access, EnvName/EnvValue, ToolName, Grant
│   ├── limits.rs           ResourceLimits, LimitPolicy (defaults ≤ ceiling ≤ ABSOLUTE_MAX)
│   ├── policy.rs           SandboxPolicy::authorize → Authorization | Vec<PolicyViolation>
│   ├── execution.rs        ExecutionRequest (programa, args, stdin, archivos de entrada), ExecutionId
│   ├── program.rs          Program = Module | Script {runtime, source}; RuntimeName; /runtime reservada
│   ├── files.rs            FileSet (Debug sin contenido)
│   └── outcome.rs          Termination (incl. Cancelled), Trap, BoundedBuffer, Artifacts, ResourceUsage
├── sandbox-application/    casos de uso + puertos
│   ├── ports.rs            WasmEngine, ModuleRepository, PolicyRepository, ExecutionJournal, IdGenerator, ToolGateway,
│   │                       AdmissionControl, RuntimeCatalog, TaskSpawner
│   ├── tools.rs            ToolSession: presupuesto → forma → concesión → ToolRequested → gateway → ToolCompleted
│   ├── upload_module.rs    tamaño → validación del binario → almacén → auditoría
│   ├── run_in_sandbox.rs   prepare: política → módulo o intérprete del runtime → admisión (o Throttled) → Started
│   │                       PreparedRun::execute: motor (con ToolSession y RunControl) → Finished
│   ├── background.rs       BackgroundRuns: start (prepare + execute en segundo plano) · status · cancel (ADR 0013)
│   ├── control.rs          RunControl: salida en vivo (LiveOutput) + señal de cancelación
│   └── describe_policy.rs  qué puede pedir el tenant
├── sandbox-infrastructure/ adaptadores
│   ├── config.rs           TOML validado (deny_unknown_fields) → SandboxConfig + StaticPolicies (ADR 0007)
│   ├── adapters/           FsModuleRepository (sha256, atómico), JsonlJournal (sin contenido), UuidIds,
│   │                       McpGatewayTools (client_credentials por tenant, tools/call, ADR 0009),
│   │                       SemaphoreAdmission (cupo por tenant + global, espera acotada, ADR 0010),
│   │                       InstalledRuntimes (intérpretes verificados por sha256, ADR 0011),
│   │                       TokioSpawner (ejecuciones en segundo plano, ADR 0013)
│   ├── telemetry.rs        tracing + OTLP, Prometheus, MeteredJournal (métricas derivadas de la bitácora)
│   └── wasm/               WasmtimeEngine (implementa WasmEngine, ADR 0005)
        ├── engine.rs       compilar (lista blanca + instrumentación), Store por ejecución, clasificación, pool
        ├── cache.rs        LRU de módulos compilados por digest (ADR 0010)
        ├── instrument.rs   reescritura del módulo: shims alrededor de escrituras WASI (ADR 0006)
        ├── disk_quota.rs   agent_sandbox::{admit_write, verify_disk, fd_replaced}: cuota antes de escribir
        ├── tools.rs        ABI del invitado agent_sandbox_tools::{call, read_result} → ToolSession
        ├── filesystem.rs   volúmenes del tenant, espacio de trabajo efímero, medición, artefactos,
        │                   script y archivos del runtime de solo lectura bajo /runtime
        ├── state.rs        GuestState: WASI + limitador + disco + sesión de herramientas de UNA ejecución
        ├── limiter.rs      ResourceLimiter: memoria (interrumpe), tablas, una instancia
        ├── output.rs       stdout/stderr acotados que nunca fallan, sobre el LiveOutput del RunControl
        ├── clock.rs        reloj virtual determinista
        └── ticker.rs       hilo de épocas (base del límite de tiempo real)
└── sandbox-server/         adaptador de entrada MCP + raíz de composición (ADR 0007)
    ├── lib.rs              services() y router(): /mcp (rmcp Streamable HTTP, sin sesión) + /healthz
    ├── auth.rs             credencial de servicio (SHA-256, tiempo constante)
    ├── mcp/mod.rs          herramientas describe_policy · upload_module · run · start_run · get_run · cancel_run
    ├── mcp/identity.rs     Principal desde _meta["io.mcp-gateway/identity"]
    ├── mcp/dto.rs          contrato del agente ↔ dominio (validación acumulada)
    ├── mcp/errors.rs       isError con códigos estables
    └── main.rs             CLI: serve (+ /metrics; SIGTERM cancela lo de segundo plano y espera su Finished) · check-config ·
                            token generate|hash · healthcheck · self-check
```

## Una llamada MCP

```
POST /mcp  Authorization: Bearer <credencial del gateway>
  ▶ auth: sha256(credencial) ∈ config, si no 401        (la identidad solo es creíble con la credencial)
  ▶ rmcp: JSON-RPC tools/call (sin sesión)
  ▶ identity: _meta["io.mcp-gateway/identity"] → Principal  (si falta: identity_required)
  ▶ dto: RunInput → ExecutionRequest                       (si algo es inválido: invalid_input con todos los errores)
  ▶ RunInSandbox (abajo)                                   (fallo de negocio: isError + código estable)
  ▶ RunOutput: termination, stdout/stderr (utf8|base64), artefactos, consumo, límites efectivos
```

En segundo plano (ADR 0013) el camino es el mismo hasta `Started`; después cambia:

```
start_run  ▶ RunInSandbox::prepare (política, cupo, Started) ▶ TaskSpawner(execute) ▶ {execution_id, límites}
get_run    ▶ registro (solo el dueño) ▶ corriendo: stdout/stderr desde *_offset (espera ≤ 20 s si no hay nada nuevo)
                                       terminada: result = RunOutput
cancel_run ▶ registro (solo el dueño) ▶ CancelRequested (bitácora) ▶ RunControl::cancel ▶ … Finished(Cancelled)
```

## Una ejecución dentro del motor

```
WasmtimeEngine::execute(Job)
  1. (volúmenes sin raíz configurada → CapabilityUnavailable)
  2. digest recalculado = digest del trabajo · caché por digest; si falla: analizar · importaciones ⊆
     WASI p1 + agent_sandbox_tools · instrumentar escrituras · compilar (spawn_blocking) · exporta _start
  3. sistema de archivos (spawn_blocking): espacio de trabajo con archivos de entrada (fd 3),
     volúmenes del tenant <raíz>/tenant-<hex> en el orden pedido; si es un script, su directorio
     y los assets del runtime (solo lectura, bajo /runtime); línea base de disco
  4. WasiCtx: args, stdin, stdout/stderr acotados, solo env concedido, preaperturas concedidas,
     reloj virtual y azar con semilla salvo capacidad; sin red
  5. Store nuevo (ranura del pool si está activo): limitador de memoria, combustible, presupuesto de
     disco, sesión de herramientas, deadline
  6. select! { invitado · deadline (esperas en el host) · vigilancia de disco (entradas) · cancelación }
       └ invitado: instantiate_async + _start.call_async
           ← épocas: cede cada tick, Interrupt al deadline o al cancelar (RunControl)
           ← stdout/stderr → LiveOutput del RunControl (visible en get_run mientras corre)
           ← shims: admit_write antes de cada escritura a archivo, verify_disk tras agrandar
           ← agent_sandbox_tools::call → ToolSession → gateway (la espera cuenta en el tiempo real)
  7. clasificar: I32Exit → Exited · memoria → Memory · DiskQuotaExceeded → Disk ·
     OutOfFuel → Fuel · Interrupt/timeout → WallTime (Cancelled si se pidió cancelar) · trap → Trapped
  8. medición final, artefactos (nuevos/modificados, dentro del límite de salida), borrar espacio de trabajo
```

## Invariantes de seguridad

| Invariante | Dónde se garantiza |
|---|---|
| No se ejecuta sin pasar por la política | `Authorization`/`Grant` sin constructor público fuera del dominio |
| Lo no pedido no se concede | `Grant::from_authorized` copia solo lo pedido |
| Sin red | No existe capacidad de red en el dominio (ADR 0003) |
| Rutas de invitado normalizadas, sin `..` | `GuestPath::parse`, `RelativePath::parse` |
| Ninguna ruta sale de un directorio preabierto (ni con `..` ni con enlaces) | `cap-std` en `wasmtime-wasi` + tests con control positivo |
| Disco de un tenant aislado del de otro (también sin distinguir mayúsculas) | `<raíz>/tenant-<hex del id>` |
| La cuota de disco se aplica antes de escribir | Instrumentación + `admit_write` (ADR 0006) |
| Particionado por tenant | Todos los puertos de datos reciben `TenantId` |
| Ninguna ejecución sin auditoría de inicio | Orden en `RunInSandbox::run` + test |
| Valores de env, args y stdin fuera de logs | `Debug` manual en `EnvValue` y `ExecutionRequest` |
| Nada se ejecuta sin credencial de servicio e identidad | `auth.rs` + `identity.rs` (ADR 0007) |
| La bitácora no guarda contenido | `JsonlJournal` + test con secretos |
| Un error de tipeo en la configuración no cambia permisos | `deny_unknown_fields` + test |
| Una herramienta sale solo si la política la permite **y** el run la pidió | `ToolSession` + `Grant` + tests |
| Ninguna llamada a herramienta sin auditoría previa | `ToolRequested` antes del gateway + test |
| Un módulo no puede sondear herramientas en bucle | Todo intento cuenta contra `limits.tool_calls` |
| Un intérprete instalado es exactamente el fijado | sha256 en la config, verificado al arrancar y en `check-config` |
| Nada del agente se monta sobre `/runtime`; el script y la biblioteca son de solo lectura | `ReservedPath` en la política + preaperturas `ReadOnly` + test |
| El agente no redirige al intérprete a otra biblioteca | El `env` del runtime prevalece sobre el del agente + test |
| El código de un script no queda en la bitácora | Solo runtime, tamaño y SHA-256 + test |
| La caché nunca ejecuta otro código que el de los bytes del trabajo | Digest recalculado en cada ejecución + test |
| Un tenant no acapara el host | `SemaphoreAdmission`: cupo por tenant antes que el global |
| Una petición inválida no ocupa cupo | Admisión después de la política y del módulo + test |
| El pool nunca es quien rechaza | Config: `max_concurrent ≤ max_instances`, techos de memoria ≤ ranura |
| Métricas y auditoría cuentan lo mismo | `MeteredJournal` cuenta solo eventos registrados |
| El invitado no puede inflar la cardinalidad de métricas | Herramientas negadas se etiquetan `-` |
| El secreto del cliente de servicio no llega al invitado ni a la bitácora | Vive en el adaptador (`Secret`, `Debug` oculto); el invitado solo ve resultados |
| La política nunca concede de más, nunca deniega sin motivo y reporta todo, para **cualquier** entrada | `sandbox_domain::invariants` + proptest (cada `cargo test`) + cargo-fuzz (`fuzz/`, CI) |
| JSON arbitrario en `run` no provoca pánico ni salta la política | `tests/run_input_properties.rs` |
| Si algo escapara del motor, el proceso no tiene shell, capacidades ni syscalls de más | Imagen distroless, `cap_drop: ALL`, `no-new-privileges`, raíz de solo lectura, seccomp medido (ADR 0012) |
| Ese confinamiento está aplicado de verdad, no solo declarado | `agent-sandbox self-check` en el proceso real + `scripts/check-container.sh` en el CI |
| Ninguna dependencia con aviso de seguridad, licencia no permitida ni origen fuera de crates.io | `deny.toml` + job `supply-chain` |
| Una ejecución en segundo plano pasa por lo mismo que `run` (política, cupo, `Started`/`Finished`) | `BackgroundRuns::start` usa `RunInSandbox::prepare` + tests (ADR 0013) |
| Una ejecución en segundo plano ocupa su cupo hasta que termina | El `AdmissionPermit` viaja en `PreparedRun` + test |
| Solo el dueño ve, sigue o cancela su ejecución | Registro por principal (tenant + sujeto); otro recibe `run_not_found` + tests |
| Ninguna cancelación sin auditoría previa | `CancelRequested` antes de la señal + test |
| Ninguna ejecución queda "corriendo" para siempre | Apagado: `cancel_all` + espera acotada; guardia `Completion` si la tarea muere |

## Decisiones

- [ADR 0001](adr/0001-arquitectura-hexagonal-en-workspace.md) — Hexagonal con fronteras por crates.
- [ADR 0002](adr/0002-webassembly-con-wasmtime-como-frontera.md) — WebAssembly + Wasmtime como frontera de aislamiento.
- [ADR 0003](adr/0003-capacidades-explicitas-deny-by-default.md) — Capacidades explícitas, deny-by-default, sin red.
- [ADR 0004](adr/0004-limites-de-recursos.md) — Memoria, combustible, épocas y salida.
- [ADR 0005](adr/0005-motor-wasmtime-wasi-p1-async.md) — WASI preview 1, ejecución async, un `Store` por ejecución.
- [ADR 0006](adr/0006-volumenes-espacio-de-trabajo-y-cuota-de-disco.md) — Volúmenes, espacio de trabajo efímero y cuota de disco instrumentada.
- [ADR 0007](adr/0007-servidor-mcp-y-confianza-con-el-gateway.md) — Servidor MCP sin sesión, confianza delegada en el gateway, configuración y bitácora.
- [ADR 0008](adr/0008-integracion-con-el-mcp-gateway.md) — Integración con el gateway: topología, secretos en Vault, riesgo, auditoría cruzada.
- [ADR 0009](adr/0009-herramientas-desde-el-invitado.md) — Herramientas desde el invitado: ABI `agent_sandbox_tools`, `ToolSession`, cliente de servicio por tenant (sin delegación del usuario aún).
- [ADR 0010](adr/0010-rendimiento-y-operacion.md) — Caché de módulos compilados, pool de instancias, control de admisión y observabilidad (OTLP + Prometheus).
- [ADR 0011](adr/0011-runtimes-de-lenguaje.md) — Runtimes de lenguaje: intérpretes WASI del operador (Python, JavaScript), scripts del agente, `/runtime` reservada.
- [ADR 0012](adr/0012-endurecimiento.md) — Endurecimiento: imagen distroless, seccomp medido con filtros de argumentos, `self-check`, invariantes de la política con proptest y cargo-fuzz, cargo-deny, CI en el hub.
- [ADR 0013](adr/0013-ejecuciones-largas.md) — Ejecuciones largas: `start_run`/`get_run`/`cancel_run`, salida en vivo por desplazamientos, cancelación como resultado, retención acotada, apagado ordenado.
