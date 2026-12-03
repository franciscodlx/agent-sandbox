# Arquitectura

## Vista general

```
agente ──MCP──▶ MCP Gateway ──MCP (Streamable HTTP)──▶ agent-sandbox ──▶ Wasmtime (módulo aislado)
                (OAuth, permisos,                      │                     │ capacidades concedidas:
                 auditoría, cuotas)                    │                     │ volúmenes, env, reloj,
                       ▲                               │                     │ aleatoriedad, herramientas
                       └──── herramientas MCP ◀────────┴─────────────────────┘ (vuelven por el gateway)
```

El sandbox es un **upstream** más del MCP Gateway: recibe la identidad del usuario en
`_meta["io.mcp-gateway/identity"]` y una credencial de servicio en cabeceras. Las llamadas a
herramientas desde dentro del sandbox vuelven a pasar por el gateway (nunca directo).

## Capas (ADR 0001)

```
crates/
├── sandbox-domain/         puro: reglas de seguridad
│   ├── identity.rs         TenantId, Subject, Principal
│   ├── module.rs           ModuleDigest (sha256, direccionamiento por contenido)
│   ├── capability.rs       GuestPath, VolumeName, Access, EnvName/EnvValue, ToolName, Grant
│   ├── limits.rs           ResourceLimits, LimitPolicy (defaults ≤ ceiling ≤ ABSOLUTE_MAX)
│   ├── policy.rs           SandboxPolicy::authorize → Authorization | Vec<PolicyViolation>
│   ├── execution.rs        ExecutionRequest, ExecutionId
│   └── outcome.rs          Termination, Trap, BoundedBuffer, ResourceUsage
├── sandbox-application/    casos de uso + puertos
│   ├── ports.rs            WasmEngine, ModuleRepository, PolicyRepository, ExecutionJournal, IdGenerator
│   ├── upload_module.rs    tamaño → validación del binario → almacén → auditoría
│   └── run_in_sandbox.rs   política → módulo → Started → motor → Finished
└── sandbox-infrastructure/ adaptadores
    └── wasm/               WasmtimeEngine (implementa WasmEngine, ADR 0005)
        ├── engine.rs       compilar + lista blanca de importaciones, Store por ejecución, clasificación de traps
        ├── limiter.rs      ResourceLimiter: memoria (interrumpe), tablas, una instancia
        ├── output.rs       stdout/stderr acotados que nunca fallan (BoundedBuffer)
        ├── clock.rs        reloj virtual determinista
        └── ticker.rs       hilo de épocas (base del límite de tiempo real)
```

## Una ejecución dentro del motor

```
WasmtimeEngine::execute(Job)
  1. capacidades no entregables aún (volúmenes, herramientas) → CapabilityUnavailable
  2. compilar · importaciones ⊆ WASI p1 · exporta _start      → Rejected / UnsupportedImport
  3. WasiCtx: args, stdin, stdout/stderr acotados, solo env concedido,
     reloj virtual y azar con semilla salvo capacidad; sin preopens ni red
  4. Store nuevo: limitador de memoria, combustible, deadline = ahora + wall_time
  5. instantiate_async + _start.call_async   ← callback de épocas: cede cada tick, Interrupt al deadline
                                              ← timeout_at(deadline): corta esperas en el host
  6. clasificar: I32Exit → Exited · memoria → Memory · OutOfFuel → Fuel · Interrupt/timeout → WallTime · trap → Trapped
```

## Flujo de una ejecución

```
RunInSandbox::run(request)
  1. política del tenant           (sin política → NoPolicy; tenant desconocido no ejecuta)
  2. policy.authorize(request)     (violaciones → Denied auditado; el motor nunca se entera)
  3. módulo del tenant             (ajeno ≡ inexistente: ModuleNotFound, no se filtra qué existe)
  4. journal: Started              (si falla la auditoría, NO se ejecuta)
  5. engine.execute(Job)           (Job lleva la Authorization: límites + Grant)
  6. journal: Finished             (también con errores del motor)
  7. ExecutionReport               (trap y límite agotado son resultados, no errores)
```

## Invariantes de seguridad

| Invariante | Dónde se garantiza |
|---|---|
| No se ejecuta sin pasar por la política | `Authorization`/`Grant` sin constructor público fuera del dominio |
| Lo no pedido no se concede | `Grant::from_authorized` copia solo lo pedido |
| Sin red | No existe capacidad de red en el dominio (ADR 0003) |
| Rutas de invitado normalizadas, sin `..` | `GuestPath::parse` |
| Particionado por tenant | Todos los puertos de datos reciben `TenantId` |
| Ninguna ejecución sin auditoría de inicio | Orden en `RunInSandbox::run` + test |
| Valores de env, args y stdin fuera de logs | `Debug` manual en `EnvValue` y `ExecutionRequest` |

## Decisiones

- [ADR 0001](adr/0001-arquitectura-hexagonal-en-workspace.md) — Hexagonal con fronteras por crates.
- [ADR 0002](adr/0002-webassembly-con-wasmtime-como-frontera.md) — WebAssembly + Wasmtime como frontera de aislamiento.
- [ADR 0003](adr/0003-capacidades-explicitas-deny-by-default.md) — Capacidades explícitas, deny-by-default, sin red.
- [ADR 0004](adr/0004-limites-de-recursos.md) — Memoria, combustible, épocas y salida.
- [ADR 0005](adr/0005-motor-wasmtime-wasi-p1-async.md) — WASI preview 1, ejecución async, un `Store` por ejecución.
