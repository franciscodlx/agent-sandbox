# ADR 0010 — Rendimiento y operación: caché de módulos, pool de instancias, admisión y observabilidad

**Estado:** aceptado · **Fecha:** 2026-12-03

## Contexto

Hasta la iteración 6 cada `run` analizaba, instrumentaba y compilaba el módulo con Cranelift.
Medido con `examples/bench.rs` (fib.wasm de 62 KiB, 4 a la vez, release): **24 ms de p50** por
ejecución, casi todo compilación, unas 160 ejecuciones/s. Para un agente que itera (escribe,
ejecuta, corrige) eso domina la latencia.

Además, nada limitaba cuántas ejecuciones corrían a la vez: un tenant podía ocupar todos los
núcleos y la memoria del host, y la sobrecarga solo se notaba como latencia creciente para todos.
Tampoco había métricas ni trazas para ver qué pasaba.

## Opciones consideradas

| Opción | A favor | En contra |
|---|---|---|
| **Caché en memoria por digest (LRU)** | El digest SHA-256 ya identifica el contenido; un `Module` es inmutable y compartible | Memoria del proceso; se pierde al reiniciar |
| Caché en disco (`Module::serialize`) | Sobrevive reinicios | Deserializar código nativo exige confiar en el archivo (`unsafe`, prohibido en el workspace) |
| **Pool de instancias de Wasmtime** | Instanciar sin `mmap`/`munmap` por ejecución; memoria acotada por ranura | Reserva memoria virtual por ranura; obliga a fijar máximos |
| Instanciar bajo demanda (lo de antes) | Sin configuración | Más lento y sin techo de instancias |
| **Admisión con semáforos (tenant + global) y espera acotada** | Simple, justa por tenant, rechazo explícito y reintentable | Por proceso: varias réplicas necesitan un balanceador que reparta |
| Cola sin límite | Nunca rechaza | Convierte la sobrecarga en latencia para todos |
| **Métricas derivadas de la bitácora** | Auditoría y métricas no pueden divergir; sin puertos nuevos | Las métricas que no son eventos auditados (caché, ejecuciones en curso) se emiten aparte |
| Puerto de métricas en la aplicación | Explícito | Duplica en otro lugar cada evento que ya se audita |

## Decisión

1. **Caché de módulos compilados** (`wasm/cache.rs`): LRU por número de entradas
   (`engine.module_cache_entries`, por defecto 64; 0 la desactiva) con clave el digest.
   - El motor **recalcula** el digest de los bytes de cada trabajo y falla (`Internal`) si no
     coincide con el declarado: la caché nunca ejecuta código de otro módulo por un almacén
     corrupto o un llamador equivocado.
   - `validate` (la subida) deja el módulo en caché: subir y ejecutar compila una sola vez.
   - Al fallar la caché se compila en `spawn_blocking`, fuera del runtime async.
   - La caché se comparte entre tenants: un acierto solo es posible teniendo los mismos bytes.
2. **Pool de instancias** opcional (`[engine.pooling] max_instances, max_memory_mib`): ranuras
   para una memoria y una tabla por módulo, pilas async incluidas. La configuración valida
   `admission.max_concurrent ≤ max_instances` y que el techo de memoria de cada tenant quepa en
   una ranura. Así el pool nunca es el que rechaza: el límite efectivo es la admisión, con su
   error explícito. El `ResourceLimiter` sigue aplicando el límite de cada ejecución dentro de la
   ranura.
3. **Control de admisión** (`AdmissionControl`, puerto de aplicación; `SemaphoreAdmission` en
   infraestructura):
   - Primero el cupo del tenant (`max_concurrent` del tenant o
     `admission.max_concurrent_per_tenant`), luego el global (`admission.max_concurrent`).
   - Espera hasta `queue_timeout_ms`; después, `RunError::Overloaded` → código MCP `overloaded`
     (reintentable) y evento `Throttled` en la bitácora.
   - Va **después** de la política y de cargar el módulo: una petición inválida no ocupa cupo.
     El cupo se mantiene hasta que el motor termina.
4. **Observabilidad** (`telemetry.rs`), con las mismas bibliotecas que `ai/llm-router`:
   - Logs `tracing` (JSON con `LOG_FORMAT=json`).
   - Trazas OpenTelemetry por OTLP/HTTP si hay `OTEL_EXPORTER_OTLP_ENDPOINT`: spans `sandbox.run`
     (tenant, `correlation_id`, `execution_id`) → `wasm.execute` (`cache_hit`, terminación) →
     `gateway.tools_call` (herramienta, resultado), que propaga `traceparent` (W3C) al gateway.
   - Métricas Prometheus en un puerto aparte (`server.metrics_listen`), sin la credencial del
     `/mcp` y sin publicarse junto a él:
     - De negocio, derivadas de la bitácora (`MeteredJournal`):
       `sandbox_executions_total{tenant,termination}`, `sandbox_execution_duration_seconds`,
       `sandbox_fuel_consumed_total`, `sandbox_policy_denials_total`,
       `sandbox_admission_rejections_total{tenant,scope}`,
       `sandbox_tool_calls_total{tenant,tool,status}`, `sandbox_tool_call_duration_seconds`,
       `sandbox_modules_stored_total`. Una métrica se cuenta **solo si el evento quedó
       registrado**.
     - De operación: `sandbox_module_cache_total{result}`, `sandbox_module_cache_entries`,
       `sandbox_module_cache_evictions_total`, `sandbox_compile_duration_seconds`,
       `sandbox_executions_in_flight{tenant}`.
     - Etiquetas acotadas: tenants de la configuración, terminaciones de un conjunto cerrado,
       herramientas concedidas (⊆ política). Un nombre de herramienta inventado por el invitado
       se cuenta como `tool="-"`, para que no pueda inflar la cardinalidad.
   - Reglas de grabación y alertas en `ops/prometheus/rules.yml`, validadas con `promtool`
     (`scripts/check-ops.sh`): sobrecarga, errores del motor, gateway no disponible y baja tasa
     de aciertos de caché.

## Consecuencias

- Medido con `examples/bench.rs` en el mismo equipo y la misma carga:

  | Motor | p50 | p95 | ejecuciones/s |
  |---|---:|---:|---:|
  | Sin caché | 24.3 ms | 26.1 ms | 160 |
  | Caché | 0.20 ms | 0.26 ms | 4 684 |
  | Caché + pool | 0.15 ms | 0.19 ms | 5 113 |

  El p99 de las dos últimas filas (~24 ms) es la primera compilación.
- La sobrecarga es un resultado explícito (`overloaded` con el límite alcanzado) en lugar de
  latencia; el agente puede reintentar.
- Con pool, el proceso reserva memoria **virtual** (`max_instances` ranuras de hasta
  `max_memory_mib` más guardas). Es barato en 64 bits, pero cuenta para `ulimit -v` y para los
  límites de algunos orquestadores.
- Dos fallos de caché simultáneos del mismo módulo compilan dos veces (no hay *single-flight*).
  Es aceptable: es raro y el resultado es idéntico.
- La admisión es por proceso. Con varias réplicas, los límites por tenant se multiplican por el
  número de réplicas; un límite global distribuido (Redis, como el *rate limit* del gateway)
  queda para cuando haga falta.
- El sandbox acepta `traceparent` en las llamadas que hace al gateway, pero el gateway todavía no
  emite trazas: hoy la traza empieza en el sandbox.
