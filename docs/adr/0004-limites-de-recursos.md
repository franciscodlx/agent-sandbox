# ADR 0004 — Límites de recursos: memoria, combustible, épocas y salida

**Estado:** aceptado · **Fecha:** 2026-12-03

## Contexto

Código de agentes puede entrar en bucles infinitos, reservar memoria sin fin o inundar la
salida. Un solo invitado no debe degradar a los demás ni al host. Wasmtime ofrece varios
mecanismos con garantías distintas.

## Opciones consideradas

| Mecanismo | Mide | Determinista | Corta bloqueos en el host |
|---|---|---|---|
| **Combustible** (`consume_fuel`) | Instrucciones Wasm ejecutadas | Sí | No |
| **Épocas** (`epoch_interruption`) | Tiempo real (un hilo incrementa la época) | No | Sí, al volver al invitado; con async, también esperas del host |
| **`ResourceLimiter`** del store | Crecimiento de memoria y tablas | Sí | n/a |
| Señales / matar el proceso | Tiempo real | No | Sí, pero mata a todos los invitados del proceso |

## Decisión

Límites obligatorios por ejecución (`ResourceLimits`), todos > 0 (el de disco se añadió en el ADR 0006):

| Límite | Mecanismo | Al agotarse |
|---|---|---|
| `memory_bytes` | `ResourceLimiter` (rechaza `memory.grow` y la instanciación que lo exceda) | `LimitExceeded { Memory }` |
| `fuel` | Combustible de Wasmtime | `LimitExceeded { Fuel }` |
| `wall_time` | Épocas + deadline | `LimitExceeded { WallTime }` |
| `output_bytes` | `BoundedBuffer` por flujo (y presupuesto de artefactos) | Se trunca y se marca `truncated`; **no** termina la ejecución |
| `disk_bytes` | Instrumentación de escrituras + medición (ADR 0006) | `LimitExceeded { Disk }`, antes de escribir el exceso |

- Se usan **combustible y épocas a la vez**: el combustible da cortes reproducibles y
  facturables; las épocas cubren lo que el combustible no ve (esperas en funciones del host).
- Política de límites por tenant con invariante `0 < defaults ≤ ceiling ≤ ABSOLUTE_MAX`
  (verificada al construir `LimitPolicy`). `ABSOLUTE_MAX`: 4 GiB de memoria (tope de wasm32),
  15 min, 16 MiB de salida, 4 GiB de disco.
- Agotar un límite es un **resultado** (`Termination::LimitExceeded`), no un error del sistema:
  el agente lo recibe como dato y puede reintentar con otro enfoque.
- El consumo medido (`ResourceUsage`) se devuelve siempre, también al fallar.

## Consecuencias

- Las ejecuciones son algo más lentas con combustible activado (instrumentación de Cranelift;
  típicamente un dígito porcentual). Se acepta a cambio de determinismo.
- El tamaño de la salida truncada no se revela al invitado (no puede sondear el límite).
- La concurrencia total (cuántas ejecuciones a la vez) es un límite de proceso, no de
  ejecución: se decide en la iteración del servidor (control de admisión).
