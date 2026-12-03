# ADR 0005 — Motor: WASI preview 1, ejecución async y un `Store` por ejecución

**Estado:** aceptado · **Fecha:** 2026-12-03

## Contexto

La iteración 2 conecta el puerto `WasmEngine` con Wasmtime 51. Hay que decidir qué interfaz
de sistema ofrecer al invitado, cómo hacer cumplir el tiempo real (también cuando el invitado
espera **dentro del host**) y cómo aislar ejecuciones entre sí dentro de un mismo proceso.

## Opciones consideradas

| Tema | Opción | A favor | En contra |
|---|---|---|---|
| Interfaz | **WASI preview 1** (módulos core) | Todos los toolchains la emiten hoy (`wasm32-wasip1` de Rust, TinyGo, Zig, Clang, intérpretes Python/JS); superficie pequeña y sin sockets. | API legada; sin component model. |
| | WASI preview 2/3 (componentes) | Interfaces tipadas (WIT), futuro de WASI. | Toolchains menos maduros; trae `wasi:sockets` y `wasi:http` que habría que bloquear. |
| Ejecución | Síncrona en `spawn_blocking` | Simple. | Las épocas **no** interrumpen esperas en el host (`poll_oneoff`): un `sleep(1h)` del invitado ocuparía un hilo una hora, sin poder cancelarse. |
| | **Async** (`instantiate_async`/`call_async`) | El invitado es un futuro: se cancela con `timeout`; con el callback de épocas cede el hilo cada tick. | Una pila de fibra por ejecución; algo más de complejidad. |

## Decisión

1. **WASI preview 1** con `wasmtime-wasi` (`p1::add_to_linker_async`). Revisar al migrar a
   componentes (iteración de runtimes de lenguaje o cuando los toolchains lo hagan estándar).
2. **Un `Store` nuevo por ejecución**: memoria, tablas, contexto WASI y contadores no se
   comparten nunca entre ejecuciones (ni del mismo tenant).
3. **Tiempo real en dos capas**, ambas con el mismo `deadline`:
   - Callback de épocas (hilo que avanza la época cada 10 ms): cede al runtime en cada tick
     (`UpdateDeadline::Yield`) y al pasar el deadline interrumpe (`UpdateDeadline::Interrupt`).
     Un invitado de CPU no acapara el hilo de tokio.
   - `tokio::time::timeout_at` sobre el futuro del invitado: cubre las esperas en el host.
   Se mide desde **después** de compilar: se limita al invitado, no al host.
4. **Solo binarios**: Wasmtime se compila sin la feature `wat` (ni gc, threads, depuración):
   menos superficie de parseo y de features expuestas.
5. **Lista blanca de importaciones**: al validar y al ejecutar, cada importación del módulo
   debe estar en el linker (`wasi_snapshot_preview1::*`). Lo demás es `UnsupportedImport`
   antes de instanciar. Se exige exportar `_start` (módulo "comando").
6. **Determinismo sin capacidades**: reloj virtual (época 2026-01-01T00:00:00Z que avanza
   1 µs por lectura, así los bucles de espera progresan) y `StdRng` con semilla fija.
7. Lo que el motor aún no sabe entregar (en su momento herramientas, hasta el ADR 0009, y
   volúmenes, hasta el ADR 0006) se **rechaza** (`CapabilityUnavailable`) en lugar de ejecutar
   sin ello.

## Consecuencias

- Agotar memoria **interrumpe** (el limitador devuelve error en vez de `-1` a `memory.grow`):
  el agente recibe siempre `LimitExceeded { Memory }` y no un `abort` ambiguo de su `malloc`.
- El combustible es exacto y reproducible, **salvo** al cortar por tiempo real: Cranelift
  guarda el contador en un registro y no siempre lo sincroniza antes de la interrupción por
  época, así que el valor reportado es una cota inferior. Para facturar cortes por tiempo,
  usar `wall_time`.
- Cada ejecución compila el módulo (milisegundos a cientos de ms en módulos grandes). La
  caché de módulos compilados y el pooling allocator llegan en la iteración de rendimiento.
- Aislamiento entre ejecuciones del mismo proceso: depende de Wasmtime (memoria lineal con
  guard pages por instancia). La defensa en profundidad a nivel proceso es de la iteración
  de endurecimiento.
