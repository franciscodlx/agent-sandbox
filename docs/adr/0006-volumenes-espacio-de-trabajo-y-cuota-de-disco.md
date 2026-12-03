# ADR 0006 — Volúmenes, espacio de trabajo efímero y cuota de disco instrumentada

**Estado:** aceptado · **Fecha:** 2026-12-03

## Contexto

El código de los agentes necesita archivos: leer datos de referencia, recibir entradas, dejar
resultados. Abrir el sistema de archivos del host es justo lo que el sandbox evita. Hace falta:

1. Que el agente **nombre** lo que quiere y que el operador decida **dónde** está.
2. Aislamiento entre tenants también en disco.
3. Un lugar de trabajo desechable por ejecución, con entrada y salida explícitas.
4. Una cuota de disco **real**: en la primera versión (medir por sondeo cada 25 ms) una bomba
   de disco escribió **127 MiB con cuota de 3 MiB** antes del corte, porque la caché de páginas
   absorbe GB/s.

## Opciones consideradas (cuota)

| Opción | A favor | En contra |
|---|---|---|
| Sondeo del tamaño | Simple | Llega tarde: el exceso es el caudal de escritura × el intervalo (decenas a cientos de MiB). |
| Envolver `fd_write` en el linker y delegar en WASI | Sin tocar el módulo | No funciona: la implementación WASI original busca la memoria en la instancia que la llama y, llamada desde el host, no la encuentra (`missing required memory export`). `wasmtime-wasi` no expone otra API. |
| Cuotas del SO (tmpfs con `size=`, quotas de proyecto XFS) | Exacta, la impone el kernel | Requiere privilegios y un montaje por ejecución; no es portable (macOS en desarrollo). |
| **Instrumentar el módulo** | Exacta y en proceso; WASI sigue recibiendo la llamada del invitado | Reescribir binarios es código delicado; se pierden las secciones de nombres. |

## Decisión

**Volúmenes con nombre.** El operador configura `nombre → raíz en el host`
(`VolumeSettings::roots`). El directorio de un tenant es `<raíz>/tenant-<hex del id>`: el hex
evita colisiones en sistemas de archivos que no distinguen mayúsculas (`Acme` ≠ `acme`). Se
preabren con `FsPerms::ReadOnly` o `ReadWrite`, según lo concedido. Un volumen que la política
permite pero el host no tiene configurado es `CapabilityUnavailable`.

**Espacio de trabajo efímero** (capacidad `workspace`): un `TempDir` por ejecución, siempre
lectura-escritura. Arranca con los archivos de entrada (`ExecutionRequest.files`, rutas
`RelativePath` sin `..`). Al terminar se devuelven como **artefactos** los archivos nuevos o
modificados (regulares, sin seguir enlaces) hasta agotar el límite de salida. Los que no
caben se omiten completos y se marca `truncated`. Luego se borra, también si la ejecución se
cortó.

**Contención de rutas.** La da `cap-std` dentro de `wasmtime-wasi`: no hay `..` ni enlaces
simbólicos que salgan de un directorio preabierto. Los tests lo verifican con un control
positivo (un enlace interno sí funciona).

**Cuota de disco** (`LimitKind::Disk`, bytes **nuevos** por ejecución en lo escribible):

1. **Instrumentación al compilar** (`instrument.rs`, con `wasmparser`/`wasm-encoder` en las
   versiones que trae Wasmtime). Cada llamada a `fd_write`, `fd_pwrite`, `fd_allocate`,
   `fd_filestat_set_size`, `fd_close` y `fd_renumber` pasa por un *shim* dentro del propio
   módulo. El shim llama a `agent_sandbox::*` en el host y luego a la importación WASI
   original. Las funciones de `agent_sandbox` no se pueden importar directamente: la lista
   blanca solo contiene WASI.
2. **Antes de escribir**, `admit_write` suma los bytes de los iovecs. Mientras la estimación
   pesimista quepa, no se mide; si no cabe, se mide de verdad y, si sigue sin caber, se
   interrumpe (`LimitExceeded { Disk }`) **sin escribir**.
3. **Después** de `fd_allocate`/`fd_filestat_set_size`, que agrandan archivos sin datos, se mide.
4. **stdout/stderr** (fd 1 y 2) están exentos: van a búferes acotados. Si el invitado los
   cierra o reemplaza (`fd_close`/`fd_renumber`), pierden la exención, para que no se cuele
   un archivo por el fd 1.
5. **Respaldo**: el sondeo sigue activo para el número de entradas (bombas de directorios),
   y hay una medición final al terminar.

Las mediciones no siguen enlaces y cuentan el tamaño aparente. Los archivos de entrada no
cuentan: la línea base se toma después de copiarlos.

## Consecuencias

- La cuota es exacta: con 3 MiB, la bomba escribe 3 MiB y se corta en el cuarto. Hay tests que
  comprueban el tamaño en el host y el intento de eludirla vía `fd_renumber`.
- Los módulos instrumentados pierden las secciones personalizadas: en los traps no aparecen
  los nombres de función. Los invitados que no escriben archivos no se reescriben.
- **Volúmenes persistentes `rw`**: la cuota limita el crecimiento **por ejecución**, no el
  tamaño total del volumen. Un tope por volumen y las cuotas del SO (tmpfs/XFS en el
  contenedor) quedan para la iteración de endurecimiento.
- Los artefactos comparten el límite de salida con stdout/stderr (cada uno con su propio
  presupuesto del mismo tamaño). Un límite de artefactos aparte se evaluará con el servidor
  MCP (iteración 4).
