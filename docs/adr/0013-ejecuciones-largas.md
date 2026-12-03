# ADR 0013 — Ejecuciones largas: `start_run` / `get_run` / `cancel_run`, salida en vivo y cancelación

**Estado:** aceptado · **Fecha:** 2026-12-03

## Contexto

`run` responde cuando el invitado termina. Eso bloquea la llamada MCP durante toda la ejecución.
Para un script de segundos está bien; para uno de minutos (procesar un conjunto de datos, una
batería de pruebas) choca con tres cosas:

- **Timeouts de la cadena:** el cliente del agente, el MCP Gateway y cualquier proxy cortan antes.
  Si se cae la conexión, el agente pierde el resultado de una ejecución que sí ocurrió.
- **Sin visibilidad:** el agente no ve nada hasta el final. No puede decidir a mitad de camino que
  la ejecución va mal.
- **Sin forma de detenerla:** el único freno es el límite de tiempo real que pidió al empezar.

Además:

- El servidor es **sin sesión** y responde JSON, no SSE (ADR 0007). Así lo exige el gateway, que
  reenvía cada `tools/call` como una petición independiente (ADR 0008).
- El MCP Gateway es otro repositorio y no se modifica desde aquí.

## Opciones consideradas

| Opción | A favor | En contra |
|---|---|---|
| **Herramientas `start_run` / `get_run` / `cancel_run`** | Funcionan con cualquier cliente y a través del gateway sin tocarlo (el rol `sandbox.*` ya las cubre). Cada llamada es corta y se audita por separado | El agente hace varias llamadas; hay que guardar estado entre ellas |
| Notificaciones de progreso MCP (`notifications/progress`) sobre SSE | Estándar; el cliente recibe el avance sin preguntar | Exigen un flujo abierto durante toda la ejecución. No sobreviven a una reconexión. El gateway tendría que reenviarlas, y hoy no lo hace |
| Tareas MCP (primitiva *tasks*, experimental en la especificación 2025-11) | El protocolo modela justo esto | Experimental. Hace falta soporte en el gateway y en los clientes. Cuando llegue, puede envolver este mismo caso de uso |
| Solo subir el límite de tiempo de `run` | Nada nuevo | No resuelve los timeouts, la visibilidad ni la cancelación |

## Decisión

1. **Una ejecución en segundo plano es la misma ejecución, respondida antes.**
   - `RunInSandbox` se parte en `prepare` y `PreparedRun::execute`:
     - `prepare`: política, módulo o runtime, cupo de admisión y `Started`.
     - `execute`: motor y `Finished`.
   - `run` es `prepare` + `execute`.
   - `BackgroundRuns::start` hace `prepare` (mismos errores, misma auditoría, mismos cupos) y lanza
     `execute` con el puerto `TaskSpawner`. El adaptador es `TokioSpawner`, dentro del span de
     `start_run`.
   - El **cupo de admisión viaja con `PreparedRun`** y se suelta al terminar el motor. Una ejecución
     en segundo plano cuenta como "en curso" para su tenant aunque la llamada ya respondió: no se
     pueden lanzar ejecuciones sin fin.
2. **`RunControl` (capa de aplicación) es el único canal entre quien sigue la ejecución y el motor.**
   - Incluye la salida en vivo, `LiveOutput`: búferes acotados por el límite de salida autorizado,
     donde el motor escribe stdout y stderr.
   - Incluye una señal de cancelación (`AtomicBool`).
   - No depende de ningún runtime async. El motor mira la señal:
     - dentro del invitado, en cada tick de época (`Interrupt`);
     - fuera, con un `select!` que corta las esperas del host (`poll_oneoff`, herramientas).
   - Cancelar es un resultado, `Termination::Cancelled`, no un error. Se conservan la salida y los
     artefactos hasta el corte. Como con el corte por tiempo real, el combustible es una cota
     inferior.
3. **Herramientas MCP:**
   - `start_run`: misma entrada que `run`. Devuelve `execution_id` y los límites concedidos.
   - `get_run`: mientras corre, stdout y stderr **desde un desplazamiento**: cada respuesta trae
     `next_offset` y el agente pide solo lo nuevo. Al terminar, `result`, idéntico a la respuesta
     de `run`.
     - Con `wait_ms` (máximo 20 s) la llamada espera a que haya salida nueva o termine. Es un sondeo
       largo: el agente no pregunta en bucle y la llamada sigue por debajo de los timeouts del gateway.
     - Si el motor falló, devuelve el mismo código de error que `run`.
   - `cancel_run`: idempotente (`requested`, `already_requested` o `already_finished`). Se audita
     `CancelRequested` **antes** de dar la señal; el `Finished` posterior dice cómo terminó.
4. **Solo el dueño la ve**:
   - Una ejecución pertenece a su principal: mismo tenant **y** mismo sujeto.
   - Para cualquier otro, `get_run` y `cancel_run` responden `run_not_found`, igual que con un id
     inexistente o expirado.
   - Los ids son UUID v4: no se adivinan.
5. **Retención en memoria, acotada:**
   - Los resultados terminados se conservan `background.retention_secs` (900 s por defecto) y hasta
     `max_finished_per_tenant` (32) por tenant; se descartan los más viejos.
   - Las que corren nunca se descartan: ya están acotadas por el cupo.
   - La **bitácora sigue siendo el registro duradero**: `Started`, `CancelRequested` y `Finished`
     con su `correlation_id`.
6. **Apagado ordenado**:
   - Al recibir SIGTERM se cancelan todas las ejecuciones en segundo plano, auditadas con
     `reason: shutdown`. Así terminan pronto las esperas de `get_run` y el servidor HTTP puede drenar.
   - Luego se espera hasta `shutdown_grace_ms` a que cada una registre su `Finished`.
   - Si la tarea muriera sin resultado (pánico), un guardia marca la ejecución como fallo interno:
     nunca queda "corriendo" para siempre.
7. **Métricas**: `sandbox_cancellations_total{tenant, reason}` y la etiqueta
   `termination="cancelled"` en `sandbox_executions_total`, derivadas de la bitácora como el resto
   (ADR 0010).

## Consecuencias

- Un agente puede lanzar trabajos de minutos sin que nadie en la cadena corte la conexión, ver su
  avance y detenerlo. A través del gateway funciona sin cambios allí: la resincronización del
  upstream añade las tres herramientas y el rol `sandbox.*` las cubre. El gateway las audita como
  cualquier otra.
- La "sesión" vive en el sandbox, no en el transporte: el servidor MCP sigue sin sesión y una
  reconexión no pierde nada.
- **Estado en memoria de una instancia**:
  - Con varias réplicas detrás de un balanceador, `get_run` tiene que llegar a la que lanzó la
    ejecución. Hoy hay una réplica.
  - Escalar a varias requiere afinidad por `execution_id` o mover los resultados a un almacén
    compartido (un puerto nuevo; el caso de uso no cambia).
  - Un reinicio pierde los resultados no leídos, pero no la auditoría.
- **Si el proceso muere sin apagado ordenado** (OOM, `kill -9`), las ejecuciones en curso quedan con
  `Started` sin `Finished` en la bitácora. Es detectable: queda como mejora reconciliar al arrancar.
- `get_run` muestra la salida hasta el límite de salida autorizado (por flujo). Una ejecución larga
  que escriba más queda `truncated`, igual que con `run`. El agente debe escribir resúmenes, no
  volcados.
- El límite de tiempo real sigue siendo el de la política. Para habilitar trabajos largos, el
  operador sube el techo de `wall_ms` del tenant: en el compose de desarrollo, 60 s para `acme`.
- La espera de `get_run` sondea cada 50 ms en lugar de usar una notificación. Es simple y barata a
  esta escala. Si hubiera muchos agentes esperando, `RunControl` podría exponer un `Notify`.
