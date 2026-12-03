# ADR 0012 — Endurecimiento: contenedor confinado, seccomp medido, propiedades y fuzzing de la política, CI

**Estado:** aceptado · **Fecha:** 2026-12-03

## Contexto

La frontera de aislamiento es WebAssembly (ADR 0002). Si un fallo de Wasmtime, de
`wasmtime-wasi` o del propio sandbox la rompiera, el código del agente quedaría con los
privilegios del **proceso** del sandbox. Hasta la iteración 8 ese proceso corría:

- como usuario sin privilegios, sin capacidades, con raíz de solo lectura y `no-new-privileges`
  (compose);
- sobre `debian:bookworm-slim`, con shell, `apt` y utilidades;
- con el perfil seccomp **por defecto** de Docker: unas 300 syscalls permitidas, pensado para
  cualquier programa y no para este.

Además, la política (ADR 0003) es la pieza que decide qué se concede. Sus tests eran de ejemplo:
prueban casos elegidos, no que una propiedad se cumpla para **toda** entrada. Tampoco había CI:
la calidad dependía de correr `scripts/check.sh` a mano.

## Opciones consideradas

| Opción | A favor | En contra |
|---|---|---|
| **Imagen distroless (`cc-debian12`) fijada por digest** | Sin shell, sin gestor de paquetes ni utilidades; glibc y CA incluidas | Depurar exige otra imagen; los scripts no pueden `exec sh` |
| Imagen `scratch` con binario estático (musl) | Mínima | Wasmtime + rustls en musl: asignador más lento y otra cadena de compilación que mantener |
| Mantener Debian slim | Cómoda para depurar | Un escape tendría shell y herramientas |
| **Perfil seccomp propio, medido con `strace`** | ~120 syscalls frente a ~300; filtros de argumentos (`socket`, `clone`, `ioctl`) | Hay que remedirlo al cambiar dependencias de E/S |
| Perfil por defecto de Docker | Sin mantenimiento | Permite mucho más de lo que el proceso usa |
| Filtro seccomp instalado por el propio proceso (`seccompiler`, Landlock) | No depende del orquestador | Exige `unsafe`/FFI o crates con `unsafe` en el arranque; prohibido en el workspace (`forbid(unsafe_code)`) |
| **Invariantes de la política + proptest + cargo-fuzz** | Las mismas invariantes con dos motores: proptest en cada `cargo test` (estable), libFuzzer guiado por cobertura en el CI | cargo-fuzz exige nightly |
| Solo tests de ejemplo | Simples | No encuentran combinaciones no pensadas |
| **CI en el hub `franciscodlx/ci-projects`** (`rust-ci.yml`) + stub en el repo | Convención del resto de proyectos: la lógica en un lugar | El stub depende del tag `v1` del hub |
| Workflow completo en el repo | Autocontenido | Rompe la convención de los demás repos |

## Decisión

1. **Imagen**: la etapa final es `gcr.io/distroless/cc-debian12:nonroot` **fijada por digest**.
   - Uid 10001 (el mismo de antes: los volúmenes existentes siguen siendo suyos).
   - Los directorios del proceso se preparan en una etapa aparte (no hay shell en la final).
   - El `HEALTHCHECK` usa el propio binario.
   - Los scripts leen la bitácora con `docker compose cp … -` en vez de `exec sh -c cat`.
2. **Contenedor** (ambos compose):
   - `user: 10001:10001`, `read_only`, `cap_drop: [ALL]`, `no-new-privileges` y `pids_limit: 512`.
   - Perfil `ops/seccomp/agent-sandbox.json`:
     - Lista blanca; lo demás falla con `EPERM`. Solo x86_64 y aarch64, sin ABIs de 32 bits.
     - Medida con `scripts/seccomp-trace.sh`: el binario bajo `strace -f` con las demos, el
       healthcheck y el cierre por SIGTERM. Más lo que el recorrido no tocó pero el diseño
       necesita, cada grupo con su motivo en el perfil: funciones WASI de archivos, cliente de
       red del gateway y de OTLP, y lo que `runc` ejecuta entre instalar el filtro y el `execve`.
     - Filtros de argumentos:
       - `socket` solo `AF_UNIX`/`AF_INET`/`AF_INET6` (nada de netlink ni sockets crudos).
       - `clone` sin `CLONE_NEW*`: no se crean namespaces.
       - `clone3` devuelve `ENOSYS` para que glibc use `clone`: sus flags no se pueden filtrar.
       - `ioctl` solo `FIONBIO`/`FIOCLEX`: nada de TTY ni dispositivos.
3. **`agent-sandbox self-check`**: lee `/proc/self/status` del proceso real y falla si falta una
   capa (uid ≠ 0, `CapEff` = 0, `NoNewPrivs`, `Seccomp` = 2, `EROFS` al escribir en la raíz,
   sin `/bin/sh`). Se corre con `docker exec`: el proceso nuevo hereda el confinamiento. Así se
   comprueba lo que de verdad aplica el runtime, no lo que declara el compose.
   `scripts/check-container.sh` lo combina con el recorrido MCP.
4. **Invariantes de la política** (`sandbox_domain::invariants`, compilado solo en tests o con la
   feature `invariants`, sin dependencias nuevas):
   - **Nunca concede de más**: lo concedido es exactamente lo pedido y está permitido.
     Los límites quedan en `1..=techo`.
   - **Nunca deniega sin motivo**: cada violación es cierta para la petición.
   - **Reporta todo**: cada capacidad no permitida aparece en las violaciones.
   - **Rutas normalizadas** que no salen de su raíz ni pisan `/runtime`.
   - **Determinismo**, y **ampliar la política nunca revoca** lo concedido.

   `Scenario::from_bytes` genera política y petición desde bytes con alfabetos pequeños, para que
   choquen nombres y rutas. Las elecciones inválidas son raras (1 de 16): así ~17 % de los
   escenarios se conceden y la mitad "nunca concede de más" se ejercita de verdad. Un test lo
   vigila.
5. **Dos motores para las mismas invariantes**:
   - proptest (en `scripts/check.sh`, toolchain estable): 4096 casos por propiedad, más JSON
     arbitrario en `run` a través de `RunInput` hasta la decisión
     (`tests/run_input_properties.rs`).
   - cargo-fuzz/libFuzzer (`fuzz/`, nightly fijado en `docker/fuzz.Dockerfile`), objetivos
     `authorize` y `paths`: `scripts/fuzz.sh`.

   Ambos se comprobaron introduciendo un fallo a propósito en la política: los dos lo encuentran.
6. **Cadena de suministro**: `deny.toml` con cargo-deny:
   - avisos de RustSec y versiones retiradas;
   - licencias permisivas en lista blanca;
   - OpenSSL y `native-tls` prohibidos (TLS solo con rustls);
   - solo crates.io.

   Se corre con `scripts/deny.sh` (binario de EmbarkStudios verificado por SHA-256) o con el job
   `supply-chain`.
7. **CI** (`rust-ci.yml` en el hub, stub en `callers/agent-sandbox`):
   - `rust`: fmt, clippy, tests, `check-config` con los runtimes verificados y `promtool`.
   - `supply-chain`: cargo-deny.
   - `fuzz`: 60 s por objetivo en cada PR y 30 min cada semana; los fallos se suben como
     artifact.
   - `image`: `check-container.sh` y `seccomp-trace.sh`, para que un cambio de dependencias que
     use una syscall nueva rompa el CI y no producción.

## Consecuencias

- Si algo escapara del motor, el proceso no tiene shell ni utilidades, ni capacidades. No puede
  crear namespaces ni sockets crudos, no gana privilegios y no escribe fuera de su volumen. La
  mayoría de las syscalls del kernel le devuelven `EPERM`.
- El perfil hay que **remedirlo** al actualizar Wasmtime, Tokio, reqwest o la imagen base:
  `docker compose build && scripts/seccomp-trace.sh`. El CI lo hace en cada PR. Una syscall nueva
  sin permitir falla con `EPERM` (visible en logs), no en silencio.
- El perfil se midió en arm64 (Docker Desktop). En x86_64 (CI, servidores) la primera corrida del
  job `image` lo confirma; glibc x86_64 usa algunas variantes que se incluyeron por nombre (`open`,
  `stat`, `poll`, `arch_prctl`).
- Depurar en caliente requiere otra imagen (`ops/seccomp/trace.Dockerfile`, con strace) o
  `docker cp`; es el precio de no tener shell.
- La imagen distroless y el nightly del fuzzing están fijados: actualizarlos es un cambio propio.
- **Pendiente de verificar en tu máquina:** en el entorno de desarrollo no se permitió ejecutar el
  binario descargado de cargo-deny. `deny.toml` se escribió a partir de los metadatos reales (388
  crates, sus licencias y orígenes), pero su primera ejecución es la del CI o la de
  `scripts/deny.sh`. Si aparece una licencia o un aviso, se decide explícitamente: se acepta la
  licencia, se actualiza la dependencia o se ignora el aviso con su id y el motivo.
- El fuzzing de la frontera MCP (JSON de `run`) se hace con proptest y no con libFuzzer. Fuzzear
  `sandbox-server` instrumentaría todo Wasmtime y la compilación tardaría demasiado para el valor
  que aporta. Queda como mejora si aparece un parser propio más complejo.
