# ADR 0011 — Runtimes de lenguaje: intérpretes WASI del operador, scripts del agente

**Estado:** aceptado · **Fecha:** 2026-12-03

## Contexto

Los agentes escriben sobre todo Python y JavaScript, no Rust. Hasta la iteración 7 el código
tenía que llegar como un módulo WASI ya compilado (`upload_module`). Eso obligaba al agente a
tener un compilador y chocaba con el límite de 1 MB por petición del `/mcp` del gateway
(ADR 0008), porque un intérprete pesa decenas de MB.

Hay intérpretes compilados a WASI preview 1 publicados y verificables:

- **CPython 3.15.2** (`python.wasm`, 32 MB, más la biblioteca estándar en `lib/python3.15`),
  compilación de WASI de CPython (`brettcannon/cpython-wasi-build`, wasi-sdk 33).
- **QuickJS** (`quickjs-ng` 0.18.0, `qjs-wasi.wasm`, 1.5 MB).

Leyendo sus binarios se comprueba que ambos importan solo `wasi_snapshot_preview1` (42 y 23
funciones) y exportan `_start`: pasan la lista blanca del motor sin cambios.

## Opciones consideradas

| Opción | A favor | En contra |
|---|---|---|
| **El operador instala intérpretes; el agente envía código fuente** | Peticiones pequeñas (pasan por el gateway); intérprete verificado; se compila una vez | El operador elige versiones; actualizar es un cambio de configuración |
| El agente sube el intérprete con `upload_module` | Sin configuración | 32 MB no pasan por el gateway; cada tenant lo compilaría y guardaría por su cuenta |
| Compilar el script a Wasm por petición (Javy, `componentize-py`) | Un módulo por script | Toolchains pesados en el servidor; segundos de compilación por petición |
| Intérpretes embebidos en el binario del sandbox | Sin archivos externos | Binario enorme; actualizar un intérprete obliga a publicar el sandbox |

## Decisión

1. **Dominio**: `Program` = `Module(digest)` | `Script { runtime, source }`.
   - Deny-by-default: un tenant usa solo los runtimes de su política (`capabilities.runtimes`);
     si no, `RuntimeNotAllowed`.
   - Script vacío (`EmptySource`) o mayor que `input.max_source_kib` (256 KiB por defecto,
     `SourceTooLarge`): rechazado.
   - `/runtime` (`RUNTIME_ROOT`) es una ruta reservada: ningún montaje ni espacio de trabajo
     puede ocuparla ni contenerla (`ReservedPath`).
2. **Aplicación**: puerto `RuntimeCatalog`. `RunInSandbox` resuelve el runtime, ejecuta **su
   intérprete** con `argv = argv del runtime + ruta del script + argumentos del usuario`, y pasa
   el script en `Job.script`.
   - Si la política lo permite pero no está instalado: `runtime_unavailable`.
   - La bitácora registra `program` (runtime, tamaño y SHA-256 del código, **nunca** el código) y
     `module` (el intérprete que corrió).
3. **Infraestructura**:
   - `[[runtimes]]` en la configuración: nombre, versión, `.wasm`, **sha256 fijado**, `argv`,
     ruta del script, `env` y `assets`.
   - `InstalledRuntimes` lee y verifica cada intérprete al arrancar. Un hash distinto impide
     arrancar (también en `check-config`).
   - El motor escribe el script en un directorio temporal montado **de solo lectura** en el
     directorio de `source` y monta los `assets` de solo lectura. Todo bajo `/runtime`, con las
     rutas validadas al cargar.
   - Las variables del runtime (p. ej. `PYTHONHOME`) prevalecen sobre las que pida el agente.
   - Los intérpretes se compilan en segundo plano al arrancar y se **fijan** en la caché
     (`WasmEngine::preload`): no compiten con los módulos de los tenants ni se desalojan.
4. **Suministro**: `runtimes/runtimes.lock` (URL + SHA-256 del artefacto) y
   `scripts/fetch-runtimes.sh`, que descarga, verifica y descarta todo lo que no coincida. La
   imagen Docker los instala en una etapa propia con el mismo script. Los binarios no se
   versionan.
5. **Contrato MCP**: `run` acepta `module` **o** `script: {runtime, source}` (ambos o ninguno:
   `invalid_input`). `describe_policy` lista los runtimes permitidos **e** instalados, con
   versión.

## Consecuencias

- Un agente ejecuta Python o JavaScript con una sola llamada de pocos KB, también a través del
  gateway. El aislamiento es el mismo que para cualquier módulo: sin red, capacidades explícitas,
  límites, cuota de disco y espacio de trabajo con artefactos.
- Python consume más que un módulo compilado: arranca el intérprete y lee la biblioteca en cada
  ejecución. Los límites por defecto de un tenant pueden quedarse cortos; `describe_policy`
  muestra los techos y el agente pide más dentro de ellos.
- Los scripts no pueden llamar herramientas del gateway: CPython y QuickJS no saben importar
  `agent_sandbox_tools`. Hacerlo requiere un módulo de extensión (C) o un *shim* por stdin/stdout;
  queda para una iteración futura.
- Solo la biblioteca estándar: no hay instalación de paquetes (`pip`) porque no hay red. Los
  paquetes puros de Python que necesite un tenant podrían instalarse como otro `asset`.
- Actualizar un intérprete = cambiar `runtimes.lock` y el `sha256` de la configuración; el
  proceso se niega a arrancar si no coinciden.
- **Pendiente de verificar en tu máquina:** el entorno de desarrollo no permitió ejecutar los
  intérpretes descargados. Las pruebas automáticas usan un intérprete de juguete en WAT que
  ejercita la misma mecánica (script y biblioteca bajo `/runtime`, solo lectura, entorno del
  runtime). `scripts/demo-runtimes.sh` valida los intérpretes reales y puede obligar a ajustar
  `argv`, `env` o los límites por defecto.
