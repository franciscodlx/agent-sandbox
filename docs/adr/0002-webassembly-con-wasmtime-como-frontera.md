# ADR 0002 — WebAssembly con Wasmtime como frontera de aislamiento

**Estado:** aceptado · **Fecha:** 2026-12-03

## Contexto

Los agentes generan código y herramientas que hay que ejecutar sin confiar en ellos: pueden
estar mal escritos, ser manipulados por prompt injection o ser maliciosos. Necesitamos:
arranque en milisegundos (una ejecución por llamada de herramienta), densidad alta
(cientos por host), límites duros de CPU y memoria, y **ninguna autoridad ambiental**
(sin acceso implícito a red, archivos o variables del host).

## Opciones consideradas

| Opción | A favor | En contra |
|---|---|---|
| Contenedores (Docker/runc) | Ecosistema, cualquier lenguaje | Comparten kernel; arranque ~100 ms+; aislamiento depende de seccomp/namespaces bien configurados; autoridad ambiental por defecto. |
| gVisor / Firecracker | Aislamiento fuerte a nivel kernel/VM | Arranque y memoria por instancia mucho mayores; requieren KVM o privilegios; operación compleja. |
| V8 isolates | Arranque rápido, maduro | Solo JS/Wasm vía embebido en C++; superficie de ataque grande; límites de CPU menos finos. |
| **WebAssembly + Wasmtime** | Memoria lineal aislada por diseño, sin syscalls salvo las importadas; arranque en µs–ms; combustible y épocas para CPU; limitador de memoria por store; escrito en Rust; Bytecode Alliance con proceso de seguridad y fuzzing continuo. | Los lenguajes deben compilar a Wasm (o traer su intérprete compilado a Wasm); WASI aún evoluciona. |

## Decisión

El aislamiento lo da **Wasmtime** ejecutando módulos WebAssembly. El sandbox no ejecuta
código nativo del agente en ningún caso. Defensa en profundidad adicional (proceso sin
privilegios, contenedor de solo lectura, seccomp) se añade en la iteración de endurecimiento,
pero no se considera la frontera principal.

La versión de Wasmtime se fija exacta en `Cargo.toml` y se actualiza deliberadamente
(leyendo sus avisos de seguridad), nunca por rango.

## Consecuencias

- Una ejecución cuesta una instancia (no un proceso): permite una por llamada de herramienta.
- El código de agentes en Python/JS necesitará un intérprete compilado a Wasm (iteración de
  runtimes de lenguaje); el sandbox lo trata como un módulo más.
- La seguridad depende del compilador Cranelift y del runtime: hay que seguir los avisos de
  Wasmtime y mantener la versión al día.
