# ADR 0003 — Capacidades explícitas y deny-by-default

**Estado:** aceptado · **Fecha:** 2026-12-03

## Contexto

La pregunta de seguridad de un sandbox no es "¿qué bloqueamos?" sino "¿qué le damos?".
Un módulo Wasm solo puede afectar el mundo mediante funciones importadas; si no se le
importan, no existen. WASI sigue el modelo de **capacidades**: no hay `open("/etc/passwd")`
global, solo descriptores de directorios preabiertos que el host decidió entregar.

## Decisión

1. **Nada se concede por defecto.** `SandboxPolicy::deny_all` permite solo cómputo puro; cada
   capacidad se abre explícitamente por tenant.
2. **Se concede exactamente lo pedido.** Lo que la política permite pero la ejecución no pide
   no se entrega (mínimo privilegio por ejecución, no por tenant).
3. **Pedir de más es un error, no un recorte silencioso.** Se devuelven *todas* las
   violaciones a la vez para que el agente corrija en un intento.
4. Catálogo de capacidades:

   | Capacidad | Sin concederla | Concedida |
   |---|---|---|
   | Volumen (`ro`/`rw`) | El invitado no ve ningún archivo | Directorio del tenant preabierto en una ruta de invitado; la ruta del host la decide el operador (el agente solo nombra el volumen). Montajes solapados se rechazan (ADR 0006). |
   | Espacio de trabajo | Sin directorio escribible; no se aceptan archivos de entrada | Directorio efímero `rw` con los archivos de entrada; lo nuevo vuelve como artefactos y se borra al terminar (ADR 0006). |
   | Variables de entorno | Entorno vacío | Solo los nombres permitidos; valores fuera de logs (`Debug` los oculta). |
   | Reloj real | Reloj fijo | Reloj del host. |
   | Aleatoriedad real | Generador determinista con semilla fija | Fuente segura del host. |
   | Runtimes de lenguaje | Solo módulos subidos | Scripts para los runtimes nombrados e instalados por el operador; su intérprete y biblioteca, de solo lectura bajo `/runtime` (ADR 0011). |
| Herramientas MCP | No puede llamar herramientas | Solo las nombradas, vía MCP Gateway (que vuelve a autorizar y audita), con presupuesto `tool_calls` (ADR 0009). |

5. **No hay capacidad de red.** WASI preview 1 no tiene sockets y el sandbox no añade
   importaciones de red. Toda salida al exterior pasa por herramientas del gateway: un solo
   punto de autorización, cuotas, aprobación humana y auditoría.
6. Reloj fijo + aleatoriedad determinista por defecto hacen **reproducible** una ejecución:
   mismo módulo + misma entrada = misma salida, útil para auditoría y depuración.

## Consecuencias

- El riesgo de una política se lee en una sola estructura (`SandboxPolicy`).
- `Authorization` y `Grant` solo se obtienen de `SandboxPolicy::authorize`: el motor no puede
  recibir capacidades que no pasaron por la política.
- Módulos que asumen reloj o aleatoriedad real (p. ej. generadores de UUID) deben pedirlos.
- Los módulos que importen funciones fuera del catálogo fallan al instanciar con un error
  explícito (`UnsupportedImport`), no en tiempo de ejecución.
