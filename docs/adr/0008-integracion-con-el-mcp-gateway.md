# ADR 0008 — Integración con el MCP Gateway: topología, secretos, riesgo y auditoría cruzada

**Estado:** aceptado · **Fecha:** 2026-12-03

## Contexto

El ADR 0007 definió el contrato del lado del sandbox: credencial de servicio e identidad en
`_meta`. Falta conectarlo de verdad con [`ai/mcp-gateway`](../../../mcp-gateway):

- dónde corre cada pieza y quién puede alcanzar al sandbox;
- dónde vive la credencial;
- con qué riesgo se publica cada herramienta y quién puede usarla;
- cómo se sigue una llamada a través de las dos auditorías.

Y todo **sin modificar el repo del gateway**, que ya trae lo necesario: upstreams por API,
secretos en Vault y roles.

## Decisión

1. **Topología.** Un stack conjunto (`integration/gateway/docker-compose.yml`) **incluye** el
   compose del gateway sin copiarlo (`include: ../../../mcp-gateway/docker-compose.yml`) y añade
   `agent-sandbox`:
   - El sandbox **no se publica al host**: solo es alcanzable en la red del compose, como
     `http://agent-sandbox:7700/mcp`.
   - Además exige la credencial: el demo prueba que el gateway, desde dentro, recibe 401 sin ella.
2. **Credencial de servicio.** `up.sh` genera 256 bits del SO y los reparte así:
   - **Vault** (`secret/mcp-gateway/tnt_acme/sandbox#authorization`, valor `Bearer …`): el
     gateway solo guarda la referencia `vault:…` y la resuelve al conectar (su ADR 008).
   - **Sandbox**: recibe solo el hash, por `SANDBOX_SERVICE_TOKEN_SHA256`. La configuración
     versionada no tiene ningún hash de integración.
   - **Rotación**: nueva credencial en Vault + hash nuevo junto al viejo en el sandbox
     (admite varios) → `POST /upstreams/:id/sync` → quitar el hash viejo.
3. **Tenants.** El sandbox usa los ids internos del gateway (`tnt_acme`), que son los que
   llegan en `_meta`. Un tenant que el gateway conoce pero el sandbox no recibe `no_policy`.
4. **Riesgo y acceso.**
   - `describe_policy` es `low`; `upload_module` y `run` son `medium`. Ejecutar código
     arbitrario sería `high` si corriera en el host, pero el sandbox es justo lo que lo acota:
     sin red, deny-by-default y límites. Un tenant que quiera revisión humana por ejecución
     puede subir `run` a `high`; el gateway la deshabilita y exige aprobación de cuatro ojos.
   - El acceso se concede con el rol `sandbox-user` (`sandbox.*`). Por defecto, nadie lo tiene.
5. **Doble autorización, cada una en su capa:**
   - **Gateway**: quién puede llamar qué herramienta (rol, scopes, aprobación, cuotas).
   - **Sandbox**: qué puede hacer esa llamada (capacidades y límites del tenant).
   Ninguna sustituye a la otra.
6. **Auditoría cruzada.** El `requestId` que el gateway pone en `_meta` llega a cada evento de
   la bitácora del sandbox como `correlation_id`. Así se va de "Carol llamó a `sandbox.run`"
   (gateway, cadena de hashes) a "con estos límites, terminó así, consumió esto" (sandbox), y
   viceversa. Un `requestId` malformado no bloquea la llamada: solo se pierde la correlación.
7. **Tamaño.** El `/mcp` del gateway acepta cuerpos de 1 MB. El sandbox integrado limita los
   módulos a 768 KB (≈ 1 MB en base64) para fallar con un mensaje claro.

## Consecuencias

- La integración se reproduce con `up.sh` (idempotente) y se demuestra con `demo.sh`, sin
  pasos manuales y sin cambios en el gateway.
- **La auditoría del gateway guarda los argumentos** de cada llamada:
  - Los trunca a 512 caracteres y oculta las claves con nombres sensibles (`token`, `secret`…).
  - Aun así, lo que un agente mande en `stdin` o `files` queda visible ahí, truncado. No hay
    que pasar secretos por esos campos: para eso están las variables de entorno con nombres
    permitidos, cuyos valores el gateway oculta si el nombre es sensible y el sandbox nunca
    registra.
- La bitácora del sandbox nunca ve a quien el gateway rechaza (el demo lo comprueba con Bob):
  los rechazos por rol solo están en la auditoría del gateway.
- Módulos de más de ~750 KB necesitan otra vía de carga (p. ej. por URL firmada a un almacén).
  Se evaluará con los runtimes de lenguaje (iteración 8), cuyos intérpretes pesan varios MB.
- Ambos proyectos siguen siendo independientes: el sandbox funciona solo (`docker-compose.yml`
  de la raíz) y el gateway no sabe nada del sandbox salvo lo que se registra por su API.
