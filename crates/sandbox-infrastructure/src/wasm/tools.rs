//! ABI de herramientas para el invitado: módulo de importación `agent_sandbox_tools` (ADR 0009).
//!
//! ```text
//! call(name_ptr, name_len, args_ptr, args_len, result_len_ptr) -> status
//! read_result(buf_ptr, buf_len) -> bytes copiados | READ_NO_RESULT | READ_BUFFER_TOO_SMALL
//! ```
//!
//! - `name` es la herramienta calificada (`finance.get_invoice`); `args`, un objeto JSON.
//! - `status` es [`ToolStatus`]. Siempre hay un resultado JSON pendiente cuyo largo se escribe
//!   (u32 little-endian) en `result_len_ptr`: el resultado MCP de la herramienta (`ok`,
//!   `tool_error`) o `{"error": "<status>", "message": "…"}`.
//! - `read_result` copia el resultado y lo descarta; si el búfer es chico no copia nada y lo
//!   conserva. Una llamada nueva reemplaza el resultado no leído.
//! - Punteros fuera de la memoria del invitado: `invalid_request`, sin trap.
//!
//! El motor no decide nada: cada llamada va a la `ToolSession` de la ejecución.

use sandbox_application::tools::{ToolResponse, ToolStatus};
use wasmtime::{Caller, Extern, Linker};

use super::state::GuestState;

/// Módulo de importación que ve el autor del invitado.
pub(crate) const TOOLS_MODULE: &str = "agent_sandbox_tools";
const CALL: &str = "call";
const READ_RESULT: &str = "read_result";

/// `read_result` sin resultado pendiente.
pub(crate) const READ_NO_RESULT: i32 = -1;
/// `read_result` con búfer menor que el resultado (se conserva).
pub(crate) const READ_BUFFER_TOO_SMALL: i32 = -2;

/// Registra la ABI en `linker`.
pub(crate) fn install(linker: &mut Linker<GuestState>) -> wasmtime::Result<()> {
    linker.func_wrap_async(
        TOOLS_MODULE,
        CALL,
        |mut caller: Caller<'_, GuestState>,
         (name_ptr, name_len, args_ptr, args_len, result_len_ptr): (i32, i32, i32, i32, i32)| {
            Box::new(async move {
                let request = read_guest(&mut caller, name_ptr, name_len).zip(read_guest(
                    &mut caller,
                    args_ptr,
                    args_len,
                ));
                let response = match request {
                    None => ToolResponse::InvalidRequest("puntero fuera de la memoria del invitado".into()),
                    Some((name, arguments)) => match String::from_utf8(name) {
                        Err(_) => ToolResponse::InvalidRequest("el nombre no es UTF-8".into()),
                        Ok(name) => {
                            let session = caller.data().tools.clone();
                            session.call(&name, arguments).await
                        }
                    },
                };
                let status = response.status();
                let body = render(response);
                let length = u32::try_from(body.len()).unwrap_or(u32::MAX);
                caller.data_mut().pending_tool_result = Some(body);
                if !write_guest(&mut caller, result_len_ptr, &length.to_le_bytes()) {
                    caller.data_mut().pending_tool_result = None;
                    return Ok(ToolStatus::InvalidRequest.code());
                }
                Ok(status.code())
            })
        },
    )?;
    linker.func_wrap(
        TOOLS_MODULE,
        READ_RESULT,
        |mut caller: Caller<'_, GuestState>, buf_ptr: i32, buf_len: i32| -> i32 {
            let Some(body) = caller.data_mut().pending_tool_result.take() else {
                return READ_NO_RESULT;
            };
            if usize::try_from(buf_len).map_or(true, |capacity| capacity < body.len())
                || !write_guest(&mut caller, buf_ptr, &body)
            {
                caller.data_mut().pending_tool_result = Some(body);
                return READ_BUFFER_TOO_SMALL;
            }
            i32::try_from(body.len()).unwrap_or(i32::MAX)
        },
    )?;
    Ok(())
}

/// Lo que recibe el invitado: el resultado MCP tal cual, o un error con código estable.
fn render(response: ToolResponse) -> Vec<u8> {
    let status = response.status();
    let message = match response {
        ToolResponse::Success(body) | ToolResponse::ToolError(body) => return body,
        ToolResponse::InvalidRequest(message) => message,
        ToolResponse::Denied => "la ejecución no tiene concedida esa herramienta".into(),
        ToolResponse::BudgetExhausted => "se agotó el límite de llamadas a herramientas".into(),
        ToolResponse::Unavailable => "el gateway no está disponible".into(),
    };
    serde_json::to_vec(&serde_json::json!({ "error": status.as_str(), "message": message }))
        .unwrap_or_default()
}

fn memory(caller: &mut Caller<'_, GuestState>) -> Option<wasmtime::Memory> {
    match caller.get_export("memory") {
        Some(Extern::Memory(memory)) => Some(memory),
        _ => None,
    }
}

/// Copia `len` bytes desde `ptr`. `None` si el rango no está dentro de la memoria.
fn read_guest(caller: &mut Caller<'_, GuestState>, ptr: i32, len: i32) -> Option<Vec<u8>> {
    let memory = memory(caller)?;
    let start = usize::try_from(ptr).ok()?;
    let end = start.checked_add(usize::try_from(len).ok()?)?;
    memory.data(&*caller).get(start..end).map(<[u8]>::to_vec)
}

/// Escribe `bytes` en `ptr`. `false` si el rango no está dentro de la memoria.
fn write_guest(caller: &mut Caller<'_, GuestState>, ptr: i32, bytes: &[u8]) -> bool {
    let Some(memory) = memory(caller) else {
        return false;
    };
    let Ok(start) = usize::try_from(ptr) else {
        return false;
    };
    let Some(end) = start.checked_add(bytes.len()) else {
        return false;
    };
    match memory.data_mut(&mut *caller).get_mut(start..end) {
        Some(target) => {
            target.copy_from_slice(bytes);
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_are_rendered_as_json_with_a_stable_code() {
        let body = render(ToolResponse::BudgetExhausted);
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["error"], "budget_exhausted");
    }

    #[test]
    fn tool_results_pass_through_untouched() {
        assert_eq!(render(ToolResponse::Success(b"{\"a\":1}".to_vec())), b"{\"a\":1}");
        assert_eq!(render(ToolResponse::ToolError(b"{}".to_vec())), b"{}");
    }
}
