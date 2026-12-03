//! Cliente de herramientas para el invitado: la ABI `agent_sandbox_tools` sin `unsafe` a la vista.
//!
//! ```no_run
//! let reply = sandbox_guests::tools::call("finance.get_invoice", r#"{"invoiceId":"INV-1"}"#);
//! if reply.status == sandbox_guests::tools::Status::Ok { println!("{}", reply.body); }
//! ```

#[link(wasm_import_module = "agent_sandbox_tools")]
unsafe extern "C" {
    #[link_name = "call"]
    fn abi_call(name: *const u8, name_len: usize, args: *const u8, args_len: usize, result_len: *mut u32) -> i32;
    #[link_name = "read_result"]
    fn abi_read_result(buf: *mut u8, buf_len: usize) -> i32;
}

/// Estado de una llamada (mismos códigos que `ToolStatus` del sandbox).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// La herramienta respondió; `body` es su resultado MCP.
    Ok,
    /// La herramienta (o el gateway) respondió `isError`; `body` es el resultado MCP.
    ToolError,
    /// La ejecución no tiene concedida la herramienta.
    Denied,
    /// Se agotó `limits.tool_calls`.
    BudgetExhausted,
    /// Nombre o argumentos inválidos.
    InvalidRequest,
    /// El gateway no respondió o limitó la tasa.
    Unavailable,
    /// Código que esta versión no conoce.
    Unknown(i32),
}

impl From<i32> for Status {
    fn from(code: i32) -> Self {
        match code {
            0 => Status::Ok,
            1 => Status::ToolError,
            2 => Status::Denied,
            3 => Status::BudgetExhausted,
            4 => Status::InvalidRequest,
            5 => Status::Unavailable,
            other => Status::Unknown(other),
        }
    }
}

/// Resultado de una llamada: estado + JSON (resultado MCP o `{"error","message"}`).
#[derive(Debug, Clone)]
pub struct Reply {
    pub status: Status,
    pub body: String,
}

/// Llama `tool` con `arguments` (un objeto JSON). Bloquea hasta la respuesta: la espera
/// cuenta contra el límite de tiempo real de la ejecución.
pub fn call(tool: &str, arguments: &str) -> Reply {
    let mut length: u32 = 0;
    // SAFETY: punteros y largos de slices vivos; el host solo escribe 4 bytes en `length`.
    let code = unsafe { abi_call(tool.as_ptr(), tool.len(), arguments.as_ptr(), arguments.len(), &mut length) };
    let mut body = vec![0u8; length as usize];
    // SAFETY: el búfer tiene exactamente `length` bytes, lo que el host anunció.
    let copied = unsafe { abi_read_result(body.as_mut_ptr(), body.len()) };
    body.truncate(usize::try_from(copied).unwrap_or(0));
    Reply {
        status: Status::from(code),
        body: String::from_utf8_lossy(&body).into_owned(),
    }
}
