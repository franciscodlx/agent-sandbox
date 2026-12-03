//! Petición de ejecución e identificador.

use std::fmt;

use crate::capability::CapabilityRequest;
use crate::files::FileSet;
use crate::identity::{InvalidIdentifier, Principal};
use crate::limits::LimitRequest;
use crate::module::ModuleDigest;

/// Identificador de una ejecución (correlaciona auditoría, trazas y respuesta).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExecutionId(String);

impl ExecutionId {
    pub fn parse(raw: &str) -> Result<Self, InvalidIdentifier> {
        let valid = !raw.is_empty()
            && raw.len() <= 64
            && raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if valid {
            Ok(Self(raw.to_owned()))
        } else {
            Err(InvalidIdentifier {
                kind: "ejecución",
                reason: "1-64 caracteres [A-Za-z0-9_-]",
            })
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ExecutionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lo que pide el agente: qué módulo, con qué entrada, capacidades y límites.
#[derive(Clone, PartialEq, Eq)]
pub struct ExecutionRequest {
    pub principal: Principal,
    pub module: ModuleDigest,
    /// `argv` del invitado; por convención `args[0]` es el nombre del programa.
    pub args: Vec<String>,
    pub stdin: Vec<u8>,
    /// Archivos con los que arranca el espacio de trabajo (exige la capacidad `workspace`).
    pub files: FileSet,
    pub capabilities: CapabilityRequest,
    pub limits: LimitRequest,
}

/// Argumentos y stdin pueden traer datos del usuario: `Debug` solo muestra tamaños.
impl fmt::Debug for ExecutionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecutionRequest")
            .field("principal", &self.principal)
            .field("module", &self.module)
            .field("args", &self.args.len())
            .field("stdin_bytes", &self.stdin.len())
            .field("files", &self.files)
            .field("capabilities", &self.capabilities)
            .field("limits", &self.limits)
            .finish()
    }
}
