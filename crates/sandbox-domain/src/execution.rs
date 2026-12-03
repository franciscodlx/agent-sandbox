//! Petición de ejecución e identificador.

use std::fmt;

use crate::capability::CapabilityRequest;
use crate::files::FileSet;
use crate::identity::{InvalidIdentifier, Principal};
use crate::limits::LimitRequest;
use crate::program::Program;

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

/// Identificador de la petición en el sistema que llama (p. ej. el `requestId` del MCP Gateway).
///
/// No da ningún permiso: solo permite cruzar la bitácora del sandbox con la auditoría externa.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CorrelationId(String);

impl CorrelationId {
    const MAX_LEN: usize = 128;

    /// Acepta 1-128 caracteres ASCII visibles (sin espacios ni control: nada que rompa un log).
    pub fn parse(raw: &str) -> Result<Self, InvalidIdentifier> {
        let valid =
            !raw.is_empty() && raw.len() <= Self::MAX_LEN && raw.bytes().all(|b| b.is_ascii_graphic());
        if valid {
            Ok(Self(raw.to_owned()))
        } else {
            Err(InvalidIdentifier {
                kind: "correlación",
                reason: "1-128 caracteres ASCII visibles",
            })
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CorrelationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lo que pide el agente: qué programa (módulo o script), con qué entrada, capacidades y límites.
#[derive(Clone, PartialEq, Eq)]
pub struct ExecutionRequest {
    pub principal: Principal,
    /// Petición del sistema que llama, para correlacionar auditorías.
    pub correlation: Option<CorrelationId>,
    pub program: Program,
    /// `argv` del invitado. Para un módulo, por convención `args[0]` es el nombre del programa;
    /// para un script son solo los argumentos del usuario (el runtime antepone los suyos).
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
            .field("correlation", &self.correlation)
            .field("program", &self.program)
            .field("args", &self.args.len())
            .field("stdin_bytes", &self.stdin.len())
            .field("files", &self.files)
            .field("capabilities", &self.capabilities)
            .field("limits", &self.limits)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlation_ids_cannot_inject_into_logs() {
        assert!(CorrelationId::parse("req_01HZX-9f3a").is_ok());
        assert!(CorrelationId::parse("2f1c0e9a-7b0d-4c1e-9a55-1a2b3c4d5e6f").is_ok());
        for raw in ["", "a b", "a\nfalso=1", &"x".repeat(129)] {
            assert!(CorrelationId::parse(raw).is_err(), "{raw:?}");
        }
    }
}
