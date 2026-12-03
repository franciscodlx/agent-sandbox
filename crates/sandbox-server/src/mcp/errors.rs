//! Fallos devueltos al agente como resultado MCP `isError` con un código estable (igual que el
//! MCP Gateway): así el modelo los entiende y puede corregir, en vez de un error JSON-RPC opaco.

use rmcp::model::CallToolResult;
use sandbox_application::ports::EngineError;
use sandbox_application::{BackgroundError, DescribeError, RunError, UploadError};
use serde_json::json;

#[derive(Debug)]
pub struct ToolFailure {
    code: &'static str,
    message: String,
    details: Vec<String>,
}

impl ToolFailure {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: Vec::new(),
        }
    }

    pub fn identity(message: &str) -> Self {
        Self::new(
            "identity_required",
            format!("identidad del llamante ausente o inválida: {message}"),
        )
    }

    pub fn invalid_input(details: Vec<String>) -> Self {
        Self {
            details,
            ..Self::new("invalid_input", "la petición tiene campos inválidos")
        }
    }

    /// Fallo del sistema: el detalle va al log del operador, no al agente (puede tener rutas del host).
    fn internal(detail: &dyn std::fmt::Display) -> Self {
        tracing::error!(error = %detail, "fallo interno atendiendo una herramienta");
        Self::new(
            "internal",
            "fallo interno del sandbox; el operador tiene el detalle",
        )
    }

    pub fn code(&self) -> &'static str {
        self.code
    }

    pub fn into_result(self) -> CallToolResult {
        CallToolResult::structured_error(json!({
            "error": { "code": self.code, "message": self.message, "details": self.details }
        }))
    }
}

impl From<RunError> for ToolFailure {
    fn from(error: RunError) -> Self {
        match error {
            RunError::NoPolicy => Self::new("no_policy", error.to_string()),
            RunError::Denied(violations) => Self {
                details: violations.iter().map(ToString::to_string).collect(),
                ..Self::new(
                    "policy_denied",
                    "la política del tenant no permite lo pedido; ver `details` y `describe_policy`",
                )
            },
            RunError::ModuleNotFound(_) => Self::new("module_not_found", error.to_string()),
            RunError::RuntimeUnavailable(_) => Self::new("runtime_unavailable", error.to_string()),
            RunError::Overloaded(reason) => Self {
                details: vec![reason.to_string()],
                ..Self::new(
                    "overloaded",
                    "el sandbox está ocupado; la petición es válida, reintenta en unos segundos",
                )
            },
            RunError::Engine(engine) => engine.into(),
            RunError::Port(port) => Self::internal(&port),
        }
    }
}

impl From<EngineError> for ToolFailure {
    fn from(error: EngineError) -> Self {
        match error {
            EngineError::Rejected(_) => Self::new("module_rejected", error.to_string()),
            EngineError::UnsupportedImport(_) => Self::new("unsupported_import", error.to_string()),
            EngineError::CapabilityUnavailable(_) => Self::new("capability_unavailable", error.to_string()),
            EngineError::Internal(_) => Self::internal(&error),
        }
    }
}

impl From<UploadError> for ToolFailure {
    fn from(error: UploadError) -> Self {
        match error {
            UploadError::NoPolicy => Self::new("no_policy", error.to_string()),
            UploadError::TooLarge { .. } => Self::new("module_too_large", error.to_string()),
            UploadError::Rejected(_) => Self::new("module_rejected", error.to_string()),
            UploadError::Port(port) => Self::internal(&port),
        }
    }
}

impl From<BackgroundError> for ToolFailure {
    fn from(error: BackgroundError) -> Self {
        match error {
            BackgroundError::NotFound(_) => Self::new("run_not_found", error.to_string()),
            BackgroundError::Port(port) => Self::internal(&port),
        }
    }
}

impl From<DescribeError> for ToolFailure {
    fn from(error: DescribeError) -> Self {
        match error {
            DescribeError::NoPolicy => Self::new("no_policy", error.to_string()),
            DescribeError::Port(port) => Self::internal(&port),
        }
    }
}

#[cfg(test)]
mod tests {
    use sandbox_application::ports::{Overloaded, PortError};
    use sandbox_domain::PolicyViolation;

    use super::*;

    #[test]
    fn denials_carry_every_violation_for_the_agent() {
        let failure: ToolFailure = RunError::Denied(vec![
            PolicyViolation::WallClockNotAllowed,
            PolicyViolation::RandomNotAllowed,
        ])
        .into();
        let result = failure.into_result();
        assert_eq!(result.is_error, Some(true));
        let body = result.structured_content.unwrap();
        assert_eq!(body["error"]["code"], "policy_denied");
        assert_eq!(body["error"]["details"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn internal_details_do_not_reach_the_agent() {
        let failure: ToolFailure =
            RunError::Port(PortError("/var/lib/sandbox/secreto: disco lleno".into())).into();
        let body = failure.into_result().structured_content.unwrap();
        assert_eq!(body["error"]["code"], "internal");
        assert!(!body.to_string().contains("/var/lib"));
    }

    #[test]
    fn overload_is_a_retryable_code_that_names_the_limit() {
        let failure: ToolFailure = RunError::Overloaded(Overloaded::Tenant { max: 2 }).into();
        let body = failure.into_result().structured_content.unwrap();
        assert_eq!(body["error"]["code"], "overloaded");
        assert!(body["error"]["details"][0].as_str().unwrap().contains('2'));
    }
}
