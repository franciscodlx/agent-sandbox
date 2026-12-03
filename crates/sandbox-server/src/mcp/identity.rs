//! Identidad de quien llama, tal como la propaga el MCP Gateway (ADR 0007).
//!
//! El gateway autentica al usuario/agente (OAuth 2.1), lo autoriza para la herramienta y envía
//! su identidad en `_meta["io.mcp-gateway/identity"]`. El sandbox la acepta **solo** porque la
//! petición trae la credencial de servicio del gateway (ver `auth.rs`): sin ella, ni siquiera
//! se llega aquí.

use rmcp::model::RequestMetaObject;
use sandbox_domain::{CorrelationId, Principal, Subject, TenantId};
use serde_json::Value;

use super::errors::ToolFailure;

/// Clave de `_meta` con la identidad (la misma que usa `McpUpstreamInvoker` del gateway).
pub const IDENTITY_META_KEY: &str = "io.mcp-gateway/identity";

/// Quién llama y, si el gateway lo envía, el id de su petición (para correlacionar auditorías).
#[derive(Debug, Clone)]
pub struct Caller {
    pub principal: Principal,
    pub correlation: Option<CorrelationId>,
}

pub fn caller_from(meta: &RequestMetaObject) -> Result<Caller, ToolFailure> {
    let identity = meta
        .get(IDENTITY_META_KEY)
        .and_then(Value::as_object)
        .ok_or_else(|| ToolFailure::identity(&format!("falta `_meta[\"{IDENTITY_META_KEY}\"]`")))?;
    let field = |name: &str| identity.get(name).and_then(Value::as_str).unwrap_or_default();
    let tenant = TenantId::parse(field("tenantId")).map_err(|e| ToolFailure::identity(&e.to_string()))?;
    let subject = Subject::parse(field("subject")).map_err(|e| ToolFailure::identity(&e.to_string()))?;
    // Un requestId malformado no impide la llamada: solo se pierde la correlación.
    let correlation = CorrelationId::parse(field("requestId")).ok();
    Ok(Caller {
        principal: Principal { tenant, subject },
        correlation,
    })
}

#[cfg(test)]
mod tests {
    use rmcp::model::MetaObject;
    use serde_json::json;

    use super::*;

    fn meta(value: &Value) -> RequestMetaObject {
        RequestMetaObject(MetaObject(value.as_object().unwrap().clone()))
    }

    #[test]
    fn reads_the_gateway_identity() {
        let principal = caller_from(&meta(&json!({
            IDENTITY_META_KEY: { "tenantId": "acme", "subject": "ana@acme.dev", "subjectKind": "user", "requestId": "req-7" }
        })))
        .unwrap();
        assert_eq!(principal.principal.tenant.as_str(), "acme");
        assert_eq!(principal.principal.subject.as_str(), "ana@acme.dev");
        assert_eq!(principal.correlation.unwrap().as_str(), "req-7");
    }

    #[test]
    fn missing_or_malformed_identity_is_refused() {
        assert!(caller_from(&meta(&json!({}))).is_err());
        assert!(
            caller_from(&meta(
                &json!({ IDENTITY_META_KEY: { "tenantId": "../x", "subject": "a" } })
            ))
            .is_err()
        );
        assert!(caller_from(&meta(&json!({ IDENTITY_META_KEY: { "tenantId": "acme" } }))).is_err());
    }
}
