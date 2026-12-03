//! Identidad de quien llama, tal como la propaga el MCP Gateway (ADR 0007).
//!
//! El gateway autentica al usuario/agente (OAuth 2.1), lo autoriza para la herramienta y envía
//! su identidad en `_meta["io.mcp-gateway/identity"]`. El sandbox la acepta **solo** porque la
//! petición trae la credencial de servicio del gateway (ver `auth.rs`): sin ella, ni siquiera
//! se llega aquí.

use rmcp::model::RequestMetaObject;
use sandbox_domain::{Principal, Subject, TenantId};
use serde_json::Value;

use super::errors::ToolFailure;

/// Clave de `_meta` con la identidad (la misma que usa `McpUpstreamInvoker` del gateway).
pub const IDENTITY_META_KEY: &str = "io.mcp-gateway/identity";

pub fn principal_from(meta: &RequestMetaObject) -> Result<Principal, ToolFailure> {
    let identity = meta
        .get(IDENTITY_META_KEY)
        .and_then(Value::as_object)
        .ok_or_else(|| ToolFailure::identity(&format!("falta `_meta[\"{IDENTITY_META_KEY}\"]`")))?;
    let field = |name: &str| identity.get(name).and_then(Value::as_str).unwrap_or_default();
    let tenant = TenantId::parse(field("tenantId")).map_err(|e| ToolFailure::identity(&e.to_string()))?;
    let subject = Subject::parse(field("subject")).map_err(|e| ToolFailure::identity(&e.to_string()))?;
    Ok(Principal { tenant, subject })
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
        let principal = principal_from(&meta(&json!({
            IDENTITY_META_KEY: { "tenantId": "acme", "subject": "ana@acme.dev", "subjectKind": "user" }
        })))
        .unwrap();
        assert_eq!(principal.tenant.as_str(), "acme");
        assert_eq!(principal.subject.as_str(), "ana@acme.dev");
    }

    #[test]
    fn missing_or_malformed_identity_is_refused() {
        assert!(principal_from(&meta(&json!({}))).is_err());
        assert!(
            principal_from(&meta(
                &json!({ IDENTITY_META_KEY: { "tenantId": "../x", "subject": "a" } })
            ))
            .is_err()
        );
        assert!(principal_from(&meta(&json!({ IDENTITY_META_KEY: { "tenantId": "acme" } }))).is_err());
    }
}
