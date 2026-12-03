//! Cliente del MCP Gateway para las herramientas del invitado (ADR 0009).
//!
//! - **Identidad:** un cliente de servicio OAuth (`client_credentials`) **por tenant**. El
//!   gateway emite tokens atados a ese tenant y aplica el rol del cliente: aunque el sandbox se
//!   equivocara de tenant, el gateway no le daría herramientas ajenas.
//! - **Protocolo:** `tools/call` JSON-RPC sobre Streamable HTTP sin sesión (el gateway es
//!   stateless, ADR 004 del gateway). Respuesta JSON o SSE con un único evento.
//! - **Trazabilidad:** `X-Request-Id: <ejecución>.t<n>`, que el gateway guarda como `requestId` en
//!   su auditoría; en `_meta` viaja el origen (ejecución, correlación y sujeto) como contexto; y
//!   `traceparent` (W3C) con la traza en curso (ADR 0010).
//! - **Sin reintentos** de `tools/call` (las herramientas pueden no ser idempotentes), salvo un
//!   401: con el token vencido el gateway no ejecutó nada, así que se renueva y se repite una vez.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use reqwest::{StatusCode, header};
use sandbox_application::ports::{ToolGateway, ToolGatewayError, ToolInvocation, ToolReply};
use sandbox_domain::{CorrelationId, TenantId};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tracing::Instrument as _;

/// Versión del protocolo MCP que habla este cliente.
const MCP_PROTOCOL_VERSION: &str = "2025-06-18";
/// Clave `_meta` con el origen de la llamada (contexto para el gateway y sus upstreams).
pub const ORIGIN_META_KEY: &str = "io.agent-sandbox/origin";
/// Scope mínimo: invocar herramientas. No pide `tools:read` ni administración.
const SCOPE: &str = "tools:call";
/// Margen para renovar el token antes de que venza.
const TOKEN_SKEW: Duration = Duration::from_secs(30);

/// Secreto que no aparece en `Debug` ni en logs.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<oculto>)")
    }
}

/// Cliente de servicio del gateway con el que actúa un tenant.
#[derive(Debug, Clone)]
pub struct ServiceClient {
    pub client_id: String,
    pub client_secret: Secret,
}

/// Ajustes de la conexión al gateway.
#[derive(Debug, Clone)]
pub struct GatewaySettings {
    /// URL base del gateway (sin `/mcp`), p. ej. `http://gateway:7400`.
    pub base_url: String,
    /// Tiempo máximo de cada petición HTTP. El tiempo real de la ejecución sigue mandando.
    pub call_timeout: Duration,
    /// Tamaño máximo de la respuesta de una herramienta.
    pub max_response_bytes: usize,
    pub clients: BTreeMap<TenantId, ServiceClient>,
}

impl GatewaySettings {
    fn endpoint(&self, path: &str) -> String {
        format!("{}{path}", self.base_url.trim_end_matches('/'))
    }
}

/// Adaptador de [`ToolGateway`] sobre HTTP.
#[derive(Debug)]
pub struct McpGatewayTools {
    http: reqwest::Client,
    settings: GatewaySettings,
    tokens: Mutex<HashMap<TenantId, CachedToken>>,
}

#[derive(Debug, Clone)]
struct CachedToken {
    value: Secret,
    renew_at: Instant,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
}

impl McpGatewayTools {
    pub fn new(settings: GatewaySettings) -> Result<Self, ToolGatewayError> {
        let http = reqwest::Client::builder()
            .timeout(settings.call_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| ToolGatewayError::Unavailable(format!("cliente HTTP: {}", chain(&e))))?;
        Ok(Self {
            http,
            settings,
            tokens: Mutex::new(HashMap::new()),
        })
    }

    /// Token del cliente de servicio del tenant (en caché hasta poco antes de vencer).
    async fn token(&self, tenant: &TenantId, renew: bool) -> Result<Secret, ToolGatewayError> {
        let mut tokens = self.tokens.lock().await;
        if !renew
            && let Some(cached) = tokens.get(tenant)
            && Instant::now() < cached.renew_at
        {
            return Ok(cached.value.clone());
        }
        let client = self.settings.clients.get(tenant).ok_or_else(|| {
            ToolGatewayError::Unavailable(format!(
                "el tenant {tenant} no tiene cliente de servicio en [gateway]"
            ))
        })?;
        let response = self
            .http
            .post(self.settings.endpoint("/token"))
            .basic_auth(&client.client_id, Some(client.client_secret.expose()))
            .form(&[("grant_type", "client_credentials"), ("scope", SCOPE)])
            .send()
            .await
            .map_err(|e| unavailable("token", &e))?;
        let status = response.status();
        if !status.is_success() {
            return Err(ToolGatewayError::Unavailable(format!(
                "el gateway rechazó las credenciales de servicio de {tenant} ({status})"
            )));
        }
        let token: TokenResponse = response.json_bounded(64 * 1024).await?;
        let lifetime = Duration::from_secs(token.expires_in.unwrap_or(300));
        let cached = CachedToken {
            value: Secret::new(token.access_token),
            renew_at: Instant::now() + lifetime.saturating_sub(TOKEN_SKEW),
        };
        tokens.insert(tenant.clone(), cached.clone());
        Ok(cached.value)
    }

    async fn post_call(
        &self,
        invocation: &ToolInvocation,
        body: &Value,
        token: &Secret,
    ) -> Result<reqwest::Response, ToolGatewayError> {
        let mut request = self
            .http
            .post(self.settings.endpoint("/mcp"))
            .bearer_auth(token.expose())
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("mcp-protocol-version", MCP_PROTOCOL_VERSION)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.to_string());
        if let Some(id) = request_id(invocation) {
            request = request.header("x-request-id", id);
        }
        for (name, value) in crate::telemetry::trace_headers() {
            request = request.header(name, value);
        }
        request.send().await.map_err(|e| unavailable("tools/call", &e))
    }
}

#[async_trait]
impl ToolGateway for McpGatewayTools {
    async fn call(&self, invocation: &ToolInvocation) -> Result<ToolReply, ToolGatewayError> {
        let span = tracing::info_span!(
            "gateway.tools_call",
            tool = %invocation.tool,
            sequence = invocation.sequence,
            outcome = tracing::field::Empty,
        );
        let result = self.call_inner(invocation).instrument(span.clone()).await;
        span.record(
            "outcome",
            match &result {
                Ok(reply) if reply.is_error => "tool_error",
                Ok(_) => "ok",
                Err(ToolGatewayError::InvalidArguments(_)) => "invalid_arguments",
                Err(ToolGatewayError::RateLimited) => "rate_limited",
                Err(ToolGatewayError::Unavailable(_)) => "unavailable",
            },
        );
        result
    }
}

impl McpGatewayTools {
    async fn call_inner(&self, invocation: &ToolInvocation) -> Result<ToolReply, ToolGatewayError> {
        let arguments: Value = serde_json::from_slice(&invocation.arguments)
            .map_err(|e| ToolGatewayError::InvalidArguments(format!("no son JSON: {e}")))?;
        if !arguments.is_object() {
            return Err(ToolGatewayError::InvalidArguments(
                "deben ser un objeto JSON".into(),
            ));
        }
        let body = rpc_body(invocation, &arguments);
        let tenant = &invocation.principal.tenant;

        let mut response = self
            .post_call(invocation, &body, &self.token(tenant, false).await?)
            .await?;
        if response.status() == StatusCode::UNAUTHORIZED {
            response = self
                .post_call(invocation, &body, &self.token(tenant, true).await?)
                .await?;
        }
        match response.status() {
            StatusCode::TOO_MANY_REQUESTS => return Err(ToolGatewayError::RateLimited),
            status if !status.is_success() => {
                return Err(ToolGatewayError::Unavailable(format!(
                    "tools/call respondió {status}"
                )));
            }
            _ => {}
        }
        let is_sse = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/event-stream"));
        let raw = response.bounded_bytes(self.settings.max_response_bytes).await?;
        let message = if is_sse { first_sse_data(&raw)? } else { raw };
        to_reply(&message)
    }
}

/// Cuerpo JSON-RPC de `tools/call` con el origen en `_meta`.
fn rpc_body(invocation: &ToolInvocation, arguments: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": invocation.sequence,
        "method": "tools/call",
        "params": {
            "name": invocation.tool.as_str(),
            "arguments": arguments,
            "_meta": {
                ORIGIN_META_KEY: {
                    "executionId": invocation.execution_id.as_str(),
                    "sequence": invocation.sequence,
                    "correlationId": invocation.correlation.as_ref().map(CorrelationId::as_str),
                    "subject": invocation.principal.subject.as_str(),
                }
            }
        }
    })
}

/// `<ejecución>.t<n>` si cumple el formato que el gateway acepta (`[A-Za-z0-9._-]{8,128}`).
fn request_id(invocation: &ToolInvocation) -> Option<String> {
    let id = format!("{}.t{}", invocation.execution_id, invocation.sequence);
    let valid = (8..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    valid.then_some(id)
}

/// Primer evento `data:` de un flujo SSE (el gateway responde un único mensaje).
fn first_sse_data(raw: &[u8]) -> Result<Vec<u8>, ToolGatewayError> {
    let text = std::str::from_utf8(raw).map_err(|_| malformed("SSE no UTF-8"))?;
    let data: Vec<&str> = text
        .lines()
        .skip_while(|line| !line.starts_with("data:"))
        .take_while(|line| line.starts_with("data:"))
        .map(|line| line["data:".len()..].trim_start())
        .collect();
    if data.is_empty() {
        return Err(malformed("SSE sin datos"));
    }
    Ok(data.join("\n").into_bytes())
}

/// Traduce la respuesta JSON-RPC. Un error JSON-RPC (p. ej. herramienta desconocida) llega al
/// invitado como resultado `isError`, con el mensaje del gateway.
fn to_reply(message: &[u8]) -> Result<ToolReply, ToolGatewayError> {
    let value: Value = serde_json::from_slice(message).map_err(|_| malformed("JSON-RPC ilegible"))?;
    if let Some(result) = value.get("result") {
        let is_error = result.get("isError").and_then(Value::as_bool).unwrap_or(false);
        let body = serde_json::to_vec(result).map_err(|_| malformed("resultado ilegible"))?;
        return Ok(ToolReply { is_error, body });
    }
    if let Some(error) = value.get("error") {
        let text = error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("error del gateway");
        let body = json!({ "isError": true, "content": [{ "type": "text", "text": text }] });
        return Ok(ToolReply {
            is_error: true,
            body: serde_json::to_vec(&body).map_err(|_| malformed("error ilegible"))?,
        });
    }
    Err(malformed("respuesta sin result ni error"))
}

/// Mensaje con sus causas (`reqwest` solo muestra la de más arriba).
fn chain(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}

fn malformed(what: &str) -> ToolGatewayError {
    ToolGatewayError::Unavailable(format!("respuesta inválida del gateway: {what}"))
}

fn unavailable(what: &str, error: &reqwest::Error) -> ToolGatewayError {
    let kind = if error.is_timeout() {
        "timeout"
    } else if error.is_connect() {
        "sin conexión"
    } else {
        "error HTTP"
    };
    ToolGatewayError::Unavailable(format!("{what}: {kind}"))
}

/// Lectura de cuerpos con tope: una herramienta no puede agotar la memoria del host.
trait BoundedBody {
    async fn bounded_bytes(self, max: usize) -> Result<Vec<u8>, ToolGatewayError>;
    async fn json_bounded<T: serde::de::DeserializeOwned>(self, max: usize) -> Result<T, ToolGatewayError>;
}

impl BoundedBody for reqwest::Response {
    async fn bounded_bytes(mut self, max: usize) -> Result<Vec<u8>, ToolGatewayError> {
        let too_large = || ToolGatewayError::Unavailable(format!("respuesta de más de {max} bytes"));
        if self
            .content_length()
            .is_some_and(|length| usize::try_from(length).map_or(true, |length| length > max))
        {
            return Err(too_large());
        }
        let mut body = Vec::new();
        while let Some(chunk) = self.chunk().await.map_err(|e| unavailable("lectura", &e))? {
            if body.len() + chunk.len() > max {
                return Err(too_large());
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    async fn json_bounded<T: serde::de::DeserializeOwned>(self, max: usize) -> Result<T, ToolGatewayError> {
        let raw = self.bounded_bytes(max).await?;
        serde_json::from_slice(&raw).map_err(|_| malformed("JSON ilegible"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_pass_through_and_rpc_errors_become_tool_errors() {
        let ok = to_reply(br#"{"jsonrpc":"2.0","id":1,"result":{"content":[],"isError":false}}"#).unwrap();
        assert!(!ok.is_error);
        assert_eq!(ok.body, br#"{"content":[],"isError":false}"#);

        let failed = to_reply(br#"{"jsonrpc":"2.0","id":1,"result":{"content":[],"isError":true}}"#).unwrap();
        assert!(failed.is_error);

        let rpc =
            to_reply(br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"Tool x not found"}}"#)
                .unwrap();
        assert!(rpc.is_error);
        assert!(String::from_utf8(rpc.body).unwrap().contains("Tool x not found"));

        assert!(to_reply(b"<html>").is_err());
    }

    #[test]
    fn sse_responses_yield_their_data_event() {
        let raw = b"event: message\ndata: {\"result\":{}}\n\n";
        assert_eq!(first_sse_data(raw).unwrap(), br#"{"result":{}}"#);
        assert!(first_sse_data(b"event: ping\n\n").is_err());
    }

    #[test]
    fn secrets_do_not_leak_through_debug() {
        let client = ServiceClient {
            client_id: "svc".into(),
            client_secret: Secret::new("s3cr3t"),
        };
        assert!(!format!("{client:?}").contains("s3cr3t"));
    }
}
