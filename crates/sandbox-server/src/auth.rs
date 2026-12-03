//! Credencial de servicio (ADR 0007): solo el MCP Gateway habla con el sandbox.
//!
//! La identidad del usuario viaja en `_meta` y el sandbox confía en ella **porque** la petición
//! trae una credencial que solo el gateway conoce. En la configuración solo hay hashes SHA-256.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct ServiceTokens(Arc<Vec<[u8; 32]>>);

impl ServiceTokens {
    pub fn new(hashes: Vec<[u8; 32]>) -> Self {
        Self(Arc::new(hashes))
    }

    /// Compara el hash de lo presentado con cada hash configurado, en tiempo constante.
    pub fn verify(&self, presented: &str) -> bool {
        let hash: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
        self.0
            .iter()
            .fold(false, |found, known| found | constant_time_eq(known, &hash))
    }
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// SHA-256 en hex de una credencial (para `agent-sandbox token hash`).
pub fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.trim().as_bytes()))
}

pub async fn require_service_token(
    State(tokens): State<ServiceTokens>,
    request: Request,
    next: Next,
) -> Response {
    let presented = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    match presented {
        Some(token) if tokens.verify(token) => next.run(request).await,
        _ => {
            tracing::warn!(path = %request.uri().path(), "petición sin credencial de servicio válida");
            (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, "Bearer")],
                "credencial de servicio requerida",
            )
                .into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_configured_tokens_are_accepted() {
        let known: [u8; 32] = Sha256::digest(b"sbx_secreto").into();
        let tokens = ServiceTokens::new(vec![known]);
        assert!(tokens.verify("sbx_secreto"));
        assert!(!tokens.verify("sbx_secret"));
        assert!(!tokens.verify(""));
        assert_eq!(
            hash_token("sbx_secreto\n"),
            hex::encode(known),
            "el hash ignora el salto de línea final"
        );
    }
}
