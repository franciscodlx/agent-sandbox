//! Cliente del MCP Gateway contra un gateway falso en 127.0.0.1 (ADR 0009).
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use sandbox_application::ports::{ToolGateway, ToolGatewayError, ToolInvocation};
use sandbox_domain::{CorrelationId, ExecutionId, Principal, Subject, TenantId, ToolName};
use sandbox_infrastructure::{GatewaySettings, McpGatewayTools, Secret, ServiceClient};
use serde_json::{Value, json};

/// `svc:s3cr3t` en base64.
const BASIC: &str = "Basic c3ZjOnMzY3IzdA==";

#[derive(Default)]
struct Fake {
    tokens_issued: AtomicUsize,
    /// Token que el gateway da por vencido (responde 401).
    expired: Mutex<Option<String>>,
    calls: Mutex<Vec<(HeaderMap, Value)>>,
}

async fn token(State(fake): State<Arc<Fake>>, headers: HeaderMap, body: String) -> Response {
    if headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) != Some(BASIC)
        || !body.contains("grant_type=client_credentials")
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let n = fake.tokens_issued.fetch_add(1, Ordering::SeqCst) + 1;
    axum::Json(json!({ "access_token": format!("tok-{n}"), "token_type": "Bearer", "expires_in": 3600 }))
        .into_response()
}

async fn mcp(State(fake): State<Arc<Fake>>, headers: HeaderMap, body: String) -> Response {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .trim_start_matches("Bearer ")
        .to_owned();
    if fake.expired.lock().unwrap().as_deref() == Some(bearer.as_str()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let request: Value = serde_json::from_str(&body).unwrap();
    fake.calls.lock().unwrap().push((headers, request.clone()));
    let tool = request["params"]["name"].as_str().unwrap_or_default();
    let result = |value: Value| json!({ "jsonrpc": "2.0", "id": request["id"], "result": value });
    match tool {
        "rate.limited" => StatusCode::TOO_MANY_REQUESTS.into_response(),
        "big.payload" => axum::Json(result(
            json!({ "content": [{ "type": "text", "text": "x".repeat(8192) }] }),
        ))
        .into_response(),
        "sse.stream" => (
            [(header::CONTENT_TYPE, "text/event-stream")],
            format!("event: message\ndata: {}\n\n", result(json!({ "content": [] }))),
        )
            .into_response(),
        _ => axum::Json(result(json!({
            "content": [{ "type": "text", "text": "ok" }],
            "structuredContent": { "echo": request["params"]["arguments"] },
            "isError": false,
        })))
        .into_response(),
    }
}

async fn start() -> (McpGatewayTools, Arc<Fake>) {
    let fake = Arc::new(Fake::default());
    let app = Router::new()
        .route("/token", post(token))
        .route("/mcp", post(mcp))
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let clients = BTreeMap::from([(
        TenantId::parse("acme").unwrap(),
        ServiceClient {
            client_id: "svc".into(),
            client_secret: Secret::new("s3cr3t"),
        },
    )]);
    let client = McpGatewayTools::new(GatewaySettings {
        base_url: format!("http://{address}"),
        call_timeout: Duration::from_secs(5),
        max_response_bytes: 4096,
        clients,
    })
    .unwrap();
    (client, fake)
}

fn invocation(tenant: &str, tool: &str, arguments: &str, sequence: u64) -> ToolInvocation {
    ToolInvocation {
        principal: Principal {
            tenant: TenantId::parse(tenant).unwrap(),
            subject: Subject::parse("usr_carol").unwrap(),
        },
        execution_id: ExecutionId::parse("exec-0001").unwrap(),
        correlation: Some(CorrelationId::parse("gw-req-1").unwrap()),
        sequence,
        tool: ToolName::parse(tool).unwrap(),
        arguments: arguments.as_bytes().to_vec(),
    }
}

#[tokio::test]
async fn a_call_carries_the_service_token_the_trace_id_and_the_origin() {
    let (client, fake) = start().await;

    let reply = client
        .call(&invocation(
            "acme",
            "finance.get_invoice",
            r#"{"invoiceId":"INV-1"}"#,
            1,
        ))
        .await
        .unwrap();
    client
        .call(&invocation("acme", "finance.get_invoice", "{}", 2))
        .await
        .unwrap();

    assert!(!reply.is_error);
    let body: Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(body["structuredContent"]["echo"]["invoiceId"], "INV-1");
    assert_eq!(
        fake.tokens_issued.load(Ordering::SeqCst),
        1,
        "el token se reutiliza"
    );

    let calls = fake.calls.lock().unwrap();
    let (headers, request) = &calls[0];
    assert_eq!(headers["x-request-id"], "exec-0001.t1");
    assert_eq!(headers[header::AUTHORIZATION], "Bearer tok-1");
    assert_eq!(request["method"], "tools/call");
    let origin = &request["params"]["_meta"]["io.agent-sandbox/origin"];
    assert_eq!(origin["executionId"], "exec-0001");
    assert_eq!(origin["correlationId"], "gw-req-1");
    assert_eq!(origin["subject"], "usr_carol");
}

#[tokio::test]
async fn an_expired_token_is_renewed_once() {
    let (client, fake) = start().await;
    client.call(&invocation("acme", "a.b", "{}", 1)).await.unwrap();
    *fake.expired.lock().unwrap() = Some("tok-1".into());

    client.call(&invocation("acme", "a.b", "{}", 2)).await.unwrap();

    assert_eq!(fake.tokens_issued.load(Ordering::SeqCst), 2);
    assert_eq!(
        fake.calls.lock().unwrap().len(),
        2,
        "la llamada con 401 no se ejecutó"
    );
}

#[tokio::test]
async fn failures_are_classified_without_leaking_into_the_guest() {
    let (client, _) = start().await;

    assert_eq!(
        client.call(&invocation("acme", "rate.limited", "{}", 1)).await,
        Err(ToolGatewayError::RateLimited)
    );
    assert!(matches!(
        client.call(&invocation("acme", "big.payload", "{}", 2)).await,
        Err(ToolGatewayError::Unavailable(m)) if m.contains("4096")
    ));
    assert!(matches!(
        client.call(&invocation("acme", "a.b", "[1,2]", 3)).await,
        Err(ToolGatewayError::InvalidArguments(_))
    ));
    assert!(matches!(
        client.call(&invocation("globex", "a.b", "{}", 4)).await,
        Err(ToolGatewayError::Unavailable(m)) if m.contains("globex")
    ));
}

#[tokio::test]
async fn streamed_responses_are_understood() {
    let (client, _) = start().await;
    let reply = client
        .call(&invocation("acme", "sse.stream", "{}", 1))
        .await
        .unwrap();
    assert_eq!(reply.body, br#"{"content":[]}"#);
}

#[tokio::test]
async fn an_unreachable_gateway_is_unavailable_not_a_crash() {
    let client = McpGatewayTools::new(GatewaySettings {
        base_url: "http://127.0.0.1:9".into(),
        call_timeout: Duration::from_millis(500),
        max_response_bytes: 1024,
        clients: BTreeMap::from([(
            TenantId::parse("acme").unwrap(),
            ServiceClient {
                client_id: "svc".into(),
                client_secret: Secret::new("x"),
            },
        )]),
    })
    .unwrap();
    assert!(matches!(
        client.call(&invocation("acme", "a.b", "{}", 1)).await,
        Err(ToolGatewayError::Unavailable(_))
    ));
}
