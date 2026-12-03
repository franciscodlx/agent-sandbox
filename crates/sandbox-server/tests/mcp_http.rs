//! El servidor completo (HTTP → MCP → casos de uso → Wasmtime) sin red: `tower::oneshot`
//! sobre el router, con configuración y datos en directorios temporales.
#![allow(clippy::unwrap_used)]

use axum::Router;
use axum::body::Body;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use sandbox_infrastructure::SandboxConfig;
use sandbox_server::auth::{ServiceTokens, hash_token};
use sandbox_server::{http_settings, router, services};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt as _;

const TOKEN: &str = "sbx_test_token";

/// Intérprete de juguete: imprime su script (`/runtime/src/main.toy`, primer preopen).
const TOY: &str = r#"(module
  (import "wasi_snapshot_preview1" "path_open" (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 100) "main.toy")
  (func (export "_start")
    (drop (call $path_open (i32.const 3) (i32.const 1) (i32.const 100) (i32.const 8) (i32.const 0)
      (i64.const 2) (i64.const 2) (i32.const 0) (i32.const 512)))
    (i32.store (i32.const 0) (i32.const 1024))
    (i32.store (i32.const 4) (i32.const 1024))
    (drop (call $fd_read (i32.load (i32.const 512)) (i32.const 0) (i32.const 1) (i32.const 8)))
    (i32.store (i32.const 4) (i32.load (i32.const 8)))
    (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#;

struct Server {
    app: Router,
    data: TempDir,
}

impl Server {
    async fn start() -> Self {
        let data = tempfile::tempdir().unwrap();
        let toy = wat::parse_str(TOY).unwrap();
        std::fs::write(data.path().join("toy.wasm"), &toy).unwrap();
        let toy_sha = sandbox_infrastructure::digest_of(&toy).to_string();
        let toy_sha = toy_sha.trim_start_matches("sha256:");
        let text = format!(
            r#"
[server]
service_token_sha256 = ["{hash}"]
[storage]
data_dir = "data"
journal_fsync = false
[[runtimes]]
name = "toy"
version = "0.1"
module = "toy.wasm"
sha256 = "{toy_sha}"
argv = ["toy"]
source = "/runtime/src/main.toy"
[[tenants]]
id = "acme"
limits.defaults = {{ memory_mib = 16, fuel = 10000000, wall_ms = 2000, output_kib = 64, disk_mib = 1 }}
limits.ceiling  = {{ memory_mib = 32, fuel = 10000000, wall_ms = 2000, output_kib = 64, disk_mib = 1 }}
capabilities = {{ workspace = true, runtimes = ["toy"] }}
[[tenants]]
id = "globex"
limits.defaults = {{ memory_mib = 16, fuel = 10000000, wall_ms = 2000, output_kib = 64, disk_mib = 1 }}
limits.ceiling  = {{ memory_mib = 16, fuel = 10000000, wall_ms = 2000, output_kib = 64, disk_mib = 1 }}
"#,
            hash = hash_token(TOKEN)
        );
        let config = SandboxConfig::parse(&text, data.path()).unwrap();
        let app = router(
            services(&config).await.unwrap(),
            ServiceTokens::new(config.service_token_hashes.clone()),
            &http_settings(&config),
        );
        Self { app, data }
    }

    async fn post(&self, token: Option<&str>, body: &Value) -> (StatusCode, Value) {
        let mut request = Request::post("/mcp")
            .header("host", "localhost")
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("mcp-protocol-version", "2025-06-18");
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        let response = self
            .app
            .clone()
            .oneshot(request.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    /// `tools/call` como lo haría el gateway: credencial + identidad en `_meta`.
    async fn call(&self, tenant: &str, tool: &str, arguments: Value) -> Value {
        let body = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": tool, "arguments": arguments,
                        "_meta": { "io.mcp-gateway/identity": { "tenantId": tenant, "subject": "agente@tests", "requestId": "gw-req-77" } } }
        });
        let (status, response) = self.post(Some(TOKEN), &body).await;
        assert_eq!(status, StatusCode::OK, "{response}");
        response["result"].clone()
    }

    async fn upload(&self, tenant: &str, wat: &str) -> String {
        let wasm = BASE64.encode(wat::parse_str(wat).unwrap());
        let result = self
            .call(tenant, "upload_module", json!({ "wasm_base64": wasm }))
            .await;
        assert_eq!(result["isError"], false, "{result}");
        result["structuredContent"]["module"].as_str().unwrap().to_owned()
    }
}

/// Lee stdin y lo copia a stdout y a `/work/eco.txt` (fd 3 = espacio de trabajo).
const ECHO: &str = r#"(module
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 900) "eco.txt")
  (func (export "_start")
    (i32.store (i32.const 0) (i32.const 1024)) (i32.store (i32.const 4) (i32.const 512))
    (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
    (i32.store (i32.const 4) (i32.load (i32.const 8)))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
    (drop (call $open (i32.const 3) (i32.const 0) (i32.const 900) (i32.const 7) (i32.const 9)
      (i64.const 0x1FFFFFFF) (i64.const 0x1FFFFFFF) (i32.const 0) (i32.const 16)))
    (drop (call $write (i32.load (i32.const 16)) (i32.const 0) (i32.const 1) (i32.const 8)))))"#;

const SPIN: &str = r#"(module (memory (export "memory") 1) (func (export "_start") (loop (br 0))))"#;

#[tokio::test]
async fn requests_without_the_service_credential_never_reach_the_tools() {
    let server = Server::start().await;
    let list = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
    assert_eq!(server.post(None, &list).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        server.post(Some("sbx_adivinado"), &list).await.0,
        StatusCode::UNAUTHORIZED
    );

    let (status, body) = server.post(Some(TOKEN), &list).await;
    assert_eq!(status, StatusCode::OK);
    let mut names: Vec<_> = body["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].clone())
        .collect();
    names.sort_by_key(ToString::to_string);
    assert_eq!(names, ["describe_policy", "run", "upload_module"]);
}

#[tokio::test]
async fn upload_and_run_with_workspace_returns_output_and_artifacts() {
    let server = Server::start().await;
    let module = server.upload("acme", ECHO).await;
    assert_eq!(
        server.upload("acme", ECHO).await,
        module,
        "subir dos veces es idempotente"
    );

    let result = server
        .call(
            "acme",
            "run",
            json!({ "module": module, "stdin": "hola sandbox", "capabilities": { "workspace": "/work" } }),
        )
        .await;

    assert_eq!(result["isError"], false, "{result}");
    let out = &result["structuredContent"];
    assert_eq!(out["succeeded"], true);
    assert_eq!(out["stdout"]["content"], "hola sandbox");
    assert_eq!(out["artifacts"][0]["path"], "eco.txt");
    assert_eq!(out["artifacts"][0]["content"], "hola sandbox");
    assert!(out["execution_id"].as_str().unwrap().len() >= 32);
}

#[tokio::test]
async fn exhausting_a_limit_is_a_successful_call_with_the_termination() {
    let server = Server::start().await;
    let module = server.upload("acme", SPIN).await;
    let result = server
        .call(
            "acme",
            "run",
            json!({ "module": module, "limits": { "fuel": 5000 } }),
        )
        .await;

    assert_eq!(
        result["isError"], false,
        "el agente recibe el resultado, no un error"
    );
    let termination = &result["structuredContent"]["termination"];
    assert_eq!(termination["kind"], "limit_exceeded");
    assert_eq!(termination["limit"], "fuel");
}

#[tokio::test]
async fn policy_denials_list_every_violation_with_a_stable_code() {
    let server = Server::start().await;
    let module = server.upload("acme", SPIN).await;
    let result = server
        .call("acme", "run", json!({ "module": module, "limits": { "memory_mib": 999 }, "capabilities": { "wall_clock": true, "random": true, "tools": ["finance.approve_payment"] } }))
        .await;

    assert_eq!(result["isError"], true);
    let error = &result["structuredContent"]["error"];
    assert_eq!(error["code"], "policy_denied");
    assert_eq!(error["details"].as_array().unwrap().len(), 4, "{error}");
    assert!(
        error["details"].to_string().contains("finance.approve_payment"),
        "una herramienta no permitida se nombra: {error}"
    );
}

#[tokio::test]
async fn tenants_cannot_use_each_others_modules() {
    let server = Server::start().await;
    let module = server.upload("acme", SPIN).await;
    let result = server.call("globex", "run", json!({ "module": module })).await;
    assert_eq!(result["structuredContent"]["error"]["code"], "module_not_found");
}

#[tokio::test]
async fn identity_is_required_and_unknown_tenants_get_nothing() {
    let server = Server::start().await;
    let no_identity = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                              "params": { "name": "describe_policy", "arguments": {} } });
    let (_, body) = server.post(Some(TOKEN), &no_identity).await;
    assert_eq!(
        body["result"]["structuredContent"]["error"]["code"],
        "identity_required"
    );

    let result = server.call("initech", "describe_policy", json!({})).await;
    assert_eq!(result["structuredContent"]["error"]["code"], "no_policy");
}

#[tokio::test]
async fn invalid_inputs_are_reported_together() {
    let server = Server::start().await;
    let result = server
        .call("acme", "run", json!({ "module": "nope", "files": [{ "path": "../x", "content": "" }], "capabilities": { "workspace": "work" } }))
        .await;
    let error = &result["structuredContent"]["error"];
    assert_eq!(error["code"], "invalid_input");
    assert_eq!(error["details"].as_array().unwrap().len(), 3, "{error}");
}

#[tokio::test]
async fn every_call_is_audited_without_content() {
    let server = Server::start().await;
    let module = server.upload("acme", ECHO).await;
    server
        .call("acme", "run", json!({ "module": module, "stdin": "dato-confidencial", "capabilities": { "workspace": "/work" } }))
        .await;

    let journal = std::fs::read_to_string(server.data.path().join("data/journal.jsonl")).unwrap();
    let events: Vec<String> = journal
        .lines()
        .map(|line| {
            serde_json::from_str::<Value>(line).unwrap()["event"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(events, ["module_stored", "started", "finished"]);
    for line in journal.lines() {
        let event: Value = serde_json::from_str(line).unwrap();
        assert_eq!(
            event["correlation_id"], "gw-req-77",
            "cada evento se cruza con la auditoría del gateway"
        );
    }
    assert!(!journal.contains("dato-confidencial"));
}

#[tokio::test]
async fn a_script_runs_without_uploading_anything() {
    let server = Server::start().await;

    let policy = server.call("acme", "describe_policy", json!({})).await;
    assert_eq!(
        policy["structuredContent"]["runtimes"],
        json!([{ "name": "toy", "version": "0.1" }])
    );

    let result = server
        .call(
            "acme",
            "run",
            json!({ "script": { "runtime": "toy", "source": "print('hola')\n" } }),
        )
        .await;
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(
        result["structuredContent"]["stdout"]["content"],
        "print('hola')\n"
    );

    let denied = server
        .call(
            "globex",
            "run",
            json!({ "script": { "runtime": "toy", "source": "x" } }),
        )
        .await;
    assert_eq!(denied["structuredContent"]["error"]["code"], "policy_denied");

    let both = server
        .call("acme", "run", json!({ "module": format!("sha256:{}", "a".repeat(64)), "script": { "runtime": "toy", "source": "x" } }))
        .await;
    assert_eq!(both["structuredContent"]["error"]["code"], "invalid_input");
}
