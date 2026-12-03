//! ABI `agent_sandbox_tools` con módulos WAT reales y un gateway falso (ADR 0009).
#![allow(clippy::unwrap_used)]

mod support;

use std::sync::{Arc, Mutex, OnceLock};

use async_trait::async_trait;
use sandbox_application::ports::{
    ExecutionJournal, JournalEntry, PortError, ToolGateway, ToolGatewayError, ToolInvocation, ToolReply,
    WasmEngine,
};
use sandbox_application::tools::{SessionScope, ToolSession};
use sandbox_domain::{ExecutionOutcome, Principal, Subject, TenantId, Termination, ToolName};
use sandbox_infrastructure::{EngineSettings, WasmtimeEngine};
use support::{job_for, wasm};

const REPLY: &str = r#"{"content":[{"type":"text","text":"3 issues"}]}"#;

fn engine() -> &'static WasmtimeEngine {
    static ENGINE: OnceLock<WasmtimeEngine> = OnceLock::new();
    ENGINE.get_or_init(|| WasmtimeEngine::new(EngineSettings::default()).unwrap())
}

#[derive(Default)]
struct FakeGateway(Mutex<Vec<ToolInvocation>>);

#[async_trait]
impl ToolGateway for FakeGateway {
    async fn call(&self, invocation: &ToolInvocation) -> Result<ToolReply, ToolGatewayError> {
        self.0.lock().unwrap().push(invocation.clone());
        Ok(ToolReply {
            is_error: false,
            body: REPLY.as_bytes().to_vec(),
        })
    }
}

#[derive(Default)]
struct Journal(Mutex<Vec<JournalEntry>>);

#[async_trait]
impl ExecutionJournal for Journal {
    async fn record(&self, entry: JournalEntry) -> Result<(), PortError> {
        self.0.lock().unwrap().push(entry);
        Ok(())
    }
}

/// Invitado que llama `github.search` con `{"q":"x"}`, lee el resultado en un búfer de
/// `capacity` bytes, lo escribe en stdout y sale con el código de estado de la llamada
/// (o `100 + |código|` si `read_result` falla). `name_ptr` permite apuntar fuera de memoria.
fn caller(name_ptr: &str, capacity: u32) -> String {
    format!(
        r#"(module
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $proc_exit (param i32)))
  (import "agent_sandbox_tools" "call" (func $call (param i32 i32 i32 i32 i32) (result i32)))
  (import "agent_sandbox_tools" "read_result" (func $read (param i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 1024) "github.search{{\22q\22:\22x\22}}")
  (func (export "_start")
    (local $status i32) (local $n i32)
    (local.set $status (call $call (i32.const {name_ptr}) (i32.const 13) (i32.const 1037) (i32.const 9) (i32.const 16)))
    (local.set $n (call $read (i32.const 2048) (i32.const {capacity})))
    (if (i32.lt_s (local.get $n) (i32.const 0))
      (then (call $proc_exit (i32.sub (i32.const 100) (local.get $n)))))
    (i32.store (i32.const 0) (i32.const 2048))
    (i32.store (i32.const 4) (local.get $n))
    (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
    (call $proc_exit (local.get $status))))"#
    )
}

fn principal() -> Principal {
    Principal {
        tenant: TenantId::parse("acme").unwrap(),
        subject: Subject::parse("tests").unwrap(),
    }
}

/// Ejecuta `wat` con una sesión real que concede `granted` contra el gateway falso.
async fn run(wat: &str, granted: &[&str]) -> (ExecutionOutcome, Arc<FakeGateway>, Arc<Journal>) {
    let gateway = Arc::new(FakeGateway::default());
    let journal = Arc::new(Journal::default());
    let mut job = job_for("acme", wasm(wat), |r| {
        r.capabilities.tools = granted.iter().map(|t| ToolName::parse(t).unwrap()).collect();
    });
    job.tools = ToolSession::new(
        gateway.clone(),
        journal.clone(),
        SessionScope {
            principal: principal(),
            execution_id: job.execution_id.clone(),
            correlation: None,
            granted: job.authorization.grant().tools().clone(),
            budget: job.authorization.limits().tool_calls,
        },
    );
    let outcome = engine().execute(job).await.unwrap();
    (outcome, gateway, journal)
}

#[tokio::test]
async fn a_guest_calls_a_granted_tool_and_reads_its_result() {
    let (outcome, gateway, journal) = run(&caller("1024", 4096), &["github.search"]).await;

    assert_eq!(outcome.termination, Termination::Exited { code: 0 });
    assert_eq!(outcome.stdout.lossy(), REPLY);
    assert_eq!(outcome.usage.tool_calls, 1);
    let invocations = gateway.0.lock().unwrap();
    assert_eq!(invocations[0].tool.as_str(), "github.search");
    assert_eq!(invocations[0].arguments, br#"{"q":"x"}"#);
    assert_eq!(journal.0.lock().unwrap().len(), 2, "pedido + completado");
}

#[tokio::test]
async fn an_ungranted_tool_is_answered_with_a_stable_error() {
    let (outcome, gateway, _) = run(&caller("1024", 4096), &[]).await;

    assert_eq!(outcome.termination, Termination::Exited { code: 2 }, "denied");
    let body: serde_json::Value = serde_json::from_str(&outcome.stdout.lossy()).unwrap();
    assert_eq!(body["error"], "denied");
    assert!(gateway.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_small_buffer_keeps_the_result_for_a_retry() {
    let (outcome, _, _) = run(&caller("1024", 8), &["github.search"]).await;
    assert_eq!(
        outcome.termination,
        Termination::Exited { code: 102 },
        "READ_BUFFER_TOO_SMALL"
    );
}

#[tokio::test]
async fn pointers_outside_guest_memory_are_rejected_without_trapping() {
    let (outcome, gateway, _) = run(&caller("1000000", 4096), &["github.search"]).await;

    assert_eq!(
        outcome.termination,
        Termination::Exited { code: 4 },
        "invalid_request"
    );
    assert!(gateway.0.lock().unwrap().is_empty());
}

#[test]
fn guests_may_import_the_tools_abi_but_not_the_accounting_functions() {
    let tools_only = caller("1024", 16);
    assert!(engine().validate(&wasm(&tools_only)).is_ok());

    let accounting = tools_only.replace(
        r#"(import "agent_sandbox_tools" "read_result""#,
        r#"(import "agent_sandbox" "verify_disk" (func $v)) (import "agent_sandbox_tools" "read_result""#,
    );
    assert!(engine().validate(&wasm(&accounting)).is_err());
}
