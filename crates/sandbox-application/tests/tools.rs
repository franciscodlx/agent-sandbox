//! Herramientas del invitado: concesión, presupuesto y auditoría de cada llamada (ADR 0009).
#![allow(clippy::unwrap_used)]

mod support;

use std::sync::Arc;

use sandbox_application::ports::JournalEntry;
use sandbox_application::tools::{MAX_ARGUMENT_BYTES, ToolResponse, ToolStatus};
use sandbox_domain::{CorrelationId, LimitPolicy, ResourceLimits, SandboxPolicy, ToolName};
use support::{
    MemoryPolicies, RecordingJournal, ScriptedEngine, WASM, World, ok_outcome, principal, request,
};

fn tool(name: &str) -> ToolName {
    ToolName::parse(name).unwrap()
}

/// Política con dos herramientas permitidas y presupuesto de 3 llamadas por defecto.
fn policy() -> SandboxPolicy {
    let defaults = ResourceLimits {
        memory_bytes: 16 << 20,
        fuel: 1_000_000,
        wall_time: std::time::Duration::from_secs(1),
        output_bytes: 64 << 10,
        disk_bytes: 1 << 20,
        tool_calls: 3,
    };
    let limits = LimitPolicy::new(
        defaults,
        ResourceLimits {
            tool_calls: 10,
            ..defaults
        },
    )
    .unwrap();
    SandboxPolicy::deny_all(limits)
        .allow_tool(tool("finance.get_invoice"))
        .allow_tool(tool("finance.fail"))
        .allow_tool(tool("finance.down"))
}

/// Ejecuta con las herramientas `granted` pedidas y el guion de llamadas del motor.
async fn run(engine: ScriptedEngine, journal: RecordingJournal, granted: &[&str]) -> World {
    let world = World::new(MemoryPolicies::default().with("acme", policy()), engine, journal);
    let digest = world
        .uploader(1024)
        .upload(&principal("acme"), None, Arc::from(WASM))
        .await
        .unwrap();
    let mut req = request(principal("acme"), digest);
    req.correlation = Some(CorrelationId::parse("gw-req-9").unwrap());
    req.capabilities.tools = granted.iter().map(|name| tool(name)).collect();
    world.runner().run(req).await.unwrap();
    world
}

fn statuses(world: &World) -> Vec<ToolStatus> {
    world
        .engine
        .tool_responses
        .lock()
        .unwrap()
        .iter()
        .map(ToolResponse::status)
        .collect()
}

#[tokio::test]
async fn a_granted_tool_reaches_the_gateway_with_the_execution_identity() {
    let engine = ScriptedEngine::returning(Ok(ok_outcome("")))
        .calling("finance.get_invoice", r#"{"invoiceId":"INV-1"}"#);
    let world = run(engine, RecordingJournal::default(), &["finance.get_invoice"]).await;

    assert_eq!(statuses(&world), [ToolStatus::Ok]);
    let invocations = world.gateway.invocations.lock().unwrap();
    assert_eq!(invocations.len(), 1);
    let call = &invocations[0];
    assert_eq!(call.principal, principal("acme"));
    assert_eq!(call.execution_id.as_str(), "exec-1");
    assert_eq!(call.correlation.as_ref().unwrap().as_str(), "gw-req-9");
    assert_eq!(call.sequence, 1);
    assert_eq!(call.arguments, br#"{"invoiceId":"INV-1"}"#);
    assert_eq!(
        world.journal_kinds(),
        [
            "stored",
            "started",
            "tool_requested",
            "tool_completed",
            "finished"
        ]
    );
}

#[tokio::test]
async fn tools_are_denied_by_default_even_if_the_policy_allows_them() {
    // La política permite `finance.get_invoice`, pero esta ejecución no la pidió.
    let engine = ScriptedEngine::returning(Ok(ok_outcome(""))).calling("finance.get_invoice", "{}");
    let world = run(engine, RecordingJournal::default(), &[]).await;

    assert_eq!(statuses(&world), [ToolStatus::Denied]);
    assert!(
        world.gateway.invocations.lock().unwrap().is_empty(),
        "no sale del sandbox"
    );
    assert_eq!(
        world.journal_kinds(),
        ["stored", "started", "tool_denied", "finished"],
        "el intento queda auditado"
    );
}

#[tokio::test]
async fn every_attempt_counts_against_the_budget() {
    let engine = ScriptedEngine::returning(Ok(ok_outcome("")))
        .calling("finance.secret", "{}") // negada: cuenta igual
        .calling("finance.get_invoice", "{}")
        .calling("finance.get_invoice", "{}")
        .calling("finance.get_invoice", "{}");
    let world = run(engine, RecordingJournal::default(), &["finance.get_invoice"]).await;

    assert_eq!(
        statuses(&world),
        [
            ToolStatus::Denied,
            ToolStatus::Ok,
            ToolStatus::Ok,
            ToolStatus::BudgetExhausted
        ]
    );
    assert_eq!(world.gateway.invocations.lock().unwrap().len(), 2);
    let job = &world.engine.jobs.lock().unwrap()[0];
    assert_eq!(job.tools.attempts(), 3, "el presupuesto es el techo del contador");
}

#[tokio::test]
async fn malformed_calls_never_leave_the_sandbox() {
    let huge = format!(r#"{{"x":"{}"}}"#, "a".repeat(MAX_ARGUMENT_BYTES));
    let engine = ScriptedEngine::returning(Ok(ok_outcome("")))
        .calling("rm -rf /", "{}")
        .calling("finance.get_invoice", &huge);
    let world = run(engine, RecordingJournal::default(), &["finance.get_invoice"]).await;

    assert_eq!(
        statuses(&world),
        [ToolStatus::InvalidRequest, ToolStatus::InvalidRequest]
    );
    assert!(world.gateway.invocations.lock().unwrap().is_empty());
}

#[tokio::test]
async fn tool_failures_and_outages_are_answers_not_crashes() {
    let engine = ScriptedEngine::returning(Ok(ok_outcome("")))
        .calling("finance.fail", "{}")
        .calling("finance.down", "{}");
    let world = run(
        engine,
        RecordingJournal::default(),
        &["finance.fail", "finance.down"],
    )
    .await;

    assert_eq!(statuses(&world), [ToolStatus::ToolError, ToolStatus::Unavailable]);
    let entries = world.journal.entries.lock().unwrap();
    let details: Vec<_> = entries
        .iter()
        .filter_map(|entry| match entry {
            JournalEntry::ToolCompleted { status, detail, .. } => Some((*status, detail.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        details,
        [
            (ToolStatus::ToolError, None),
            (
                ToolStatus::Unavailable,
                Some("gateway no disponible: conexión rechazada".into())
            ),
        ],
        "el motivo de la caída queda para operadores"
    );
}

#[tokio::test]
async fn no_call_goes_out_if_it_cannot_be_audited_first() {
    // 0 = subida, 1 = Started; desde la 2 (el `ToolRequested`) la bitácora falla.
    let journal = RecordingJournal {
        fail_from: Some(2),
        ..RecordingJournal::default()
    };
    let engine = ScriptedEngine::returning(Ok(ok_outcome(""))).calling("finance.get_invoice", "{}");
    let world = World::new(MemoryPolicies::default().with("acme", policy()), engine, journal);
    let digest = world
        .uploader(1024)
        .upload(&principal("acme"), None, Arc::from(WASM))
        .await
        .unwrap();
    let mut req = request(principal("acme"), digest);
    req.capabilities.tools = [tool("finance.get_invoice")].into();
    // El `Finished` tampoco se puede registrar: la ejecución termina en error de infraestructura.
    assert!(world.runner().run(req).await.is_err());

    assert_eq!(statuses(&world), [ToolStatus::Unavailable]);
    assert!(world.gateway.invocations.lock().unwrap().is_empty());
}

#[tokio::test]
async fn tool_events_carry_the_callers_correlation() {
    let engine = ScriptedEngine::returning(Ok(ok_outcome(""))).calling("finance.get_invoice", "{}");
    let world = run(engine, RecordingJournal::default(), &["finance.get_invoice"]).await;

    let entries = world.journal.entries.lock().unwrap();
    let correlations: Vec<_> = entries
        .iter()
        .filter_map(|entry| match entry {
            JournalEntry::ToolRequested { correlation, .. }
            | JournalEntry::ToolCompleted { correlation, .. } => {
                correlation.as_ref().map(|c| c.as_str().to_owned())
            }
            _ => None,
        })
        .collect();
    assert_eq!(correlations, ["gw-req-9", "gw-req-9"]);
}
