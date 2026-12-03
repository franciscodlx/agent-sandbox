//! Ejecutar en el sandbox: política, módulo o runtime, admisión y auditoría.
#![allow(clippy::unwrap_used)]

mod support;

use std::sync::Arc;

use sandbox_application::RunError;
use sandbox_application::ports::{EngineError, JournalEntry};
use sandbox_domain::{LimitKind, PolicyViolation, SandboxPolicy, Termination};
use support::{
    CountingAdmission, FakeRuntimes, MemoryPolicies, PYTHON_WASM, RecordingJournal, ScriptedEngine, WASM,
    World, limit_policy, ok_outcome, principal, request,
};

fn world_with(engine: ScriptedEngine, journal: RecordingJournal) -> World {
    World::new(
        MemoryPolicies::default().with("acme", SandboxPolicy::deny_all(limit_policy())),
        engine,
        journal,
    )
}

async fn upload(world: &World, tenant: &str) -> sandbox_domain::ModuleDigest {
    world
        .uploader(1024)
        .upload(&principal(tenant), None, Arc::from(WASM))
        .await
        .expect("subida válida")
}

#[tokio::test]
async fn authorized_execution_is_audited_before_and_after() {
    let world = world_with(
        ScriptedEngine::returning(Ok(ok_outcome("hola"))),
        RecordingJournal::default(),
    );
    let digest = upload(&world, "acme").await;

    let report = world
        .runner()
        .run(request(principal("acme"), digest.clone()))
        .await
        .unwrap();

    assert_eq!(report.id.as_str(), "exec-1");
    assert_eq!(report.outcome.stdout.lossy(), "hola");
    assert_eq!(report.authorization.limits(), limit_policy().defaults());
    assert_eq!(world.journal_kinds(), ["stored", "started", "finished"]);

    let jobs = world.engine.jobs.lock().unwrap();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].digest, digest);
    assert_eq!(jobs[0].stdin, b"entrada");
    assert_eq!(&*jobs[0].module, WASM);
}

#[tokio::test]
async fn policy_denial_never_reaches_the_engine_and_is_audited() {
    let world = world_with(
        ScriptedEngine::returning(Ok(ok_outcome(""))),
        RecordingJournal::default(),
    );
    let digest = upload(&world, "acme").await;
    let mut req = request(principal("acme"), digest);
    req.capabilities.wall_clock = true;

    let error = world.runner().run(req).await.unwrap_err();

    assert_eq!(
        error,
        RunError::Denied(vec![PolicyViolation::WallClockNotAllowed])
    );
    assert!(world.engine.jobs.lock().unwrap().is_empty());
    assert_eq!(world.journal_kinds(), ["stored", "denied"]);
}

#[tokio::test]
async fn tenant_without_policy_cannot_run_anything() {
    let world = world_with(
        ScriptedEngine::returning(Ok(ok_outcome(""))),
        RecordingJournal::default(),
    );
    let digest = upload(&world, "acme").await;

    let error = world
        .runner()
        .run(request(principal("intruso"), digest))
        .await
        .unwrap_err();

    assert_eq!(error, RunError::NoPolicy);
    assert!(world.engine.jobs.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_module_from_another_tenant_is_indistinguishable_from_a_missing_one() {
    let policies = MemoryPolicies::default()
        .with("acme", SandboxPolicy::deny_all(limit_policy()))
        .with("globex", SandboxPolicy::deny_all(limit_policy()));
    let world = World::new(
        policies,
        ScriptedEngine::returning(Ok(ok_outcome(""))),
        RecordingJournal::default(),
    );
    let digest = upload(&world, "acme").await;

    let error = world
        .runner()
        .run(request(principal("globex"), digest.clone()))
        .await
        .unwrap_err();

    assert_eq!(error, RunError::ModuleNotFound(digest));
    assert!(world.engine.jobs.lock().unwrap().is_empty());
}

#[tokio::test]
async fn no_execution_happens_if_the_start_cannot_be_audited() {
    // Escritura 0 = subida; desde la 1 (el `Started`) la bitácora falla.
    let journal = RecordingJournal {
        fail_from: Some(1),
        ..RecordingJournal::default()
    };
    let world = world_with(ScriptedEngine::returning(Ok(ok_outcome(""))), journal);
    let digest = upload(&world, "acme").await;

    let error = world
        .runner()
        .run(request(principal("acme"), digest))
        .await
        .unwrap_err();

    assert!(matches!(error, RunError::Port(_)));
    assert!(
        world.engine.jobs.lock().unwrap().is_empty(),
        "sin auditoría de inicio no se ejecuta"
    );
}

#[tokio::test]
async fn exhausted_limits_are_a_result_not_an_error() {
    let mut outcome = ok_outcome("parcial");
    outcome.termination = Termination::LimitExceeded {
        kind: LimitKind::Fuel,
    };
    let world = world_with(
        ScriptedEngine::returning(Ok(outcome)),
        RecordingJournal::default(),
    );
    let digest = upload(&world, "acme").await;

    let report = world
        .runner()
        .run(request(principal("acme"), digest))
        .await
        .unwrap();

    assert_eq!(
        report.outcome.termination,
        Termination::LimitExceeded {
            kind: LimitKind::Fuel
        }
    );
    assert!(!report.outcome.succeeded());
}

#[tokio::test]
async fn engine_failures_are_audited_and_propagated() {
    let failure = EngineError::UnsupportedImport("wasi:sockets/tcp".into());
    let world = world_with(
        ScriptedEngine::returning(Err(failure.clone())),
        RecordingJournal::default(),
    );
    let digest = upload(&world, "acme").await;

    let error = world
        .runner()
        .run(request(principal("acme"), digest))
        .await
        .unwrap_err();

    assert_eq!(error, RunError::Engine(failure.clone()));
    let entries = world.journal.entries.lock().unwrap();
    assert!(matches!(entries.last(), Some(JournalEntry::Finished { result: Err(e), .. }) if *e == failure));
}

#[tokio::test]
async fn the_callers_correlation_id_reaches_every_audit_event() {
    let world = world_with(
        ScriptedEngine::returning(Ok(ok_outcome(""))),
        RecordingJournal::default(),
    );
    let digest = upload(&world, "acme").await;
    let mut req = request(principal("acme"), digest);
    req.correlation = Some(sandbox_domain::CorrelationId::parse("gw-req-42").unwrap());

    world.runner().run(req).await.unwrap();

    let entries = world.journal.entries.lock().unwrap();
    let correlations: Vec<_> = entries
        .iter()
        .filter_map(|entry| match entry {
            JournalEntry::Started { correlation, .. } | JournalEntry::Finished { correlation, .. } => {
                correlation.as_ref().map(|c| c.as_str().to_owned())
            }
            _ => None,
        })
        .collect();
    assert_eq!(correlations, ["gw-req-42", "gw-req-42"]);
}

#[tokio::test]
async fn an_overloaded_sandbox_rejects_before_starting_and_says_why() {
    let world = world_with(
        ScriptedEngine::returning(Ok(ok_outcome(""))),
        RecordingJournal::default(),
    )
    .with_admission(CountingAdmission::new(0));
    let digest = upload(&world, "acme").await;

    let error = world
        .runner()
        .run(request(principal("acme"), digest))
        .await
        .unwrap_err();

    assert_eq!(
        error,
        RunError::Overloaded(sandbox_application::ports::Overloaded::Tenant { max: 0 })
    );
    assert!(world.engine.jobs.lock().unwrap().is_empty());
    assert_eq!(world.journal_kinds(), ["stored", "throttled"]);
}

#[tokio::test]
async fn invalid_requests_never_take_a_slot_and_slots_are_released() {
    let world = world_with(
        ScriptedEngine::returning(Ok(ok_outcome(""))),
        RecordingJournal::default(),
    )
    .with_admission(CountingAdmission::new(1));
    let digest = upload(&world, "acme").await;

    let mut denied = request(principal("acme"), digest.clone());
    denied.capabilities.wall_clock = true;
    assert!(matches!(
        world.runner().run(denied).await,
        Err(RunError::Denied(_))
    ));
    assert_eq!(
        world.admission.peak.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "sin cupo"
    );

    for _ in 0..2 {
        world
            .runner()
            .run(request(principal("acme"), digest.clone()))
            .await
            .unwrap();
    }
    assert_eq!(
        world
            .admission
            .in_flight
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "liberado"
    );
}

fn script(source: &str) -> sandbox_domain::Program {
    sandbox_domain::Program::Script(sandbox_domain::Script {
        runtime: sandbox_domain::RuntimeName::parse("python").unwrap(),
        source: sandbox_domain::SourceCode::new(source.as_bytes().to_vec()),
    })
}

fn python_world() -> World {
    World::new(
        MemoryPolicies::default().with(
            "acme",
            SandboxPolicy::deny_all(limit_policy())
                .allow_runtime(sandbox_domain::RuntimeName::parse("python").unwrap())
                .allow_runtime(sandbox_domain::RuntimeName::parse("ruby").unwrap()),
        ),
        ScriptedEngine::returning(Ok(ok_outcome("2"))),
        RecordingJournal::default(),
    )
}

#[tokio::test]
async fn a_script_runs_in_its_runtimes_interpreter_with_the_source_in_place() {
    let world = python_world();
    let mut req = request(principal("acme"), FakeRuntimes::python().digest);
    req.program = script("print(1 + 1)");
    req.args = vec!["--verbose".into()];

    let report = world.runner().run(req).await.unwrap();
    assert_eq!(report.outcome.stdout.lossy(), "2");

    let jobs = world.engine.jobs.lock().unwrap();
    let job = &jobs[0];
    assert_eq!(
        &*job.module, PYTHON_WASM,
        "corre el intérprete, no un módulo del tenant"
    );
    assert_eq!(job.args, ["python", "-I", "/runtime/src/main.py", "--verbose"]);
    let placed = job.script.as_ref().unwrap();
    assert_eq!(placed.source_path.as_str(), "/runtime/src/main.py");
    assert_eq!(placed.source.as_bytes(), b"print(1 + 1)");

    let entries = world.journal.entries.lock().unwrap();
    assert!(entries.iter().any(|entry| matches!(
        entry,
        JournalEntry::Started { program: sandbox_domain::Program::Script(_), module, .. }
            if *module == FakeRuntimes::python().digest
    )));
}

#[tokio::test]
async fn an_allowed_but_uninstalled_runtime_is_reported_not_run() {
    let world = python_world();
    let mut req = request(principal("acme"), FakeRuntimes::python().digest);
    req.program = sandbox_domain::Program::Script(sandbox_domain::Script {
        runtime: sandbox_domain::RuntimeName::parse("ruby").unwrap(),
        source: sandbox_domain::SourceCode::new(b"puts 1".to_vec()),
    });

    let error = world.runner().run(req).await.unwrap_err();
    assert_eq!(
        error,
        RunError::RuntimeUnavailable(sandbox_domain::RuntimeName::parse("ruby").unwrap())
    );
    assert!(world.engine.jobs.lock().unwrap().is_empty());
}
