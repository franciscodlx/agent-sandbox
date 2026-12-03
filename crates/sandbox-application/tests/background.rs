//! Ejecuciones en segundo plano (ADR 0013): mismas reglas que `run`, seguimiento solo por su
//! dueño, cancelación auditada y resultados con retención acotada.
#![allow(clippy::unwrap_used)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use sandbox_application::ports::{CancelReason, JournalEntry};
use sandbox_application::{
    BackgroundError, BackgroundRuns, BackgroundSettings, CancelOutcome, ExecutionReport, RunError, RunStatus,
};
use sandbox_domain::{ExecutionId, ModuleDigest, Principal, SandboxPolicy, Subject, Termination};
use support::{
    CountingAdmission, MemoryPolicies, RecordingJournal, ScriptedEngine, WASM, World, limit_policy,
    ok_outcome, principal, request,
};

fn world(engine: ScriptedEngine) -> World {
    World::new(
        MemoryPolicies::default().with("acme", SandboxPolicy::deny_all(limit_policy())),
        engine,
        RecordingJournal::default(),
    )
}

async fn upload(world: &World) -> ModuleDigest {
    world
        .uploader(1024)
        .upload(&principal("acme"), None, Arc::from(WASM))
        .await
        .unwrap()
}

/// Espera (acotado) a que la ejecución termine y devuelve su resultado.
async fn finished(
    runs: &BackgroundRuns,
    who: &Principal,
    id: &ExecutionId,
) -> Result<ExecutionReport, RunError> {
    for _ in 0..500 {
        if let RunStatus::Finished(result) = runs.status(who, id).unwrap() {
            return *result;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    panic!("la ejecución no terminó");
}

#[tokio::test]
async fn start_answers_at_once_and_the_result_arrives_later() {
    let world = world(ScriptedEngine::returning(Ok(ok_outcome("listo"))));
    let digest = upload(&world).await;
    let runs = world.background(BackgroundSettings::default());

    let started = runs.start(request(principal("acme"), digest)).await.unwrap();
    assert_eq!(started.id.as_str(), "exec-1");
    assert_eq!(started.limits, limit_policy().defaults());

    let report = finished(&runs, &principal("acme"), &started.id).await.unwrap();
    assert_eq!(report.outcome.stdout.lossy(), "listo");
    assert_eq!(world.journal_kinds(), ["stored", "started", "finished"]);
    assert_eq!(runs.running(), 0);
}

#[tokio::test]
async fn invalid_requests_fail_at_start_like_a_synchronous_run() {
    let world = world(ScriptedEngine::returning(Ok(ok_outcome(""))));
    let digest = upload(&world).await;
    let runs = world.background(BackgroundSettings::default());

    let mut greedy = request(principal("acme"), digest.clone());
    greedy.capabilities.wall_clock = true;
    assert!(matches!(runs.start(greedy).await, Err(RunError::Denied(_))));
    assert!(matches!(
        runs.start(request(principal("globex"), digest)).await,
        Err(RunError::NoPolicy)
    ));
    assert_eq!(world.journal_kinds(), ["stored", "denied"]);
    assert!(world.engine.jobs.lock().unwrap().is_empty());
}

#[tokio::test]
async fn output_is_visible_while_running_and_cancel_is_audited_before_the_signal() {
    let world = world(ScriptedEngine::until_cancelled("paso 1\n"));
    let digest = upload(&world).await;
    let runs = world.background(BackgroundSettings::default());
    let ana = principal("acme");

    let id = runs.start(request(ana.clone(), digest)).await.unwrap().id;
    let mut live = None;
    for _ in 0..500 {
        if let RunStatus::Running {
            stdout,
            cancel_requested,
            ..
        } = runs.status(&ana, &id).unwrap()
            && !stdout.bytes.is_empty()
        {
            live = Some((stdout, cancel_requested));
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let (stdout, cancel_requested) = live.expect("la salida debe verse mientras corre");
    assert_eq!(stdout.lossy(), "paso 1\n");
    assert!(!cancel_requested);
    assert_eq!(runs.running(), 1);

    assert_eq!(
        runs.cancel(&ana, None, &id).await.unwrap(),
        CancelOutcome::Requested
    );
    assert_eq!(
        runs.cancel(&ana, None, &id).await.unwrap(),
        CancelOutcome::AlreadyRequested,
        "idempotente y sin auditar dos veces"
    );
    let report = finished(&runs, &ana, &id).await.unwrap();
    assert_eq!(report.outcome.termination, Termination::Cancelled);
    assert_eq!(report.outcome.stdout.lossy(), "paso 1\n");
    assert_eq!(
        runs.cancel(&ana, None, &id).await.unwrap(),
        CancelOutcome::AlreadyFinished
    );
    assert_eq!(
        world.journal_kinds(),
        ["stored", "started", "cancel_requested", "finished"]
    );
    let entries = world.journal.entries.lock().unwrap();
    assert!(matches!(
        &entries[2],
        JournalEntry::CancelRequested { reason: CancelReason::Requested, principal, .. } if *principal == ana
    ));
}

#[tokio::test]
async fn only_the_owner_sees_or_cancels_a_run() {
    let world = world(ScriptedEngine::until_cancelled(""));
    let digest = upload(&world).await;
    let runs = world.background(BackgroundSettings::default());
    let id = runs.start(request(principal("acme"), digest)).await.unwrap().id;

    let colleague = Principal {
        subject: Subject::parse("otro@acme.dev").unwrap(),
        ..principal("acme")
    };
    for stranger in [colleague, principal("globex")] {
        assert_eq!(
            runs.status(&stranger, &id),
            Err(BackgroundError::NotFound(id.clone()))
        );
        assert_eq!(
            runs.cancel(&stranger, None, &id).await,
            Err(BackgroundError::NotFound(id.clone())),
            "igual que un id inexistente"
        );
    }
    let unknown = ExecutionId::parse("no-existe").unwrap();
    assert!(runs.status(&principal("acme"), &unknown).is_err());
    assert_eq!(runs.cancel_all().await, 1);
}

#[tokio::test]
async fn a_background_run_holds_its_admission_slot_until_it_ends() {
    let world = world(ScriptedEngine::until_cancelled("")).with_admission(CountingAdmission::new(1));
    let digest = upload(&world).await;
    let runs = world.background(BackgroundSettings::default());
    let ana = principal("acme");

    let id = runs.start(request(ana.clone(), digest.clone())).await.unwrap().id;
    assert!(
        matches!(
            runs.start(request(ana.clone(), digest.clone())).await,
            Err(RunError::Overloaded(_))
        ),
        "el cupo sigue ocupado aunque `start` ya respondió"
    );

    runs.cancel(&ana, None, &id).await.unwrap();
    finished(&runs, &ana, &id).await.unwrap();
    assert!(runs.start(request(ana, digest)).await.is_ok());
}

#[tokio::test]
async fn shutdown_cancels_every_run_and_audits_why() {
    let world = world(ScriptedEngine::until_cancelled(""));
    let digest = upload(&world).await;
    let runs = world.background(BackgroundSettings::default());
    for _ in 0..2 {
        runs.start(request(principal("acme"), digest.clone()))
            .await
            .unwrap();
    }

    assert_eq!(runs.cancel_all().await, 2);
    for _ in 0..500 {
        if runs.running() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(runs.running(), 0);
    let shutdowns = world
        .journal
        .entries
        .lock()
        .unwrap()
        .iter()
        .filter(|e| {
            matches!(
                e,
                JournalEntry::CancelRequested {
                    reason: CancelReason::Shutdown,
                    ..
                }
            )
        })
        .count();
    assert_eq!(shutdowns, 2);
    assert_eq!(runs.cancel_all().await, 0, "no se cancela dos veces");
}

#[tokio::test]
async fn finished_results_are_retained_per_tenant_up_to_the_limit() {
    let world = world(ScriptedEngine::returning(Ok(ok_outcome(""))));
    let digest = upload(&world).await;
    let runs = world.background(BackgroundSettings {
        retention: Duration::from_secs(60),
        max_finished_per_tenant: 2,
    });
    let ana = principal("acme");

    let mut ids = Vec::new();
    for _ in 0..3 {
        let id = runs.start(request(ana.clone(), digest.clone())).await.unwrap().id;
        finished(&runs, &ana, &id).await.unwrap();
        ids.push(id);
    }
    assert!(runs.status(&ana, &ids[0]).is_err(), "el más viejo se descarta");
    assert!(runs.status(&ana, &ids[1]).is_ok());
    assert!(runs.status(&ana, &ids[2]).is_ok());
}

#[tokio::test]
async fn results_expire_after_the_retention() {
    let world = world(ScriptedEngine::returning(Ok(ok_outcome(""))));
    let digest = upload(&world).await;
    let runs = world.background(BackgroundSettings {
        retention: Duration::from_millis(30),
        max_finished_per_tenant: 8,
    });
    let ana = principal("acme");
    let id = runs.start(request(ana.clone(), digest)).await.unwrap().id;
    finished(&runs, &ana, &id).await.unwrap();

    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(runs.status(&ana, &id), Err(BackgroundError::NotFound(id)));
}
