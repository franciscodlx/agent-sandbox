//! Caché de módulos compilados y pool de instancias (ADR 0010).
#![allow(clippy::unwrap_used)]

mod support;

use std::sync::Arc;

use sandbox_application::ports::{EngineError, WasmEngine};
use sandbox_domain::{LimitKind, ModuleDigest, Termination};
use sandbox_infrastructure::{EngineSettings, PoolingSettings, WasmtimeEngine};
use support::{MIB, job_for, wasm};

/// Escribe "ok" y, si `grow` > 0, pide esa cantidad de páginas de 64 KiB.
fn guest(grow: u32) -> Arc<[u8]> {
    wasm(&format!(
        r#"(module
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 64) "ok")
  (func (export "_start")
    (if (i32.gt_u (i32.const {grow}) (i32.const 0))
      (then (if (i32.lt_s (memory.grow (i32.const {grow})) (i32.const 0)) (then unreachable))))
    (i32.store (i32.const 0) (i32.const 64))
    (i32.store (i32.const 4) (i32.const 2))
    (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#
    ))
}

fn pooled(max_instances: u32) -> WasmtimeEngine {
    WasmtimeEngine::new(EngineSettings {
        pooling: Some(PoolingSettings {
            max_instances,
            max_memory_bytes: 16 * MIB,
        }),
        ..EngineSettings::default()
    })
    .unwrap()
}

#[tokio::test]
async fn a_module_whose_bytes_do_not_match_its_digest_is_never_run() {
    let engine = WasmtimeEngine::new(EngineSettings::default()).unwrap();
    let mut job = job_for("acme", guest(0), |_| {});
    job.digest = ModuleDigest::parse(&"f".repeat(64)).unwrap();

    let error = engine.execute(job).await.unwrap_err();
    assert!(
        matches!(error, EngineError::Internal(ref m) if m.contains("digest")),
        "{error:?}"
    );
}

#[tokio::test]
async fn cached_and_fresh_compilations_behave_the_same() {
    let engine = WasmtimeEngine::new(EngineSettings::default()).unwrap();
    engine.validate(&guest(0)).unwrap(); // la subida deja el módulo compilado en caché

    for _ in 0..3 {
        let outcome = engine.execute(job_for("acme", guest(0), |_| {})).await.unwrap();
        assert_eq!(outcome.stdout.lossy(), "ok");
    }
    let uncached = WasmtimeEngine::new(EngineSettings {
        module_cache_entries: 0,
        ..EngineSettings::default()
    })
    .unwrap();
    let outcome = uncached.execute(job_for("acme", guest(0), |_| {})).await.unwrap();
    assert_eq!(outcome.stdout.lossy(), "ok");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_pool_serves_concurrent_executions_and_reuses_slots() {
    let engine = pooled(4);
    for _ in 0..3 {
        // Cuatro ejecuciones a la vez ocupan las cuatro ranuras; la vuelta siguiente las reutiliza.
        let runs: Vec<_> = (0..4)
            .map(|_| {
                let engine = engine.clone();
                tokio::spawn(async move { engine.execute(job_for("acme", guest(1), |_| {})).await })
            })
            .collect();
        for run in runs {
            assert_eq!(
                run.await.unwrap().unwrap().termination,
                Termination::Exited { code: 0 }
            );
        }
    }
}

#[tokio::test]
async fn memory_limits_still_apply_inside_a_pool_slot() {
    let engine = pooled(2);
    // 4 MiB de límite; el invitado pide 8 MiB más (128 páginas) dentro de una ranura de 16 MiB.
    let outcome = engine
        .execute(job_for("acme", guest(128), |r| {
            r.limits.memory_bytes = Some(4 * MIB);
        }))
        .await
        .unwrap();
    assert_eq!(
        outcome.termination,
        Termination::LimitExceeded {
            kind: LimitKind::Memory
        }
    );
}
