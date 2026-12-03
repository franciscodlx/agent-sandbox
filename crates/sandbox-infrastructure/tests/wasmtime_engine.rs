//! Tests del motor Wasmtime con módulos reales escritos en WAT. Sin red ni archivos.
#![allow(clippy::unwrap_used)]

mod support;

use std::sync::OnceLock;
use std::time::Duration;

use sandbox_application::ports::{EngineError, Job, WasmEngine};
use sandbox_domain::{EnvName, EnvValue, ExecutionOutcome, ExecutionRequest, LimitKind, Termination, Trap};
use sandbox_infrastructure::{EngineSettings, WasmtimeEngine};
use support::{MIB, job_for, wasm};

fn engine() -> &'static WasmtimeEngine {
    static ENGINE: OnceLock<WasmtimeEngine> = OnceLock::new();
    ENGINE.get_or_init(|| WasmtimeEngine::new(EngineSettings::default()).unwrap())
}

fn job_with(module: std::sync::Arc<[u8]>, configure: impl FnOnce(&mut ExecutionRequest)) -> Job {
    job_for("acme", module, configure)
}

async fn run(wat: &str, configure: impl FnOnce(&mut ExecutionRequest)) -> ExecutionOutcome {
    engine().execute(job_with(wasm(wat), configure)).await.unwrap()
}

/// Módulo WASI con `fd_write` y un cuerpo de `_start` a medida. Los datos empiezan en 1024.
fn guest(imports: &str, data: &str, body: &str) -> String {
    format!(
        r#"(module
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $proc_exit (param i32)))
  {imports}
  (memory (export "memory") 1)
  (data (i32.const 1024) "{data}")
  ;; Escribe `len` bytes desde `ptr` en `fd` (iovec en 0..8, bytes escritos en 8).
  (func $write (param $fd i32) (param $ptr i32) (param $len i32)
    (i32.store (i32.const 0) (local.get $ptr))
    (i32.store (i32.const 4) (local.get $len))
    (drop (call $fd_write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8))))
  (func (export "_start") {body}))"#
    )
}

#[tokio::test]
async fn hello_world_writes_to_stdout_and_exits_zero() {
    let outcome = run(
        &guest(
            "",
            r"hola\n",
            "(call $write (i32.const 1) (i32.const 1024) (i32.const 5))",
        ),
        |_| {},
    )
    .await;

    assert_eq!(outcome.termination, Termination::Exited { code: 0 });
    assert_eq!(outcome.stdout.lossy(), "hola\n");
    assert_eq!(outcome.stderr.lossy(), "");
    assert_eq!(
        outcome.usage.peak_memory_bytes,
        64 * 1024,
        "una página de memoria"
    );
    assert!(outcome.usage.fuel_consumed > 0);
}

#[tokio::test]
async fn proc_exit_code_is_reported() {
    let outcome = run(&guest("", "", "(call $proc_exit (i32.const 3))"), |_| {}).await;
    assert_eq!(outcome.termination, Termination::Exited { code: 3 });
}

#[tokio::test]
async fn stderr_is_captured_separately() {
    let outcome = run(
        &guest(
            "",
            "error!",
            "(call $write (i32.const 2) (i32.const 1024) (i32.const 6))",
        ),
        |_| {},
    )
    .await;
    assert_eq!(outcome.stderr.lossy(), "error!");
    assert_eq!(outcome.stdout.lossy(), "");
}

#[tokio::test]
async fn stdin_is_readable_by_the_guest() {
    let body = r"
      (i32.store (i32.const 0) (i32.const 2048))
      (i32.store (i32.const 4) (i32.const 64))
      (drop (call $fd_read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 16)))
      (call $write (i32.const 1) (i32.const 2048) (i32.load (i32.const 16)))";
    let imports =
        r#"(import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))"#;
    let outcome = run(&guest(imports, "", body), |r| {
        r.stdin = b"eco desde stdin".to_vec();
    })
    .await;
    assert_eq!(outcome.stdout.lossy(), "eco desde stdin");
}

#[tokio::test]
async fn infinite_loop_runs_out_of_fuel_deterministically() {
    let spin = guest("", "", "(loop (br 0))");
    let first = run(&spin, |r| r.limits.fuel = Some(50_000)).await;
    let second = run(&spin, |r| r.limits.fuel = Some(50_000)).await;

    assert_eq!(
        first.termination,
        Termination::LimitExceeded {
            kind: LimitKind::Fuel
        }
    );
    assert_eq!(first.usage.fuel_consumed, 50_000);
    assert_eq!(first.usage.fuel_consumed, second.usage.fuel_consumed);
}

#[tokio::test]
async fn infinite_loop_with_plenty_of_fuel_is_cut_by_wall_time() {
    let outcome = run(&guest("", "", "(loop (br 0))"), |r| {
        r.limits.fuel = Some(u64::MAX / 4);
        r.limits.wall_time = Some(Duration::from_millis(150));
    })
    .await;

    assert_eq!(
        outcome.termination,
        Termination::LimitExceeded {
            kind: LimitKind::WallTime
        }
    );
    assert!(outcome.usage.wall_time >= Duration::from_millis(150));
    assert!(
        outcome.usage.wall_time < Duration::from_secs(2),
        "{:?}",
        outcome.usage.wall_time
    );
}

#[tokio::test]
async fn sleeping_inside_the_host_is_also_cut_by_wall_time() {
    // poll_oneoff con una suscripción de reloj de 60 s: el invitado queda esperando en el host.
    let imports = r#"(import "wasi_snapshot_preview1" "poll_oneoff" (func $poll (param i32 i32 i32 i32) (result i32)))"#;
    let body = r"
      (i64.store (i32.const 64) (i64.const 1))            ;; userdata
      (i32.store8 (i32.const 72) (i32.const 0))           ;; tipo: reloj
      (i32.store (i32.const 80) (i32.const 1))            ;; reloj monotónico
      (i64.store (i32.const 88) (i64.const 60000000000))  ;; 60 s en ns
      (i64.store (i32.const 96) (i64.const 0))            ;; precisión
      (i32.store16 (i32.const 104) (i32.const 0))         ;; flags: relativo
      (drop (call $poll (i32.const 64) (i32.const 256) (i32.const 1) (i32.const 512)))";
    let outcome = run(&guest(imports, "", body), |r| {
        r.capabilities.wall_clock = true;
        r.limits.wall_time = Some(Duration::from_millis(200));
    })
    .await;

    assert_eq!(
        outcome.termination,
        Termination::LimitExceeded {
            kind: LimitKind::WallTime
        }
    );
    assert!(
        outcome.usage.wall_time < Duration::from_secs(2),
        "{:?}",
        outcome.usage.wall_time
    );
}

#[tokio::test]
async fn growing_memory_past_the_limit_is_stopped() {
    let body = "(loop (br_if 0 (i32.ne (memory.grow (i32.const 16)) (i32.const -1))))";
    let outcome = run(&guest("", "", body), |r| r.limits.memory_bytes = Some(2 * MIB)).await;

    assert_eq!(
        outcome.termination,
        Termination::LimitExceeded {
            kind: LimitKind::Memory
        }
    );
    assert!(outcome.usage.peak_memory_bytes <= 2 * MIB);
}

#[tokio::test]
async fn initial_memory_above_the_limit_fails_at_instantiation() {
    let wat = guest("", "", "").replace(
        "(memory (export \"memory\") 1)",
        "(memory (export \"memory\") 64)",
    );
    let outcome = run(&wat, |r| r.limits.memory_bytes = Some(MIB)).await;
    assert_eq!(
        outcome.termination,
        Termination::LimitExceeded {
            kind: LimitKind::Memory
        }
    );
}

#[tokio::test]
async fn output_beyond_the_limit_is_truncated_without_failing_the_guest() {
    let body = "(call $write (i32.const 1) (i32.const 1024) (i32.const 26)) (call $proc_exit (i32.const 0))";
    let outcome = run(&guest("", "abcdefghijklmnopqrstuvwxyz", body), |r| {
        r.limits.output_bytes = Some(10);
    })
    .await;

    assert_eq!(outcome.termination, Termination::Exited { code: 0 });
    assert_eq!(outcome.stdout.lossy(), "abcdefghij");
    assert!(outcome.stdout.truncated);
}

#[tokio::test]
async fn traps_are_results_with_their_kind() {
    let unreachable = run(&guest("", "", "unreachable"), |_| {}).await;
    assert_eq!(
        unreachable.termination,
        Termination::Trapped {
            trap: Trap::Unreachable
        }
    );

    let div = run(
        &guest("", "", "(drop (i32.div_s (i32.const 1) (i32.const 0)))"),
        |_| {},
    )
    .await;
    assert_eq!(
        div.termination,
        Termination::Trapped {
            trap: Trap::IntegerDivisionByZero
        }
    );

    let oob = run(&guest("", "", "(drop (i32.load (i32.const 70000)))"), |_| {}).await;
    assert_eq!(
        oob.termination,
        Termination::Trapped {
            trap: Trap::MemoryOutOfBounds
        }
    );
}

#[tokio::test]
async fn unbounded_recursion_overflows_the_guest_stack_not_the_host() {
    let wat = r#"(module
      (memory (export "memory") 1)
      (func $recurse (param i64) (result i64) (call $recurse (i64.add (local.get 0) (i64.const 1))))
      (func (export "_start") (drop (call $recurse (i64.const 0)))))"#;
    let outcome = run(wat, |_| {}).await;
    assert_eq!(
        outcome.termination,
        Termination::Trapped {
            trap: Trap::StackOverflow
        }
    );
}

/// `_start` que escribe en stdout los 8 bytes que deja `$call` en la dirección 2048.
fn dump_8_bytes(import: &str, call: &str) -> String {
    guest(
        import,
        "",
        &format!("{call} (call $write (i32.const 1) (i32.const 2048) (i32.const 8))"),
    )
}

#[tokio::test]
async fn without_capabilities_clock_and_randomness_are_reproducible() {
    let clock = dump_8_bytes(
        r#"(import "wasi_snapshot_preview1" "clock_time_get" (func $clock (param i32 i64 i32) (result i32)))"#,
        "(drop (call $clock (i32.const 0) (i64.const 1) (i32.const 2048)))",
    );
    let random = dump_8_bytes(
        r#"(import "wasi_snapshot_preview1" "random_get" (func $random (param i32 i32) (result i32)))"#,
        "(drop (call $random (i32.const 2048) (i32.const 8)))",
    );

    let t1 = run(&clock, |_| {}).await.stdout.bytes;
    let t2 = run(&clock, |_| {}).await.stdout.bytes;
    assert_eq!(t1, t2, "el reloj virtual da la misma hora en cada ejecución");
    let seconds = u64::from_le_bytes(t1.try_into().unwrap()) / 1_000_000_000;
    assert_eq!(seconds, 1_767_225_600, "2026-01-01T00:00:00Z");

    let r1 = run(&random, |_| {}).await.stdout.bytes;
    let r2 = run(&random, |_| {}).await.stdout.bytes;
    assert_eq!(r1, r2, "aleatoriedad determinista sin la capacidad");

    let real1 = run(&random, |r| r.capabilities.random = true).await.stdout.bytes;
    let real2 = run(&random, |r| r.capabilities.random = true).await.stdout.bytes;
    assert_ne!(real1, real2, "con la capacidad, aleatoriedad real");

    let now = run(&clock, |r| r.capabilities.wall_clock = true)
        .await
        .stdout
        .bytes;
    assert!(
        u64::from_le_bytes(now.try_into().unwrap()) / 1_000_000_000 > 1_767_225_600,
        "con la capacidad, reloj real"
    );
}

#[tokio::test]
async fn only_granted_environment_variables_are_visible() {
    let imports = r#"(import "wasi_snapshot_preview1" "environ_sizes_get" (func $env_sizes (param i32 i32) (result i32)))"#;
    let body =
        "(drop (call $env_sizes (i32.const 16) (i32.const 20))) (call $proc_exit (i32.load (i32.const 16)))";
    let count_env = guest(imports, "", body);

    let empty = run(&count_env, |_| {}).await;
    assert_eq!(
        empty.termination,
        Termination::Exited { code: 0 },
        "no hereda el entorno del host"
    );

    let lang = EnvName::parse("LANG").unwrap();
    let tz = EnvName::parse("TZ").unwrap();
    let two = run(&count_env, |r| {
        r.capabilities.env = [
            (lang.clone(), EnvValue::parse(&lang, "es_MX.UTF-8").unwrap()),
            (tz.clone(), EnvValue::parse(&tz, "America/Mexico_City").unwrap()),
        ]
        .into();
    })
    .await;
    assert_eq!(two.termination, Termination::Exited { code: 2 });
}

#[tokio::test]
async fn modules_importing_anything_outside_wasi_are_rejected() {
    let wat = r#"(module
      (import "env" "open_socket" (func (param i32) (result i32)))
      (memory (export "memory") 1)
      (func (export "_start")))"#;
    let error = engine().execute(job_with(wasm(wat), |_| {})).await.unwrap_err();
    assert_eq!(error, EngineError::UnsupportedImport("env::open_socket".into()));
    assert!(
        engine()
            .validate(&wasm(wat))
            .unwrap_err()
            .0
            .contains("env::open_socket")
    );
}

#[test]
fn validation_requires_a_wasi_command() {
    assert!(engine().validate(&wasm(&guest("", "", ""))).is_ok());
    assert!(engine().validate(b"\0asm garbage").is_err());

    let library = r#"(module (memory (export "memory") 1) (func (export "add") (param i32 i32) (result i32) (i32.add (local.get 0) (local.get 1))))"#;
    assert!(
        engine()
            .validate(&wasm(library))
            .unwrap_err()
            .0
            .contains("_start")
    );
}

#[test]
fn text_format_is_not_accepted_only_binaries() {
    assert!(
        engine().validate(guest("", "", "").as_bytes()).is_err(),
        "sin la feature `wat` en producción"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cpu_bound_guest_does_not_starve_other_executions() {
    let spin = engine().execute(job_with(wasm(&guest("", "", "(loop (br 0))")), |r| {
        r.limits.fuel = Some(u64::MAX / 4);
        r.limits.wall_time = Some(Duration::from_millis(800));
    }));
    let hello = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let started = std::time::Instant::now();
        let outcome = engine()
            .execute(job_with(
                wasm(&guest(
                    "",
                    "hola",
                    "(call $write (i32.const 1) (i32.const 1024) (i32.const 4))",
                )),
                |_| {},
            ))
            .await
            .unwrap();
        (outcome, started.elapsed())
    };
    let (looped, (greeted, latency)) = tokio::join!(spin, hello);

    assert_eq!(
        looped.unwrap().termination,
        Termination::LimitExceeded {
            kind: LimitKind::WallTime
        }
    );
    assert_eq!(greeted.stdout.lossy(), "hola");
    assert!(
        latency < Duration::from_millis(500),
        "el bucle cedió el hilo: {latency:?}"
    );
}

// ---------- Cancelación y salida en vivo (ADR 0013) ----------

/// Lanza el trabajo y devuelve su control (para leer la salida y cancelar) y el resultado futuro.
fn launch(
    wat: &str,
    configure: impl FnOnce(&mut ExecutionRequest),
) -> (
    sandbox_application::control::RunControl,
    tokio::task::JoinHandle<Result<ExecutionOutcome, EngineError>>,
) {
    let job = job_with(wasm(wat), configure);
    let control = job.control.clone();
    (control, tokio::spawn(engine().execute(job)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn output_is_visible_while_running_and_cancel_stops_a_cpu_loop() {
    let (control, running) = launch(
        &guest(
            "",
            "empezando\\n",
            "(call $write (i32.const 1) (i32.const 1024) (i32.const 10)) (loop (br 0))",
        ),
        |r| {
            r.limits.fuel = Some(u64::MAX / 4);
            r.limits.wall_time = Some(Duration::from_secs(20));
        },
    );
    let mut waited = Duration::ZERO;
    while control.stdout().snapshot().bytes.is_empty() {
        assert!(
            waited < Duration::from_secs(5),
            "la salida no apareció mientras corría"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
        waited += Duration::from_millis(5);
    }
    assert!(
        !running.is_finished(),
        "debe seguir corriendo: la salida se ve antes del final"
    );
    assert_eq!(control.stdout().snapshot().lossy(), "empezando\n");

    let cancelled_at = std::time::Instant::now();
    assert!(control.cancel());
    let outcome = running.await.unwrap().unwrap();
    assert_eq!(outcome.termination, Termination::Cancelled);
    assert_eq!(
        outcome.stdout.lossy(),
        "empezando\n",
        "la salida hasta el corte se conserva"
    );
    assert!(
        cancelled_at.elapsed() < Duration::from_secs(2),
        "{:?}",
        cancelled_at.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_also_stops_a_guest_waiting_inside_the_host() {
    let imports = r#"(import "wasi_snapshot_preview1" "poll_oneoff" (func $poll (param i32 i32 i32 i32) (result i32)))"#;
    let body = r"
      (i64.store (i32.const 64) (i64.const 1))
      (i32.store8 (i32.const 72) (i32.const 0))
      (i32.store (i32.const 80) (i32.const 1))
      (i64.store (i32.const 88) (i64.const 60000000000))  ;; 60 s
      (i64.store (i32.const 96) (i64.const 0))
      (i32.store16 (i32.const 104) (i32.const 0))
      (drop (call $poll (i32.const 64) (i32.const 256) (i32.const 1) (i32.const 512)))";
    let (control, running) = launch(&guest(imports, "", body), |r| {
        r.capabilities.wall_clock = true;
        r.limits.wall_time = Some(Duration::from_secs(20));
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    control.cancel();
    let outcome = running.await.unwrap().unwrap();
    assert_eq!(outcome.termination, Termination::Cancelled);
    assert!(
        outcome.usage.wall_time < Duration::from_secs(2),
        "{:?}",
        outcome.usage.wall_time
    );
}

#[tokio::test]
async fn a_cancel_after_the_guest_exits_changes_nothing() {
    let (control, running) = launch(&guest("", "", "(call $proc_exit (i32.const 3))"), |_| {});
    let outcome = running.await.unwrap().unwrap();
    control.cancel();
    assert_eq!(outcome.termination, Termination::Exited { code: 3 });
}
