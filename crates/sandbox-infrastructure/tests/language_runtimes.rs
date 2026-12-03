//! Runtimes de lenguaje (ADR 0011) con un intérprete de juguete escrito en WAT: el motor coloca
//! el script y la biblioteca del runtime bajo `/runtime`, de solo lectura, y fija su entorno.
#![allow(clippy::unwrap_used)]

mod support;

use std::path::Path;
use std::sync::Arc;

use sandbox_application::ports::{EngineError, ScriptJob, WasmEngine};
use sandbox_domain::{EnvName, EnvValue, GuestPath, RuntimeName, SourceCode, Termination};
use sandbox_infrastructure::{EngineSettings, RuntimeSettings, VolumeSettings, WasmtimeEngine};
use support::{job_for, wasm};

/// "Intérprete": imprime su script (fd 3 = `/runtime/src`), un archivo de su biblioteca (fd 4 =
/// `/runtime/lib`) y su entorno; luego intenta crear un archivo junto al script e imprime `rw`
/// si pudo o `ro` si no.
const TOY: &str = r#"(module
  (import "wasi_snapshot_preview1" "path_open" (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "environ_sizes_get" (func $environ_sizes_get (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "environ_get" (func $environ_get (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $proc_exit (param i32)))
  (memory (export "memory") 2)
  (data (i32.const 100) "main.toy")
  (data (i32.const 120) "greeting.txt")
  (data (i32.const 140) "nuevo.txt")
  (data (i32.const 160) "rw\n")
  (data (i32.const 164) "ro\n")
  (func $print (param $ptr i32) (param $len i32)
    (i32.store (i32.const 0) (local.get $ptr))
    (i32.store (i32.const 4) (local.get $len))
    (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
  (func $cat (param $dir i32) (param $p i32) (param $l i32)
    (if (call $path_open (local.get $dir) (i32.const 1) (local.get $p) (local.get $l) (i32.const 0)
          (i64.const 2) (i64.const 2) (i32.const 0) (i32.const 512))
      (then (call $proc_exit (i32.const 10))))
    (i32.store (i32.const 0) (i32.const 8192))
    (i32.store (i32.const 4) (i32.const 4096))
    (drop (call $fd_read (i32.load (i32.const 512)) (i32.const 0) (i32.const 1) (i32.const 8)))
    (call $print (i32.const 8192) (i32.load (i32.const 8))))
  (func (export "_start")
    (call $cat (i32.const 3) (i32.const 100) (i32.const 8))
    (call $cat (i32.const 4) (i32.const 120) (i32.const 12))
    (drop (call $environ_sizes_get (i32.const 16) (i32.const 20)))
    (drop (call $environ_get (i32.const 1024) (i32.const 2048)))
    (call $print (i32.const 2048) (i32.load (i32.const 20)))
    (if (call $path_open (i32.const 3) (i32.const 0) (i32.const 140) (i32.const 9) (i32.const 1)
          (i64.const 0x40) (i64.const 0x40) (i32.const 0) (i32.const 512))
      (then (call $print (i32.const 164) (i32.const 3)))
      (else (call $print (i32.const 160) (i32.const 3))))))"#;

struct Host {
    _root: tempfile::TempDir,
    workspaces: std::path::PathBuf,
    engine: WasmtimeEngine,
}

fn host() -> Host {
    let root = tempfile::tempdir().unwrap();
    let lib = root.path().join("toy-lib");
    std::fs::create_dir_all(&lib).unwrap();
    std::fs::write(lib.join("greeting.txt"), "hola desde la biblioteca\n").unwrap();
    let workspaces = root.path().join("workspaces");
    let settings = EngineSettings {
        volumes: VolumeSettings {
            workspace_root: workspaces.clone(),
            ..VolumeSettings::default()
        },
        runtimes: [(
            RuntimeName::parse("toy").unwrap(),
            RuntimeSettings {
                assets: vec![(GuestPath::parse("/runtime/lib").unwrap(), lib)],
                env: vec![("LANG".into(), "C.UTF-8".into())],
            },
        )]
        .into(),
        ..EngineSettings::default()
    };
    Host {
        _root: root,
        workspaces,
        engine: WasmtimeEngine::new(settings).unwrap(),
    }
}

fn script(runtime: &str, source: &str) -> ScriptJob {
    ScriptJob {
        runtime: RuntimeName::parse(runtime).unwrap(),
        source_path: GuestPath::parse("/runtime/src/main.toy").unwrap(),
        source: SourceCode::new(source.as_bytes().to_vec()),
    }
}

fn leftovers(dir: &Path) -> usize {
    std::fs::read_dir(dir).map_or(0, Iterator::count)
}

#[tokio::test]
async fn the_script_and_the_runtime_library_appear_read_only_under_runtime() {
    let host = host();
    let lang = EnvName::parse("LANG").unwrap();
    let mut job = job_for("acme", wasm(TOY), |r| {
        // El agente intenta cambiar una variable que fija el runtime.
        r.capabilities.env = [(lang.clone(), EnvValue::parse(&lang, "es_MX").unwrap())].into();
    });
    job.script = Some(script("toy", "imprime 42\n"));

    let outcome = host.engine.execute(job).await.unwrap();

    assert_eq!(outcome.termination, Termination::Exited { code: 0 });
    let stdout = outcome.stdout.lossy();
    let lines: Vec<&str> = stdout.split(['\n', '\0']).filter(|l| !l.is_empty()).collect();
    assert_eq!(
        lines,
        ["imprime 42", "hola desde la biblioteca", "LANG=C.UTF-8", "ro"],
        "el runtime fija LANG y nada puede escribirse junto al script"
    );
    assert_eq!(
        leftovers(&host.workspaces),
        0,
        "el directorio del script se borra al terminar"
    );
}

#[tokio::test]
async fn a_runtime_the_engine_does_not_know_is_refused() {
    let host = host();
    let mut job = job_for("acme", wasm(TOY), |_| {});
    job.script = Some(script("ruby", "puts 1"));

    let error = host.engine.execute(job).await.unwrap_err();
    assert!(
        matches!(error, EngineError::CapabilityUnavailable(ref m) if m.contains("ruby")),
        "{error:?}"
    );
}

#[test]
fn interpreters_are_pinned_in_the_cache() {
    let host = host();
    let interpreter: Arc<[u8]> = wasm(TOY);
    host.engine.preload(&interpreter).unwrap();
    assert!(host.engine.validate(&interpreter).is_ok());
}
