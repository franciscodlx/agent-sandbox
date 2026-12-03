//! Volúmenes, espacio de trabajo, cuota de disco y artefactos con módulos WAT reales.
//! Cada test usa directorios temporales propios: nada toca el sistema de archivos real.
#![allow(clippy::unwrap_used)]

mod support;

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sandbox_application::ports::{EngineError, WasmEngine};
use sandbox_domain::{
    Access, ExecutionOutcome, ExecutionRequest, FileSet, GuestPath, LimitKind, Mount, RelativePath,
    Termination, VolumeName,
};
use sandbox_infrastructure::{EngineSettings, VolumeSettings, WasmtimeEngine};
use support::{job_for, wasm};
use tempfile::TempDir;

/// fd del primer directorio preabierto: el espacio de trabajo si se pidió, si no el primer montaje.
const FIRST_PREOPEN: u32 = 3;

/// Generador de invitados WASI que operan sobre archivos. Cada operación que falla termina el
/// invitado con su `errno` como código de salida (0 = todo bien).
#[derive(Default)]
struct FileGuest {
    data: Vec<(u32, Vec<u8>)>,
    body: String,
    next: u32,
}

impl FileGuest {
    fn new() -> Self {
        Self {
            next: 1024,
            ..Self::default()
        }
    }

    fn place(&mut self, bytes: &[u8]) -> (u32, usize) {
        let ptr = self.next;
        self.data.push((ptr, bytes.to_vec()));
        self.next += u32::try_from(bytes.len()).unwrap() + 8;
        (ptr, bytes.len())
    }

    fn write_file(mut self, dir: u32, path: &str, contents: &[u8]) -> Self {
        let (p, pl) = self.place(path.as_bytes());
        let (c, cl) = self.place(contents);
        let _ = write!(
            self.body,
            "(call $write_file (i32.const {dir}) (i32.const {p}) (i32.const {pl}) (i32.const {c}) (i32.const {cl}))"
        );
        self
    }

    /// Escribe `len` bytes (ceros del búfer de 64 KiB) sin incrustarlos en el módulo.
    fn write_zeros(mut self, dir: u32, path: &str, len: u32) -> Self {
        assert!(len <= 65_536);
        let (p, pl) = self.place(path.as_bytes());
        let _ = write!(
            self.body,
            "(call $write_file (i32.const {dir}) (i32.const {p}) (i32.const {pl}) (i32.const 65536) (i32.const {len}))"
        );
        self
    }

    fn read_to_stdout(mut self, dir: u32, path: &str) -> Self {
        let (p, pl) = self.place(path.as_bytes());
        let _ = write!(
            self.body,
            "(call $read_file (i32.const {dir}) (i32.const {p}) (i32.const {pl}))"
        );
        self
    }

    fn symlink(mut self, target: &str, dir: u32, link: &str) -> Self {
        let (t, tl) = self.place(target.as_bytes());
        let (p, pl) = self.place(link.as_bytes());
        let _ = write!(
            self.body,
            "(call $symlink (i32.const {t}) (i32.const {tl}) (i32.const {dir}) (i32.const {p}) (i32.const {pl}))"
        );
        self
    }

    /// Abre un archivo, lo reubica en el fd 1 (`fd_renumber`) y escribe ahí para siempre: intenta
    /// hacer pasar escrituras a disco por stdout, que está exento de cuota.
    fn fill_disk_disguised_as_stdout(mut self, dir: u32, path: &str) -> Self {
        let (p, pl) = self.place(path.as_bytes());
        let _ = write!(
            self.body,
            "(call $fill_via_stdout (i32.const {dir}) (i32.const {p}) (i32.const {pl}))"
        );
        self
    }

    /// Escribe bloques de 64 KiB para siempre.
    fn fill_disk(mut self, dir: u32, path: &str) -> Self {
        let (p, pl) = self.place(path.as_bytes());
        let _ = write!(
            self.body,
            "(call $fill (i32.const {dir}) (i32.const {p}) (i32.const {pl}))"
        );
        self
    }

    fn wat(&self) -> String {
        let data = self
            .data
            .iter()
            .map(|(ptr, bytes)| {
                let escaped = bytes
                    .iter()
                    .map(|b| format!("\\{b:02x}"))
                    .collect::<Vec<_>>()
                    .concat();
                format!("(data (i32.const {ptr}) \"{escaped}\")\n")
            })
            .collect::<Vec<_>>()
            .concat();
        format!(
            r#"(module
  (import "wasi_snapshot_preview1" "path_open" (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_symlink" (func $path_symlink (param i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $proc_exit (param i32)))
  (import "wasi_snapshot_preview1" "fd_renumber" (func $fd_renumber (param i32 i32) (result i32)))
  (memory (export "memory") 2)
  {data}
  (func $check (param $errno i32)
    (if (local.get $errno) (then (call $proc_exit (local.get $errno)))))
  ;; Abre `path` relativo a `dir` siguiendo enlaces, con los derechos pedidos; el fd queda en 512.
  (func $open (param $dir i32) (param $p i32) (param $l i32) (param $oflags i32) (param $rights i64) (result i32)
    (call $check (call $path_open (local.get $dir) (i32.const 1) (local.get $p) (local.get $l) (local.get $oflags)
      (local.get $rights) (local.get $rights) (i32.const 0) (i32.const 512)))
    (i32.load (i32.const 512)))
  (func $write_file (param $dir i32) (param $p i32) (param $l i32) (param $c i32) (param $cl i32)
    (local $fd i32)
    (local.set $fd (call $open (local.get $dir) (local.get $p) (local.get $l) (i32.const 9) (i64.const 0x1FFFFFFF))) ;; CREAT|TRUNC
    (i32.store (i32.const 0) (local.get $c))
    (i32.store (i32.const 4) (local.get $cl))
    (call $check (call $fd_write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8))))
  (func $read_file (param $dir i32) (param $p i32) (param $l i32)
    (local $fd i32)
    (local.set $fd (call $open (local.get $dir) (local.get $p) (local.get $l) (i32.const 0) (i64.const 2))) ;; solo fd_read
    (i32.store (i32.const 0) (i32.const 65536))
    (i32.store (i32.const 4) (i32.const 4096))
    (call $check (call $fd_read (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8)))
    (i32.store (i32.const 4) (i32.load (i32.const 8)))
    (call $check (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
  (func $symlink (param $t i32) (param $tl i32) (param $dir i32) (param $p i32) (param $l i32)
    (call $check (call $path_symlink (local.get $t) (local.get $tl) (local.get $dir) (local.get $p) (local.get $l))))
  (func $fill (param $dir i32) (param $p i32) (param $l i32)
    (local $fd i32)
    (local.set $fd (call $open (local.get $dir) (local.get $p) (local.get $l) (i32.const 9) (i64.const 0x1FFFFFFF)))
    (i32.store (i32.const 0) (i32.const 65536))
    (i32.store (i32.const 4) (i32.const 65536))
    (loop (call $check (call $fd_write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8))) (br 0)))
    (func $fill_via_stdout (param $dir i32) (param $p i32) (param $l i32)
    (local $fd i32)
    (local.set $fd (call $open (local.get $dir) (local.get $p) (local.get $l) (i32.const 9) (i64.const 0x1FFFFFFF)))
    (call $check (call $fd_renumber (local.get $fd) (i32.const 1)))
    (i32.store (i32.const 0) (i32.const 65536))
    (i32.store (i32.const 4) (i32.const 65536))
    (loop (call $check (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))) (br 0)))
  (func (export "_start") {body}))"#,
            body = self.body
        )
    }
}

/// Host de prueba: raíces de volúmenes y espacios de trabajo en directorios temporales.
struct Host {
    root: TempDir,
    volumes: PathBuf,
    workspaces: PathBuf,
    engine: WasmtimeEngine,
}

impl Host {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let volumes = root.path().join("volumes");
        let workspaces = root.path().join("workspaces");
        let settings = EngineSettings {
            volumes: VolumeSettings {
                roots: [
                    (VolumeName::parse("datasets").unwrap(), volumes.join("datasets")),
                    (VolumeName::parse("notes").unwrap(), volumes.join("notes")),
                ]
                .into(),
                workspace_root: workspaces.clone(),
                ..VolumeSettings::default()
            },
            ..EngineSettings::default()
        };
        Self {
            root,
            volumes,
            workspaces,
            engine: WasmtimeEngine::new(settings).unwrap(),
        }
    }

    /// Directorio del host de `volume` para `tenant` (formato `tenant-<hex>`).
    fn tenant_dir(&self, volume: &str, tenant: &str) -> PathBuf {
        let hex = tenant
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .concat();
        self.volumes.join(volume).join(format!("tenant-{hex}"))
    }

    async fn run(
        &self,
        tenant: &str,
        guest: &FileGuest,
        configure: impl FnOnce(&mut ExecutionRequest),
    ) -> ExecutionOutcome {
        self.engine
            .execute(job_for(tenant, wasm(&guest.wat()), configure))
            .await
            .unwrap()
    }
}

fn mount(volume: &str, guest: &str, access: Access) -> Mount {
    Mount {
        volume: VolumeName::parse(volume).unwrap(),
        guest: GuestPath::parse(guest).unwrap(),
        access,
    }
}

fn workspace(request: &mut ExecutionRequest) {
    request.capabilities.workspace = Some(GuestPath::parse("/work").unwrap());
}

fn files(entries: &[(&str, &[u8])]) -> FileSet {
    entries
        .iter()
        .map(|(path, contents)| (RelativePath::parse(path).unwrap(), contents.to_vec()))
        .collect()
}

fn is_empty_dir(path: &Path) -> bool {
    fs::read_dir(path).map_or(true, |mut entries| entries.next().is_none())
}

#[tokio::test]
async fn workspace_starts_with_input_files_and_returns_only_new_artifacts() {
    let host = Host::new();
    let guest = FileGuest::new()
        .read_to_stdout(FIRST_PREOPEN, "src/input.txt")
        .write_file(FIRST_PREOPEN, "report.txt", b"3 palabras");

    let outcome = host
        .run("acme", &guest, |r| {
            workspace(r);
            r.files = files(&[("src/input.txt", b"uno dos tres")]);
        })
        .await;

    assert_eq!(outcome.termination, Termination::Exited { code: 0 });
    assert_eq!(outcome.stdout.lossy(), "uno dos tres");
    assert_eq!(
        outcome.artifacts.files,
        files(&[("report.txt", b"3 palabras")]),
        "la entrada intacta no vuelve"
    );
    assert!(!outcome.artifacts.truncated);
}

#[tokio::test]
async fn workspace_is_deleted_after_each_execution() {
    let host = Host::new();
    let guest = FileGuest::new().write_file(FIRST_PREOPEN, "tmp.txt", b"x");

    host.run("acme", &guest, workspace).await;
    host.run("acme", &guest, workspace).await;

    assert!(
        is_empty_dir(&host.workspaces),
        "no quedan espacios de trabajo en el host"
    );
}

#[tokio::test]
async fn read_only_volume_can_be_read_but_not_written() {
    let host = Host::new();
    let dir = host.tenant_dir("datasets", "acme");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("poema.txt"), "caminante no hay camino").unwrap();
    let datasets =
        |r: &mut ExecutionRequest| r.capabilities.mounts = vec![mount("datasets", "/data", Access::ReadOnly)];

    let read = host
        .run(
            "acme",
            &FileGuest::new().read_to_stdout(FIRST_PREOPEN, "poema.txt"),
            datasets,
        )
        .await;
    assert_eq!(read.stdout.lossy(), "caminante no hay camino");

    let write = host
        .run(
            "acme",
            &FileGuest::new().write_file(FIRST_PREOPEN, "pirata.txt", b"x"),
            datasets,
        )
        .await;
    assert_ne!(
        write.termination,
        Termination::Exited { code: 0 },
        "escribir en ro debe fallar"
    );
    assert!(!dir.join("pirata.txt").exists());
}

#[tokio::test]
async fn read_write_volumes_persist_and_are_partitioned_by_tenant() {
    let host = Host::new();
    let notes =
        |r: &mut ExecutionRequest| r.capabilities.mounts = vec![mount("notes", "/notes", Access::ReadWrite)];

    let write = host
        .run(
            "acme",
            &FileGuest::new().write_file(FIRST_PREOPEN, "todo.txt", b"secreto de acme"),
            notes,
        )
        .await;
    assert_eq!(write.termination, Termination::Exited { code: 0 });
    assert_eq!(
        fs::read(host.tenant_dir("notes", "acme").join("todo.txt")).unwrap(),
        b"secreto de acme"
    );

    let reader = FileGuest::new().read_to_stdout(FIRST_PREOPEN, "todo.txt");
    let same_tenant = host.run("acme", &reader, notes).await;
    assert_eq!(
        same_tenant.stdout.lossy(),
        "secreto de acme",
        "persiste entre ejecuciones"
    );

    let other_tenant = host.run("globex", &reader, notes).await;
    assert_ne!(other_tenant.termination, Termination::Exited { code: 0 });
    assert_eq!(
        other_tenant.stdout.lossy(),
        "",
        "otro tenant no ve los archivos de acme"
    );
}

#[tokio::test]
async fn paths_cannot_escape_a_preopened_directory() {
    let host = Host::new();
    for path in ["../../../../etc/passwd", "/etc/passwd", "sub/../../escape.txt"] {
        let outcome = host
            .run(
                "acme",
                &FileGuest::new().read_to_stdout(FIRST_PREOPEN, path),
                workspace,
            )
            .await;
        assert_ne!(
            outcome.termination,
            Termination::Exited { code: 0 },
            "{path} debería fallar"
        );
        assert_eq!(outcome.stdout.lossy(), "");
    }
}

#[tokio::test]
async fn symlinks_cannot_point_outside_the_sandbox() {
    let host = Host::new();
    let secret = host.root.path().join("secreto-del-host.txt");
    fs::write(&secret, "no deberías verme").unwrap();

    // Control positivo: un enlace que queda dentro del espacio de trabajo sí funciona.
    let inside = FileGuest::new()
        .symlink("real.txt", FIRST_PREOPEN, "alias")
        .read_to_stdout(FIRST_PREOPEN, "alias");
    let outcome = host
        .run("acme", &inside, |r| {
            workspace(r);
            r.files = files(&[("real.txt", b"dentro")]);
        })
        .await;
    assert_eq!(outcome.stdout.lossy(), "dentro");

    for target in [
        secret.to_str().unwrap(),
        "../../secreto-del-host.txt",
        "/etc/passwd",
    ] {
        let guest = FileGuest::new()
            .symlink(target, FIRST_PREOPEN, "atajo")
            .read_to_stdout(FIRST_PREOPEN, "atajo");
        let outcome = host.run("acme", &guest, workspace).await;
        assert_ne!(
            outcome.termination,
            Termination::Exited { code: 0 },
            "enlace a {target}"
        );
        assert_eq!(outcome.stdout.lossy(), "");
    }
}

#[tokio::test]
async fn runaway_writes_are_stopped_by_the_disk_quota() {
    let host = Host::new();
    let outcome = host
        .run(
            "acme",
            &FileGuest::new().fill_disk(FIRST_PREOPEN, "bomba.bin"),
            |r| {
                workspace(r);
                r.limits.disk_bytes = Some(1024 * 1024);
                r.limits.fuel = Some(u64::MAX / 4);
            },
        )
        .await;

    assert_eq!(
        outcome.termination,
        Termination::LimitExceeded {
            kind: LimitKind::Disk
        }
    );
    assert!(
        outcome.usage.wall_time < Duration::from_secs(3),
        "{:?}",
        outcome.usage.wall_time
    );
    assert!(
        is_empty_dir(&host.workspaces),
        "el espacio de trabajo se borra también al cortar"
    );
}

#[tokio::test]
async fn a_quick_write_over_quota_is_caught_when_the_guest_ends() {
    let host = Host::new();
    let outcome = host
        .run(
            "acme",
            &FileGuest::new().write_zeros(FIRST_PREOPEN, "grande.bin", 4096),
            |r| {
                workspace(r);
                r.limits.disk_bytes = Some(1024);
            },
        )
        .await;
    assert_eq!(
        outcome.termination,
        Termination::LimitExceeded {
            kind: LimitKind::Disk
        }
    );
}

#[tokio::test]
async fn input_files_do_not_count_against_the_disk_quota() {
    let host = Host::new();
    let outcome = host
        .run(
            "acme",
            &FileGuest::new().read_to_stdout(FIRST_PREOPEN, "datos.csv"),
            |r| {
                workspace(r);
                r.files = files(&[("datos.csv", &[b'1'; 4096])]);
                r.limits.disk_bytes = Some(1024);
            },
        )
        .await;
    assert_eq!(outcome.termination, Termination::Exited { code: 0 });
}

#[tokio::test]
async fn artifacts_share_the_output_budget() {
    let host = Host::new();
    let guest = FileGuest::new()
        .write_file(FIRST_PREOPEN, "a.txt", b"0123456789")
        .write_file(FIRST_PREOPEN, "b.txt", b"0123456789");

    let outcome = host
        .run("acme", &guest, |r| {
            workspace(r);
            r.limits.output_bytes = Some(15);
        })
        .await;

    assert_eq!(outcome.artifacts.files, files(&[("a.txt", b"0123456789")]));
    assert!(
        outcome.artifacts.truncated,
        "b.txt no cupo: se omite completo y se avisa"
    );
}

#[tokio::test]
async fn volumes_not_configured_on_this_host_are_refused() {
    let engine = WasmtimeEngine::new(EngineSettings::default()).unwrap();
    let job = job_for("acme", wasm(&FileGuest::new().wat()), |r| {
        r.capabilities.mounts = vec![mount("datasets", "/data", Access::ReadOnly)];
    });
    let error = engine.execute(job).await.unwrap_err();
    assert!(
        matches!(error, EngineError::CapabilityUnavailable(ref m) if m.contains("datasets")),
        "{error:?}"
    );
}

#[tokio::test]
async fn the_quota_is_enforced_before_writing_not_after() {
    let host = Host::new();
    let quota = 1024 * 1024;
    let outcome = host
        .run(
            "acme",
            &FileGuest::new().fill_disk(FIRST_PREOPEN, "bomba.bin"),
            |r| {
                r.capabilities.mounts = vec![mount("notes", "/notes", Access::ReadWrite)];
                r.limits.disk_bytes = Some(quota);
                r.limits.fuel = Some(u64::MAX / 4);
            },
        )
        .await;

    assert_eq!(
        outcome.termination,
        Termination::LimitExceeded {
            kind: LimitKind::Disk
        }
    );
    let written = fs::metadata(host.tenant_dir("notes", "acme").join("bomba.bin"))
        .unwrap()
        .len();
    assert!(
        written <= quota,
        "en el host quedaron {written} bytes con cuota de {quota}"
    );
}

#[tokio::test]
async fn disguising_a_file_as_stdout_does_not_escape_the_quota() {
    let host = Host::new();
    let outcome = host
        .run(
            "acme",
            &FileGuest::new().fill_disk_disguised_as_stdout(FIRST_PREOPEN, "oculto.bin"),
            |r| {
                workspace(r);
                r.limits.disk_bytes = Some(1024 * 1024);
                r.limits.fuel = Some(u64::MAX / 4);
            },
        )
        .await;
    assert_eq!(
        outcome.termination,
        Termination::LimitExceeded {
            kind: LimitKind::Disk
        }
    );
}
