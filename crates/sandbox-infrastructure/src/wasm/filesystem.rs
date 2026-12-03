//! Sistema de archivos del invitado: volúmenes del tenant, espacio de trabajo efímero,
//! medición de disco y recolección de artefactos (ADR 0006), y los archivos de los runtimes de
//! lenguaje: el script y la biblioteca del intérprete, de solo lectura bajo `/runtime` (ADR 0011).
//!
//! Todo aquí es IO bloqueante: el motor lo llama desde `spawn_blocking`.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sandbox_application::ports::{EngineError, ScriptJob};
use sandbox_domain::{Access, Artifacts, FileSet, Grant, GuestPath, RelativePath, TenantId};
use tempfile::TempDir;
use wasmtime_wasi::FsPerms;

use crate::paths::tenant_dir_name;

/// Dónde viven los volúmenes en el host. Lo define el operador; el agente solo nombra volúmenes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeSettings {
    /// Raíz de cada volumen. El directorio de un tenant es `<raíz>/tenant-<hex del id>`.
    pub roots: BTreeMap<sandbox_domain::VolumeName, PathBuf>,
    /// Directorio donde se crean (y borran) los espacios de trabajo efímeros.
    pub workspace_root: PathBuf,
    /// Cada cuánto se mide el disco escribible durante la ejecución.
    pub disk_poll: Duration,
    /// Entradas máximas (archivos + directorios) por ejecución en lo escribible: protege los
    /// inodos del host y acota el costo de medir.
    pub max_entries: usize,
}

impl Default for VolumeSettings {
    fn default() -> Self {
        Self {
            roots: BTreeMap::new(),
            workspace_root: std::env::temp_dir().join("agent-sandbox-workspaces"),
            disk_poll: Duration::from_millis(25),
            max_entries: 10_000,
        }
    }
}

/// Archivos que el operador instala con un runtime (ADR 0011).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeSettings {
    /// Directorios del host montados de solo lectura (p. ej. `/runtime/lib` → biblioteca estándar).
    pub assets: Vec<(GuestPath, PathBuf)>,
    /// Variables de entorno del intérprete (p. ej. `PYTHONHOME`). Prevalecen sobre las del agente.
    pub env: Vec<(String, String)>,
}

/// Directorio del host que se preabre en el invitado.
#[derive(Debug)]
pub(crate) struct Preopen {
    pub(crate) host: PathBuf,
    pub(crate) guest: String,
    pub(crate) perms: FsPerms,
}

/// Sistema de archivos listo para una ejecución. Al soltarse borra el espacio de trabajo.
#[derive(Debug)]
pub(crate) struct PreparedFs {
    /// Orden de preapertura: espacio de trabajo primero (fd 3), luego montajes en el orden pedido
    /// y, al final, los del runtime (directorio del script y luego sus archivos).
    pub(crate) preopens: Vec<Preopen>,
    workspace: Option<TempDir>,
    /// Directorio temporal con el script (solo lectura para el invitado). Se guarda solo para que
    /// se borre al soltarse `PreparedFs`.
    _source: Option<TempDir>,
    writable: Vec<PathBuf>,
    /// Bytes en lo escribible al empezar (después de copiar los archivos de entrada).
    baseline_bytes: u64,
}

/// Uso medido de lo escribible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DiskUsage {
    pub(crate) bytes: u64,
    pub(crate) entries: usize,
}

impl PreparedFs {
    /// Resuelve volúmenes y crea el espacio de trabajo con sus archivos de entrada.
    pub(crate) fn prepare(
        settings: &VolumeSettings,
        tenant: &TenantId,
        grant: &Grant,
        files: &FileSet,
        script: Option<(&ScriptJob, &RuntimeSettings)>,
    ) -> Result<Self, EngineError> {
        let mut preopens = Vec::new();
        let mut writable = Vec::new();

        let workspace = match grant.workspace() {
            Some(guest) => {
                let dir = create_workspace(&settings.workspace_root, files).map_err(io_error)?;
                preopens.push(preopen(dir.path().to_owned(), guest, Access::ReadWrite));
                writable.push(dir.path().to_owned());
                Some(dir)
            }
            None => None,
        };

        for mount in grant.mounts() {
            let root = settings.roots.get(&mount.volume).ok_or_else(|| {
                EngineError::CapabilityUnavailable(format!(
                    "el volumen '{}' no está configurado en este host",
                    mount.volume
                ))
            })?;
            let dir = root.join(tenant_dir_name(tenant));
            fs::create_dir_all(&dir).map_err(io_error)?;
            if mount.access == Access::ReadWrite {
                writable.push(dir.clone());
            }
            preopens.push(preopen(dir, &mount.guest, mount.access));
        }

        let source = match script {
            Some((script, runtime)) => {
                let (dir, guest_dir) = place_source(&settings.workspace_root, script).map_err(io_error)?;
                preopens.push(preopen(dir.path().to_owned(), &guest_dir, Access::ReadOnly));
                for (guest, host) in &runtime.assets {
                    preopens.push(preopen(host.clone(), guest, Access::ReadOnly));
                }
                Some(dir)
            }
            None => None,
        };

        let mut prepared = Self {
            preopens,
            workspace,
            _source: source,
            writable,
            baseline_bytes: 0,
        };
        prepared.baseline_bytes = prepared.usage(usize::MAX).map_err(io_error)?.bytes;
        Ok(prepared)
    }

    pub(crate) fn has_writable(&self) -> bool {
        !self.writable.is_empty()
    }

    pub(crate) fn writable_dirs(&self) -> Vec<PathBuf> {
        self.writable.clone()
    }

    pub(crate) fn baseline_bytes(&self) -> u64 {
        self.baseline_bytes
    }

    pub(crate) fn usage(&self, max_entries: usize) -> io::Result<DiskUsage> {
        measure(&self.writable, max_entries)
    }

    /// Archivos nuevos o modificados del espacio de trabajo, hasta `budget` bytes.
    pub(crate) fn collect_artifacts(&self, inputs: &FileSet, budget: u64, max_entries: usize) -> Artifacts {
        let Some(workspace) = &self.workspace else {
            return Artifacts::default();
        };
        let mut artifacts = Artifacts::default();
        let mut remaining = budget;
        for (relative, size) in regular_files(workspace.path(), max_entries) {
            let Ok(path) = RelativePath::parse(&relative) else {
                artifacts.truncated = true;
                continue;
            };
            if size > remaining {
                artifacts.truncated = true;
                continue;
            }
            let Ok(contents) = fs::read(workspace.path().join(&relative)) else {
                continue;
            };
            if inputs.get(&path) == Some(contents.as_slice()) {
                continue;
            }
            remaining -= contents.len() as u64;
            artifacts.files.insert(path, contents);
        }
        artifacts
    }
}

fn preopen(host: PathBuf, guest: &GuestPath, access: Access) -> Preopen {
    let perms = match access {
        Access::ReadOnly => FsPerms::ReadOnly,
        Access::ReadWrite => FsPerms::ReadWrite,
    };
    Preopen {
        host,
        guest: guest.as_str().to_owned(),
        perms,
    }
}

/// Escribe el script en un directorio nuevo y devuelve también la ruta del invitado donde se
/// monta (el directorio de `source_path`).
fn place_source(root: &Path, script: &ScriptJob) -> io::Result<(TempDir, GuestPath)> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "ruta del script sin directorio");
    let (guest_dir, file_name) = script.source_path.as_str().rsplit_once('/').ok_or_else(invalid)?;
    let guest_dir = GuestPath::parse(guest_dir).map_err(|_| invalid())?;
    fs::create_dir_all(root)?;
    let dir = tempfile::Builder::new().prefix("src-").tempdir_in(root)?;
    fs::write(dir.path().join(file_name), script.source.as_bytes())?;
    Ok((dir, guest_dir))
}

fn create_workspace(root: &Path, files: &FileSet) -> io::Result<TempDir> {
    fs::create_dir_all(root)?;
    let dir = tempfile::Builder::new().prefix("ws-").tempdir_in(root)?;
    for (path, contents) in files.iter() {
        // `RelativePath` no tiene `..` ni raíz: unir segmento a segmento no sale del directorio.
        let target = path
            .segments()
            .fold(dir.path().to_owned(), |acc, segment| acc.join(segment));
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(target, contents)?;
    }
    Ok(dir)
}

/// Suma tamaños sin seguir enlaces simbólicos. Se detiene al pasar de `max_entries`.
pub(crate) fn measure(dirs: &[PathBuf], max_entries: usize) -> io::Result<DiskUsage> {
    let mut usage = DiskUsage { bytes: 0, entries: 0 };
    let mut pending: Vec<PathBuf> = dirs.to_vec();
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let metadata = entry.metadata()?; // `DirEntry::metadata` no sigue enlaces
            usage.entries += 1;
            if usage.entries > max_entries {
                return Ok(usage);
            }
            if metadata.is_dir() {
                pending.push(entry.path());
            } else {
                usage.bytes += metadata.len();
            }
        }
    }
    Ok(usage)
}

/// Archivos regulares bajo `root` (ruta relativa con `/`, tamaño), ordenados; sin enlaces.
fn regular_files(root: &Path, max_entries: usize) -> Vec<(String, u64)> {
    let mut files = Vec::new();
    let mut pending = vec![(root.to_owned(), String::new())];
    let mut seen = 0usize;
    while let Some((dir, prefix)) = pending.pop() {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            seen += 1;
            if seen > max_entries {
                break;
            }
            let Ok(metadata) = entry.metadata() else { continue };
            let name = entry.file_name().to_string_lossy().into_owned();
            let relative = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            if metadata.is_dir() {
                pending.push((entry.path(), relative));
            } else if metadata.is_file() {
                files.push((relative, metadata.len()));
            }
        }
    }
    files.sort();
    files
}

#[allow(clippy::needless_pass_by_value)] // firma para `map_err`
fn io_error(error: io::Error) -> EngineError {
    EngineError::Internal(format!("sistema de archivos del host: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measure_counts_bytes_and_entries_without_following_links() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("sub")).unwrap();
        fs::write(dir.path().join("sub/a.txt"), b"12345").unwrap();
        fs::write(dir.path().join("b.txt"), b"123").unwrap();
        let usage = measure(&[dir.path().to_owned()], 100).unwrap();
        assert_eq!(usage, DiskUsage { bytes: 8, entries: 3 });
        assert_eq!(
            measure(&[dir.path().to_owned()], 1).unwrap().entries,
            2,
            "corta al pasar el máximo"
        );
    }
}
