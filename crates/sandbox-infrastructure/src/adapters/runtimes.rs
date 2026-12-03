//! Runtimes de lenguaje instalados por el operador (ADR 0011).
//!
//! Cada intérprete se carga al arrancar y se compara con el SHA-256 **fijado en la
//! configuración**: un archivo cambiado (actualización accidental o manipulación) impide
//! arrancar en lugar de ejecutar otro intérprete. El agente nunca sube intérpretes.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use sandbox_application::ports::{PortError, ResolvedRuntime, RuntimeCatalog, RuntimeInfo};
use sandbox_domain::{GuestPath, ModuleDigest, RuntimeName};

use super::modules::digest_of;

/// Lo que el operador declara de un runtime (los archivos montados van al motor).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeDefinition {
    pub name: RuntimeName,
    pub version: String,
    /// Intérprete WASI (`.wasm`) en el host.
    pub module: PathBuf,
    /// SHA-256 esperado del intérprete.
    pub sha256: ModuleDigest,
    pub argv: Vec<String>,
    pub source_path: GuestPath,
}

/// Catálogo inmutable: los intérpretes ya leídos y verificados.
#[derive(Debug, Clone, Default)]
pub struct InstalledRuntimes {
    runtimes: Arc<BTreeMap<RuntimeName, ResolvedRuntime>>,
}

impl InstalledRuntimes {
    /// Lee y verifica cada intérprete. Falla con el primero que no exista o no coincida.
    pub fn load(definitions: &[RuntimeDefinition]) -> Result<Self, PortError> {
        let mut runtimes = BTreeMap::new();
        for definition in definitions {
            let bytes = std::fs::read(&definition.module).map_err(|error| {
                PortError(format!(
                    "runtime '{}': no se pudo leer {}: {error} (¿scripts/fetch-runtimes.sh?)",
                    definition.name,
                    definition.module.display()
                ))
            })?;
            let digest = digest_of(&bytes);
            if digest != definition.sha256 {
                return Err(PortError(format!(
                    "runtime '{}': {} tiene sha256 {digest}, se esperaba {}",
                    definition.name,
                    definition.module.display(),
                    definition.sha256
                )));
            }
            runtimes.insert(
                definition.name.clone(),
                ResolvedRuntime {
                    name: definition.name.clone(),
                    version: definition.version.clone(),
                    module: Arc::from(bytes),
                    digest,
                    argv: definition.argv.clone(),
                    source_path: definition.source_path.clone(),
                },
            );
        }
        Ok(Self {
            runtimes: Arc::new(runtimes),
        })
    }

    /// Intérpretes cargados, para precompilarlos al arrancar.
    pub fn modules(&self) -> impl Iterator<Item = &ResolvedRuntime> {
        self.runtimes.values()
    }
}

#[async_trait]
impl RuntimeCatalog for InstalledRuntimes {
    async fn resolve(&self, name: &RuntimeName) -> Result<Option<ResolvedRuntime>, PortError> {
        Ok(self.runtimes.get(name).cloned())
    }

    async fn installed(&self) -> Result<Vec<RuntimeInfo>, PortError> {
        Ok(self
            .runtimes
            .values()
            .map(|runtime| RuntimeInfo {
                name: runtime.name.clone(),
                version: runtime.version.clone(),
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn definition(dir: &std::path::Path, sha256: ModuleDigest) -> RuntimeDefinition {
        RuntimeDefinition {
            name: RuntimeName::parse("python").unwrap(),
            version: "3.15.2".into(),
            module: dir.join("python.wasm"),
            sha256,
            argv: vec!["python".into()],
            source_path: GuestPath::parse("/runtime/src/main.py").unwrap(),
        }
    }

    #[tokio::test]
    async fn an_interpreter_with_the_pinned_hash_is_installed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("python.wasm"), b"\0asm").unwrap();
        let catalog = InstalledRuntimes::load(&[definition(dir.path(), digest_of(b"\0asm"))]).unwrap();

        let resolved = catalog
            .resolve(&RuntimeName::parse("python").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&*resolved.module, b"\0asm");
        assert_eq!(catalog.installed().await.unwrap()[0].version, "3.15.2");
        assert!(
            catalog
                .resolve(&RuntimeName::parse("ruby").unwrap())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_tampered_or_missing_interpreter_prevents_startup() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("python.wasm"), b"\0asm-otro").unwrap();
        let error = InstalledRuntimes::load(&[definition(dir.path(), digest_of(b"\0asm"))]).unwrap_err();
        assert!(error.0.contains("se esperaba"), "{error}");

        let missing = tempfile::tempdir().unwrap();
        let error = InstalledRuntimes::load(&[definition(missing.path(), digest_of(b"\0asm"))]).unwrap_err();
        assert!(error.0.contains("fetch-runtimes"), "{error}");
    }
}
