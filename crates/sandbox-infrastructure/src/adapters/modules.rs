//! Almacén de módulos en disco, direccionado por contenido y particionado por tenant.
//!
//! `<raíz>/tenant-<hex>/<sha256>.wasm`. Escritura atómica (archivo temporal + `rename`): un
//! lector nunca ve un módulo a medias, y subir dos veces el mismo binario es idempotente.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use sandbox_application::ports::{ModuleBytes, ModuleRepository, PortError};
use sandbox_domain::{ModuleDigest, TenantId};
use sha2::{Digest, Sha256};

use crate::paths::tenant_dir_name;

#[derive(Debug, Clone)]
pub struct FsModuleRepository {
    root: PathBuf,
}

impl FsModuleRepository {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn path(root: &Path, tenant: &TenantId, digest: &ModuleDigest) -> PathBuf {
        root.join(tenant_dir_name(tenant))
            .join(format!("{}.wasm", digest.hex()))
    }
}

/// SHA-256 del binario: la identidad del módulo.
pub fn digest_of(bytes: &[u8]) -> ModuleDigest {
    let hex = hex::encode(Sha256::digest(bytes));
    // 64 caracteres hex en minúsculas: siempre válido.
    ModuleDigest::parse(&hex).unwrap_or_else(|_| unreachable!("sha256 produce un digest válido"))
}

#[async_trait]
impl ModuleRepository for FsModuleRepository {
    async fn store(&self, tenant: &TenantId, bytes: ModuleBytes) -> Result<ModuleDigest, PortError> {
        let root = self.root.clone();
        let tenant = tenant.clone();
        tokio::task::spawn_blocking(move || {
            let digest = digest_of(&bytes);
            let target = Self::path(&root, &tenant, &digest);
            if target.exists() {
                return Ok(digest);
            }
            let dir = target.parent().unwrap_or(&root);
            std::fs::create_dir_all(dir)?;
            let mut temp = tempfile::NamedTempFile::new_in(dir)?;
            temp.write_all(&bytes)?;
            temp.as_file().sync_all()?;
            temp.persist(&target).map_err(|error| error.error)?;
            Ok(digest)
        })
        .await
        .map_err(|error| PortError(format!("almacén de módulos: {error}")))?
        .map_err(|error: std::io::Error| PortError(format!("almacén de módulos: {error}")))
    }

    async fn load(&self, tenant: &TenantId, digest: &ModuleDigest) -> Result<Option<ModuleBytes>, PortError> {
        let path = Self::path(&self.root, tenant, digest);
        match tokio::fs::read(&path).await {
            Ok(bytes) => Ok(Some(ModuleBytes::from(bytes))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(PortError(format!("almacén de módulos: {error}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tenant(id: &str) -> TenantId {
        TenantId::parse(id).unwrap()
    }

    #[tokio::test]
    async fn stores_by_content_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let repo = FsModuleRepository::new(dir.path());
        let bytes = ModuleBytes::from(&b"\0asm\x01\0\0\0"[..]);

        let first = repo.store(&tenant("acme"), bytes.clone()).await.unwrap();
        let second = repo.store(&tenant("acme"), bytes.clone()).await.unwrap();

        assert_eq!(first, second);
        assert_eq!(first, digest_of(&bytes));
        assert_eq!(
            repo.load(&tenant("acme"), &first).await.unwrap().as_deref(),
            Some(&bytes[..])
        );
    }

    #[tokio::test]
    async fn another_tenant_cannot_load_it_even_knowing_the_digest() {
        let dir = tempfile::tempdir().unwrap();
        let repo = FsModuleRepository::new(dir.path());
        let digest = repo
            .store(&tenant("acme"), ModuleBytes::from(&b"modulo"[..]))
            .await
            .unwrap();
        assert_eq!(repo.load(&tenant("globex"), &digest).await.unwrap(), None);
    }

    #[test]
    fn digest_is_sha256() {
        assert_eq!(
            digest_of(b"").to_string(),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
