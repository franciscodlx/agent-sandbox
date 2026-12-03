//! Caso de uso: subir un módulo WebAssembly.

use std::sync::Arc;

use sandbox_domain::{CorrelationId, ModuleDigest, Principal};
use thiserror::Error;

use crate::ports::{
    ExecutionJournal, JournalEntry, ModuleBytes, ModuleRejected, ModuleRepository, PolicyRepository,
    PortError, WasmEngine,
};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UploadError {
    #[error("el tenant no tiene política de sandbox")]
    NoPolicy,
    #[error("el módulo pesa {bytes} bytes; el máximo es {max}")]
    TooLarge { bytes: usize, max: usize },
    #[error(transparent)]
    Rejected(#[from] ModuleRejected),
    #[error("fallo de infraestructura: {0}")]
    Port(#[from] PortError),
}

#[derive(Clone)]
pub struct UploadModule {
    policies: Arc<dyn PolicyRepository>,
    modules: Arc<dyn ModuleRepository>,
    engine: Arc<dyn WasmEngine>,
    journal: Arc<dyn ExecutionJournal>,
    max_module_bytes: usize,
}

impl std::fmt::Debug for UploadModule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UploadModule")
            .field("max_module_bytes", &self.max_module_bytes)
            .finish_non_exhaustive()
    }
}

impl UploadModule {
    pub fn new(
        policies: Arc<dyn PolicyRepository>,
        modules: Arc<dyn ModuleRepository>,
        engine: Arc<dyn WasmEngine>,
        journal: Arc<dyn ExecutionJournal>,
        max_module_bytes: usize,
    ) -> Self {
        Self {
            policies,
            modules,
            engine,
            journal,
            max_module_bytes,
        }
    }

    /// Valida (tamaño → formato) antes de guardar: el almacén solo contiene módulos ejecutables.
    pub async fn upload(
        &self,
        principal: &Principal,
        correlation: Option<CorrelationId>,
        bytes: ModuleBytes,
    ) -> Result<ModuleDigest, UploadError> {
        if self.policies.policy_for(&principal.tenant).await?.is_none() {
            return Err(UploadError::NoPolicy);
        }
        if bytes.len() > self.max_module_bytes {
            return Err(UploadError::TooLarge {
                bytes: bytes.len(),
                max: self.max_module_bytes,
            });
        }
        self.engine.validate(&bytes)?;
        let size = bytes.len();
        let digest = self.modules.store(&principal.tenant, bytes).await?;
        self.journal
            .record(JournalEntry::ModuleStored {
                correlation,
                principal: principal.clone(),
                digest: digest.clone(),
                bytes: size,
            })
            .await?;
        Ok(digest)
    }
}
