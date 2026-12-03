//! Caso de uso: consultar qué puede pedir un tenant (para que el agente no adivine).

use std::sync::Arc;

use sandbox_domain::{Principal, SandboxPolicy};
use thiserror::Error;

use crate::ports::{PolicyRepository, PortError, RuntimeCatalog, RuntimeInfo};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DescribeError {
    #[error("el tenant no tiene política de sandbox")]
    NoPolicy,
    #[error("fallo de infraestructura: {0}")]
    Port(#[from] PortError),
}

/// La política del tenant y los runtimes que de verdad puede usar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyView {
    pub policy: SandboxPolicy,
    /// Permitidos por la política **e** instalados, con su versión.
    pub runtimes: Vec<RuntimeInfo>,
}

#[derive(Clone)]
pub struct DescribePolicy {
    policies: Arc<dyn PolicyRepository>,
    runtimes: Arc<dyn RuntimeCatalog>,
}

impl std::fmt::Debug for DescribePolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DescribePolicy").finish_non_exhaustive()
    }
}

impl DescribePolicy {
    pub fn new(policies: Arc<dyn PolicyRepository>, runtimes: Arc<dyn RuntimeCatalog>) -> Self {
        Self { policies, runtimes }
    }

    pub async fn describe(&self, principal: &Principal) -> Result<PolicyView, DescribeError> {
        let policy = self
            .policies
            .policy_for(&principal.tenant)
            .await?
            .ok_or(DescribeError::NoPolicy)?;
        let runtimes = self
            .runtimes
            .installed()
            .await?
            .into_iter()
            .filter(|runtime| policy.runtimes_allowed().contains(&runtime.name))
            .collect();
        Ok(PolicyView { policy, runtimes })
    }
}
