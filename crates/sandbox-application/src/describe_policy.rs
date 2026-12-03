//! Caso de uso: consultar qué puede pedir un tenant (para que el agente no adivine).

use std::sync::Arc;

use sandbox_domain::{Principal, SandboxPolicy};
use thiserror::Error;

use crate::ports::{PolicyRepository, PortError};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DescribeError {
    #[error("el tenant no tiene política de sandbox")]
    NoPolicy,
    #[error("fallo de infraestructura: {0}")]
    Port(#[from] PortError),
}

#[derive(Clone)]
pub struct DescribePolicy {
    policies: Arc<dyn PolicyRepository>,
}

impl std::fmt::Debug for DescribePolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DescribePolicy").finish_non_exhaustive()
    }
}

impl DescribePolicy {
    pub fn new(policies: Arc<dyn PolicyRepository>) -> Self {
        Self { policies }
    }

    pub async fn describe(&self, principal: &Principal) -> Result<SandboxPolicy, DescribeError> {
        self.policies
            .policy_for(&principal.tenant)
            .await?
            .ok_or(DescribeError::NoPolicy)
    }
}
