//! Caso de uso: ejecutar un módulo bajo la política de su tenant.

use std::sync::Arc;

use sandbox_domain::{
    Authorization, ExecutionId, ExecutionOutcome, ExecutionRequest, ModuleDigest, PolicyViolation,
};
use thiserror::Error;

use crate::ports::{
    EngineError, ExecutionJournal, IdGenerator, Job, JournalEntry, ModuleRepository, PolicyRepository,
    PortError, ToolGateway, WasmEngine,
};
use crate::tools::{SessionScope, ToolSession};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RunError {
    #[error("el tenant no tiene política de sandbox")]
    NoPolicy,
    #[error("la política rechazó la ejecución ({} motivo(s))", .0.len())]
    Denied(Vec<PolicyViolation>),
    /// Mismo error si no existe o es de otro tenant: no se revela qué digests existen.
    #[error("módulo {0} no encontrado")]
    ModuleNotFound(ModuleDigest),
    #[error(transparent)]
    Engine(#[from] EngineError),
    #[error("fallo de infraestructura: {0}")]
    Port(#[from] PortError),
}

/// Ejecución concluida (con éxito, trap o límite agotado: todos son resultados válidos).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionReport {
    pub id: ExecutionId,
    pub authorization: Authorization,
    pub outcome: ExecutionOutcome,
}

#[derive(Clone)]
pub struct RunInSandbox {
    policies: Arc<dyn PolicyRepository>,
    modules: Arc<dyn ModuleRepository>,
    engine: Arc<dyn WasmEngine>,
    journal: Arc<dyn ExecutionJournal>,
    ids: Arc<dyn IdGenerator>,
    tools: Arc<dyn ToolGateway>,
}

impl std::fmt::Debug for RunInSandbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunInSandbox").finish_non_exhaustive()
    }
}

impl RunInSandbox {
    pub fn new(
        policies: Arc<dyn PolicyRepository>,
        modules: Arc<dyn ModuleRepository>,
        engine: Arc<dyn WasmEngine>,
        journal: Arc<dyn ExecutionJournal>,
        ids: Arc<dyn IdGenerator>,
        tools: Arc<dyn ToolGateway>,
    ) -> Self {
        Self {
            policies,
            modules,
            engine,
            journal,
            ids,
            tools,
        }
    }

    /// política → autorización → módulo → auditoría de inicio → motor → auditoría de fin.
    ///
    /// Invariante: no hay ejecución sin un `Started` registrado antes y sin un `Finished` después.
    pub async fn run(&self, request: ExecutionRequest) -> Result<ExecutionReport, RunError> {
        let principal = request.principal.clone();
        let correlation = request.correlation.clone();
        let policy = self
            .policies
            .policy_for(&principal.tenant)
            .await?
            .ok_or(RunError::NoPolicy)?;

        let authorization = match policy.authorize(&request) {
            Ok(authorization) => authorization,
            Err(violations) => {
                self.journal
                    .record(JournalEntry::Denied {
                        correlation,
                        principal,
                        digest: request.module,
                        violations: violations.clone(),
                    })
                    .await?;
                return Err(RunError::Denied(violations));
            }
        };

        let module = self
            .modules
            .load(&principal.tenant, &request.module)
            .await?
            .ok_or_else(|| RunError::ModuleNotFound(request.module.clone()))?;

        let id = self.ids.execution_id();
        self.journal
            .record(JournalEntry::Started {
                correlation: correlation.clone(),
                id: id.clone(),
                principal: principal.clone(),
                digest: request.module.clone(),
                authorization: authorization.clone(),
            })
            .await?;

        let tools = ToolSession::new(
            self.tools.clone(),
            self.journal.clone(),
            SessionScope {
                principal: principal.clone(),
                execution_id: id.clone(),
                correlation: correlation.clone(),
                granted: authorization.grant().tools().clone(),
                budget: authorization.limits().tool_calls,
            },
        );
        let result = self
            .engine
            .execute(Job {
                execution_id: id.clone(),
                tenant: principal.tenant.clone(),
                digest: request.module,
                module,
                args: request.args,
                stdin: request.stdin,
                files: request.files,
                authorization: authorization.clone(),
                tools,
            })
            .await;

        self.journal
            .record(JournalEntry::Finished {
                correlation,
                id: id.clone(),
                principal,
                result: result.clone(),
            })
            .await?;

        Ok(ExecutionReport {
            id,
            authorization,
            outcome: result?,
        })
    }
}
