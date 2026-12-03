//! Caso de uso: ejecutar un módulo bajo la política de su tenant.

use std::sync::Arc;

use sandbox_domain::{
    Authorization, ExecutionId, ExecutionOutcome, ExecutionRequest, ModuleDigest, PolicyViolation,
};
use thiserror::Error;

use crate::ports::{
    AdmissionControl, EngineError, ExecutionJournal, IdGenerator, Job, JournalEntry, ModuleRepository,
    Overloaded, PolicyRepository, PortError, ToolGateway, WasmEngine,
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
    /// Sobrecarga: reintentable. La petición era válida.
    #[error(transparent)]
    Overloaded(#[from] Overloaded),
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

/// Puertos que necesita [`RunInSandbox`], con nombre para que el cableado se lea solo.
#[derive(Clone)]
pub struct RunDependencies {
    pub policies: Arc<dyn PolicyRepository>,
    pub modules: Arc<dyn ModuleRepository>,
    pub engine: Arc<dyn WasmEngine>,
    pub journal: Arc<dyn ExecutionJournal>,
    pub ids: Arc<dyn IdGenerator>,
    pub tools: Arc<dyn ToolGateway>,
    pub admission: Arc<dyn AdmissionControl>,
}

impl std::fmt::Debug for RunDependencies {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunDependencies").finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct RunInSandbox {
    deps: RunDependencies,
}

impl std::fmt::Debug for RunInSandbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunInSandbox").finish_non_exhaustive()
    }
}

impl RunInSandbox {
    pub fn new(deps: RunDependencies) -> Self {
        Self { deps }
    }

    /// política → autorización → módulo → admisión → auditoría de inicio → motor → auditoría de fin.
    ///
    /// Invariante: no hay ejecución sin un `Started` registrado antes y sin un `Finished` después.
    /// La admisión va después de la política y del módulo: una petición inválida no ocupa cupo
    /// ni espera en cola.
    pub async fn run(&self, request: ExecutionRequest) -> Result<ExecutionReport, RunError> {
        let principal = request.principal.clone();
        let correlation = request.correlation.clone();
        let policy = self
            .deps
            .policies
            .policy_for(&principal.tenant)
            .await?
            .ok_or(RunError::NoPolicy)?;

        let authorization = match policy.authorize(&request) {
            Ok(authorization) => authorization,
            Err(violations) => {
                self.deps
                    .journal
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
            .deps
            .modules
            .load(&principal.tenant, &request.module)
            .await?
            .ok_or_else(|| RunError::ModuleNotFound(request.module.clone()))?;

        // El cupo se mantiene hasta que el motor termina (se suelta al salir de la función).
        let _permit = match self.deps.admission.admit(&principal.tenant).await {
            Ok(permit) => permit,
            Err(reason) => {
                self.deps
                    .journal
                    .record(JournalEntry::Throttled {
                        correlation,
                        principal,
                        digest: request.module,
                        reason,
                    })
                    .await?;
                return Err(RunError::Overloaded(reason));
            }
        };

        let id = self.deps.ids.execution_id();
        self.deps
            .journal
            .record(JournalEntry::Started {
                correlation: correlation.clone(),
                id: id.clone(),
                principal: principal.clone(),
                digest: request.module.clone(),
                authorization: authorization.clone(),
            })
            .await?;

        let tools = ToolSession::new(
            self.deps.tools.clone(),
            self.deps.journal.clone(),
            SessionScope {
                principal: principal.clone(),
                execution_id: id.clone(),
                correlation: correlation.clone(),
                granted: authorization.grant().tools().clone(),
                budget: authorization.limits().tool_calls,
            },
        );
        let result = self
            .deps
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

        self.deps
            .journal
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
