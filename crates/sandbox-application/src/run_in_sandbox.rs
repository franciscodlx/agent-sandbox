//! Caso de uso: ejecutar un módulo bajo la política de su tenant.

use std::sync::Arc;

use sandbox_domain::{
    Authorization, CorrelationId, ExecutionId, ExecutionOutcome, ExecutionRequest, ModuleDigest,
    PolicyViolation, Principal, Program, RuntimeName,
};
use thiserror::Error;

use crate::control::RunControl;
use crate::ports::{
    AdmissionControl, AdmissionPermit, EngineError, ExecutionJournal, IdGenerator, Job, JournalEntry,
    ModuleBytes, ModuleRepository, Overloaded, PolicyRepository, PortError, RuntimeCatalog, ScriptJob,
    ToolGateway, WasmEngine,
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
    /// La política lo permite pero el operador no lo instaló (o no está disponible).
    #[error("el runtime '{0}' no está instalado en este sandbox")]
    RuntimeUnavailable(RuntimeName),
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
    pub runtimes: Arc<dyn RuntimeCatalog>,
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
        self.prepare(request).await?.execute().await
    }

    /// Todo lo anterior al motor: política, autorización, módulo, cupo y `Started`. Si devuelve
    /// `Ok`, la ejecución ya está auditada y tiene cupo: solo falta [`PreparedRun::execute`]
    /// (ahora o en segundo plano, ADR 0013).
    pub async fn prepare(&self, request: ExecutionRequest) -> Result<PreparedRun, RunError> {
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
                        program: request.program,
                        violations: violations.clone(),
                    })
                    .await?;
                return Err(RunError::Denied(violations));
            }
        };

        let Executable {
            digest,
            module,
            args,
            script,
        } = self
            .executable(&principal.tenant, &request.program, request.args)
            .await?;

        // El cupo viaja con la ejecución preparada y se suelta cuando termina el motor.
        let permit = self
            .admit(&principal, correlation.as_ref(), &request.program)
            .await?;

        let id = self.deps.ids.execution_id();
        self.deps
            .journal
            .record(JournalEntry::Started {
                correlation: correlation.clone(),
                id: id.clone(),
                principal: principal.clone(),
                program: request.program,
                module: digest.clone(),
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
        let job = Job {
            execution_id: id,
            tenant: principal.tenant.clone(),
            digest,
            module,
            args,
            stdin: request.stdin,
            files: request.files,
            authorization: authorization.clone(),
            script,
            tools,
            control: RunControl::new(authorization.limits().output_bytes),
        };
        Ok(PreparedRun {
            engine: self.deps.engine.clone(),
            journal: self.deps.journal.clone(),
            principal,
            correlation,
            authorization,
            job,
            _permit: permit,
        })
    }

    /// Pide un cupo de ejecución; si no lo hay, lo audita (`Throttled`) y rechaza.
    async fn admit(
        &self,
        principal: &Principal,
        correlation: Option<&CorrelationId>,
        program: &Program,
    ) -> Result<AdmissionPermit, RunError> {
        match self.deps.admission.admit(&principal.tenant).await {
            Ok(permit) => Ok(permit),
            Err(reason) => {
                self.deps
                    .journal
                    .record(JournalEntry::Throttled {
                        correlation: correlation.cloned(),
                        principal: principal.clone(),
                        program: program.clone(),
                        reason,
                    })
                    .await?;
                Err(RunError::Overloaded(reason))
            }
        }
    }

    /// Qué binario corre y con qué `argv`. Un script corre en el intérprete de su runtime:
    /// `argv` = argumentos del runtime + ruta del script + argumentos del usuario.
    async fn executable(
        &self,
        tenant: &sandbox_domain::TenantId,
        program: &Program,
        args: Vec<String>,
    ) -> Result<Executable, RunError> {
        match program {
            Program::Module(digest) => {
                let module = self
                    .deps
                    .modules
                    .load(tenant, digest)
                    .await?
                    .ok_or_else(|| RunError::ModuleNotFound(digest.clone()))?;
                Ok(Executable {
                    digest: digest.clone(),
                    module,
                    args,
                    script: None,
                })
            }
            Program::Script(script) => {
                let runtime = self
                    .deps
                    .runtimes
                    .resolve(&script.runtime)
                    .await?
                    .ok_or_else(|| RunError::RuntimeUnavailable(script.runtime.clone()))?;
                let mut command_line = runtime.argv;
                command_line.push(runtime.source_path.to_string());
                command_line.extend(args);
                Ok(Executable {
                    digest: runtime.digest,
                    module: runtime.module,
                    args: command_line,
                    script: Some(ScriptJob {
                        runtime: script.runtime.clone(),
                        source_path: runtime.source_path,
                        source: script.source.clone(),
                    }),
                })
            }
        }
    }
}

/// Ejecución autorizada, con cupo y con su `Started` ya auditado; falta correr el motor.
pub struct PreparedRun {
    engine: Arc<dyn WasmEngine>,
    journal: Arc<dyn ExecutionJournal>,
    principal: Principal,
    correlation: Option<CorrelationId>,
    authorization: Authorization,
    job: Job,
    /// Se suelta al terminar [`Self::execute`]: hasta entonces la ejecución ocupa su cupo.
    _permit: AdmissionPermit,
}

impl std::fmt::Debug for PreparedRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedRun")
            .field("id", &self.job.execution_id)
            .field("principal", &self.principal)
            .finish_non_exhaustive()
    }
}

impl PreparedRun {
    pub fn id(&self) -> &ExecutionId {
        &self.job.execution_id
    }

    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    pub fn authorization(&self) -> &Authorization {
        &self.authorization
    }

    /// Salida en vivo y cancelación de esta ejecución.
    pub fn control(&self) -> &RunControl {
        &self.job.control
    }

    /// Motor y auditoría de fin. El `Finished` se registra pase lo que pase en el motor.
    pub async fn execute(self) -> Result<ExecutionReport, RunError> {
        let PreparedRun {
            engine,
            journal,
            principal,
            correlation,
            authorization,
            job,
            _permit,
        } = self;
        let id = job.execution_id.clone();
        let result = engine.execute(job).await;
        journal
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

/// Binario resuelto para una ejecución.
struct Executable {
    digest: ModuleDigest,
    module: ModuleBytes,
    args: Vec<String>,
    script: Option<ScriptJob>,
}
