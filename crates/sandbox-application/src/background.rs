//! Caso de uso: ejecuciones en segundo plano (ADR 0013).
//!
//! `start` hace todo lo de una ejecución síncrona hasta el `Started` (política, módulo, cupo,
//! auditoría) y responde con el id; el motor sigue en segundo plano. `status` muestra la salida
//! hasta ahora o el resultado, y `cancel` detiene al invitado. Una ejecución solo la ve y la
//! cancela su dueño: para cualquier otro principal no existe.
//!
//! Los resultados se conservan en memoria un tiempo acotado (`retention`) y hasta
//! `max_finished_per_tenant` por tenant. La bitácora sigue siendo el registro duradero.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use sandbox_domain::{
    CapturedOutput, CorrelationId, ExecutionId, ExecutionRequest, Principal, ResourceLimits,
};
use thiserror::Error;

use crate::control::RunControl;
use crate::ports::{CancelReason, EngineError, ExecutionJournal, JournalEntry, PortError, TaskSpawner};
use crate::run_in_sandbox::{ExecutionReport, RunError, RunInSandbox};

/// Cuánto se conservan los resultados de las ejecuciones terminadas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackgroundSettings {
    pub retention: Duration,
    pub max_finished_per_tenant: usize,
}

impl Default for BackgroundSettings {
    fn default() -> Self {
        Self {
            retention: Duration::from_secs(15 * 60),
            max_finished_per_tenant: 32,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BackgroundError {
    /// Mismo error si no existe, expiró o es de otro principal: no se revela qué ids existen.
    #[error("ejecución {0} no encontrada (o ya expiró)")]
    NotFound(ExecutionId),
    #[error("fallo de infraestructura: {0}")]
    Port(#[from] PortError),
}

/// Ejecución aceptada: ya está auditada, tiene cupo y corre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunStarted {
    pub id: ExecutionId,
    pub limits: ResourceLimits,
}

/// Estado de una ejecución en segundo plano.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunStatus {
    Running {
        elapsed: Duration,
        stdout: CapturedOutput,
        stderr: CapturedOutput,
        cancel_requested: bool,
    },
    /// Igual que la respuesta de una ejecución síncrona.
    Finished(Box<Result<ExecutionReport, RunError>>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelOutcome {
    /// Se dio la señal; el invitado se detiene en su siguiente tick.
    Requested,
    /// Ya se había pedido: no se audita dos veces.
    AlreadyRequested,
    /// Terminó antes: no hay nada que detener.
    AlreadyFinished,
}

impl CancelOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            CancelOutcome::Requested => "requested",
            CancelOutcome::AlreadyRequested => "already_requested",
            CancelOutcome::AlreadyFinished => "already_finished",
        }
    }
}

#[derive(Clone)]
pub struct BackgroundRuns {
    runs: RunInSandbox,
    journal: Arc<dyn ExecutionJournal>,
    spawner: Arc<dyn TaskSpawner>,
    registry: Arc<Registry>,
}

impl std::fmt::Debug for BackgroundRuns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackgroundRuns").finish_non_exhaustive()
    }
}

impl BackgroundRuns {
    pub fn new(
        runs: RunInSandbox,
        journal: Arc<dyn ExecutionJournal>,
        spawner: Arc<dyn TaskSpawner>,
        settings: BackgroundSettings,
    ) -> Self {
        Self {
            runs,
            journal,
            spawner,
            registry: Arc::new(Registry::new(settings)),
        }
    }

    /// Prepara la ejecución como una síncrona (mismos errores, misma auditoría) y deja el motor
    /// corriendo en segundo plano.
    pub async fn start(&self, request: ExecutionRequest) -> Result<RunStarted, RunError> {
        let prepared = self.runs.prepare(request).await?;
        let started = RunStarted {
            id: prepared.id().clone(),
            limits: prepared.authorization().limits(),
        };
        self.registry.insert(
            started.id.clone(),
            prepared.principal().clone(),
            prepared.control().clone(),
        );
        let completion = Completion {
            registry: self.registry.clone(),
            id: started.id.clone(),
            done: false,
        };
        self.spawner.spawn(Box::pin(async move {
            let result = prepared.execute().await;
            completion.finish(result);
        }));
        Ok(started)
    }

    pub fn status(&self, principal: &Principal, id: &ExecutionId) -> Result<RunStatus, BackgroundError> {
        let registry = self.registry.entries();
        let entry = owned(&registry, principal, id)?;
        Ok(match &entry.state {
            State::Running(control) => RunStatus::Running {
                elapsed: entry.started.elapsed(),
                stdout: control.stdout().snapshot(),
                stderr: control.stderr().snapshot(),
                cancel_requested: control.is_cancelled(),
            },
            State::Finished { result, .. } => RunStatus::Finished(result.clone()),
        })
    }

    /// Audita la petición y da la señal. Idempotente.
    pub async fn cancel(
        &self,
        principal: &Principal,
        correlation: Option<CorrelationId>,
        id: &ExecutionId,
    ) -> Result<CancelOutcome, BackgroundError> {
        let control = {
            let registry = self.registry.entries();
            match &owned(&registry, principal, id)?.state {
                State::Finished { .. } => return Ok(CancelOutcome::AlreadyFinished),
                State::Running(control) if control.is_cancelled() => {
                    return Ok(CancelOutcome::AlreadyRequested);
                }
                State::Running(control) => control.clone(),
            }
        };
        self.journal
            .record(JournalEntry::CancelRequested {
                correlation,
                id: id.clone(),
                principal: principal.clone(),
                reason: CancelReason::Requested,
            })
            .await?;
        Ok(if control.cancel() {
            CancelOutcome::Requested
        } else {
            CancelOutcome::AlreadyRequested
        })
    }

    /// Apagado: cancela todo lo que sigue corriendo (auditado como `shutdown`). Devuelve cuántas.
    /// Si la bitácora falla, se cancela igual: el apagado no puede esperar a la auditoría.
    pub async fn cancel_all(&self) -> usize {
        let running: Vec<_> = {
            let registry = self.registry.entries();
            registry
                .iter()
                .filter_map(|(id, entry)| match &entry.state {
                    State::Running(control) if !control.is_cancelled() => {
                        Some((id.clone(), entry.owner.clone(), control.clone()))
                    }
                    _ => None,
                })
                .collect()
        };
        for (id, owner, control) in &running {
            // Se cancela aunque la bitácora falle; el `Finished` posterior sí queda auditado.
            let _ = self
                .journal
                .record(JournalEntry::CancelRequested {
                    correlation: None,
                    id: id.clone(),
                    principal: owner.clone(),
                    reason: CancelReason::Shutdown,
                })
                .await;
            control.cancel();
        }
        running.len()
    }

    /// Ejecuciones en segundo plano que aún no terminan.
    pub fn running(&self) -> usize {
        self.registry
            .entries()
            .values()
            .filter(|entry| matches!(entry.state, State::Running(_)))
            .count()
    }
}

/// La entrada solo existe para su dueño (mismo tenant **y** mismo sujeto).
fn owned<'a>(
    registry: &'a HashMap<ExecutionId, Entry>,
    principal: &Principal,
    id: &ExecutionId,
) -> Result<&'a Entry, BackgroundError> {
    registry
        .get(id)
        .filter(|entry| entry.owner == *principal)
        .ok_or_else(|| BackgroundError::NotFound(id.clone()))
}

/// Ejecuciones conocidas. Las terminadas expiran; las que corren nunca se descartan.
struct Registry {
    settings: BackgroundSettings,
    entries: Mutex<HashMap<ExecutionId, Entry>>,
}

struct Entry {
    owner: Principal,
    started: Instant,
    state: State,
}

enum State {
    Running(RunControl),
    Finished {
        at: Instant,
        result: Box<Result<ExecutionReport, RunError>>,
    },
}

impl Registry {
    fn new(settings: BackgroundSettings) -> Self {
        Self {
            settings,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Las entradas, sin las que ya expiraron.
    fn entries(&self) -> MutexGuard<'_, HashMap<ExecutionId, Entry>> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let retention = self.settings.retention;
        entries.retain(|_, entry| match &entry.state {
            State::Running(_) => true,
            State::Finished { at, .. } => at.elapsed() < retention,
        });
        entries
    }

    fn insert(&self, id: ExecutionId, owner: Principal, control: RunControl) {
        self.entries().insert(
            id,
            Entry {
                owner,
                started: Instant::now(),
                state: State::Running(control),
            },
        );
    }

    /// Guarda el resultado y, si el tenant pasa de su cupo de resultados, descarta los más viejos.
    fn finish(&self, id: &ExecutionId, result: Result<ExecutionReport, RunError>) {
        let mut entries = self.entries();
        let Some(entry) = entries.get_mut(id) else {
            return;
        };
        entry.state = State::Finished {
            at: Instant::now(),
            result: Box::new(result),
        };
        let tenant = entry.owner.tenant.clone();
        let mut finished: Vec<(Instant, ExecutionId)> = entries
            .iter()
            .filter_map(|(id, entry)| match entry.state {
                State::Finished { at, .. } if entry.owner.tenant == tenant => Some((at, id.clone())),
                _ => None,
            })
            .collect();
        let excess = finished
            .len()
            .saturating_sub(self.settings.max_finished_per_tenant);
        finished.sort_by_key(|(at, _)| *at);
        for (_, id) in finished.into_iter().take(excess) {
            entries.remove(&id);
        }
    }
}

/// Registra el resultado al terminar. Si la tarea muere sin resultado (pánico, runtime
/// apagándose), la ejecución no queda "corriendo" para siempre: termina con un fallo interno.
struct Completion {
    registry: Arc<Registry>,
    id: ExecutionId,
    done: bool,
}

impl Completion {
    fn finish(mut self, result: Result<ExecutionReport, RunError>) {
        self.done = true;
        self.registry.finish(&self.id, result);
    }
}

impl Drop for Completion {
    fn drop(&mut self) {
        if !self.done {
            self.registry.finish(
                &self.id,
                Err(RunError::Engine(EngineError::Internal(
                    "la ejecución en segundo plano terminó sin resultado".into(),
                ))),
            );
        }
    }
}
