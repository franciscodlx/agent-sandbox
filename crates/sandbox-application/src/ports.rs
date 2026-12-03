//! Puertos: lo que los casos de uso necesitan del exterior. Los adaptadores viven en
//! infraestructura (Wasmtime, disco, MCP Gateway); los tests usan dobles.

use std::sync::Arc;

use async_trait::async_trait;
use sandbox_domain::{
    Authorization, CorrelationId, ExecutionId, ExecutionOutcome, FileSet, ModuleDigest, PolicyViolation,
    Principal, SandboxPolicy, TenantId,
};
use thiserror::Error;

/// Fallo opaco de un adaptador (disco, red, base). El mensaje es para operadores, no para el agente.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct PortError(pub String);

/// Bytes de un módulo, compartidos sin copiar entre el repositorio y el motor.
pub type ModuleBytes = Arc<[u8]>;

/// Almacén direccionado por contenido y **particionado por tenant**: conocer el digest de un
/// módulo ajeno no da acceso a él.
#[async_trait]
pub trait ModuleRepository: Send + Sync {
    /// Guarda el módulo (idempotente) y devuelve su digest SHA-256.
    async fn store(&self, tenant: &TenantId, bytes: ModuleBytes) -> Result<ModuleDigest, PortError>;
    async fn load(&self, tenant: &TenantId, digest: &ModuleDigest) -> Result<Option<ModuleBytes>, PortError>;
}

/// Política vigente de cada tenant. `None` = tenant desconocido: no ejecuta nada.
#[async_trait]
pub trait PolicyRepository: Send + Sync {
    async fn policy_for(&self, tenant: &TenantId) -> Result<Option<SandboxPolicy>, PortError>;
}

/// Motivo por el que el motor no acepta un binario.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("módulo rechazado: {0}")]
pub struct ModuleRejected(pub String);

/// Fallo del motor que **no** es culpa del invitado (los traps y límites son `ExecutionOutcome`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EngineError {
    #[error(transparent)]
    Rejected(#[from] ModuleRejected),
    /// El módulo pide importaciones que el sandbox no ofrece (p. ej. sockets).
    #[error("importación no disponible en el sandbox: {0}")]
    UnsupportedImport(String),
    /// La política concedió una capacidad que este motor todavía no sabe entregar.
    /// Se rechaza en lugar de ejecutar sin ella (el invitado esperaría tenerla).
    #[error("capacidad no disponible en este motor: {0}")]
    CapabilityUnavailable(String),
    #[error("fallo interno del motor: {0}")]
    Internal(String),
}

/// Trabajo listo para el motor: solo se construye con una `Authorization` de la política.
#[derive(Debug, Clone)]
pub struct Job {
    pub execution_id: ExecutionId,
    pub tenant: TenantId,
    pub digest: ModuleDigest,
    pub module: ModuleBytes,
    pub args: Vec<String>,
    pub stdin: Vec<u8>,
    /// Archivos iniciales del espacio de trabajo (la política ya validó que hay uno).
    pub files: FileSet,
    pub authorization: Authorization,
}

/// Motor de aislamiento (Wasmtime en producción).
#[async_trait]
pub trait WasmEngine: Send + Sync {
    /// Valida el binario sin ejecutarlo (formato, features habilitadas).
    fn validate(&self, bytes: &[u8]) -> Result<(), ModuleRejected>;
    async fn execute(&self, job: Job) -> Result<ExecutionOutcome, EngineError>;
}

/// Evento de auditoría de una ejecución.
#[derive(Debug, Clone, PartialEq, Eq)]
///
/// `correlation` es el id de la petición en el sistema que llama (p. ej. el `requestId` del
/// MCP Gateway), para cruzar esta bitácora con su auditoría.
pub enum JournalEntry {
    ModuleStored {
        correlation: Option<CorrelationId>,
        principal: Principal,
        digest: ModuleDigest,
        bytes: usize,
    },
    Denied {
        correlation: Option<CorrelationId>,
        principal: Principal,
        digest: ModuleDigest,
        violations: Vec<PolicyViolation>,
    },
    Started {
        correlation: Option<CorrelationId>,
        id: ExecutionId,
        principal: Principal,
        digest: ModuleDigest,
        authorization: Authorization,
    },
    Finished {
        correlation: Option<CorrelationId>,
        id: ExecutionId,
        principal: Principal,
        result: Result<ExecutionOutcome, EngineError>,
    },
}

/// Bitácora de auditoría. Si no se puede registrar el inicio, no se ejecuta.
#[async_trait]
pub trait ExecutionJournal: Send + Sync {
    async fn record(&self, entry: JournalEntry) -> Result<(), PortError>;
}

pub trait IdGenerator: Send + Sync {
    fn execution_id(&self) -> ExecutionId;
}
