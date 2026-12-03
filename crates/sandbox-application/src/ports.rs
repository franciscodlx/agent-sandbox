//! Puertos: lo que los casos de uso necesitan del exterior. Los adaptadores viven en
//! infraestructura (Wasmtime, disco, MCP Gateway); los tests usan dobles.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sandbox_domain::{
    Authorization, CorrelationId, ExecutionId, ExecutionOutcome, FileSet, GuestPath, ModuleDigest,
    PolicyViolation, Principal, Program, RuntimeName, SandboxPolicy, SourceCode, TenantId, ToolName,
};
use thiserror::Error;

use crate::control::RunControl;
use crate::tools::{ToolSession, ToolStatus};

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
    /// Si es un script: el runtime y dónde debe aparecer el código fuente (ADR 0011).
    pub script: Option<ScriptJob>,
    /// Única vía del invitado hacia las herramientas: aplica la concesión, el presupuesto y la
    /// auditoría de cada llamada (ADR 0009).
    pub tools: ToolSession,
    /// Salida en vivo y señal de cancelación (ADR 0013). El motor escribe stdout/stderr aquí y,
    /// si se cancela, detiene al invitado con [`sandbox_domain::Termination::Cancelled`].
    pub control: RunControl,
}

/// Script listo para el motor: lo coloca, de solo lectura, en `source_path`, y monta los
/// archivos del runtime que el operador configuró para `runtime`.
#[derive(Debug, Clone)]
pub struct ScriptJob {
    pub runtime: RuntimeName,
    pub source_path: GuestPath,
    pub source: SourceCode,
}

/// Motor de aislamiento (Wasmtime en producción).
#[async_trait]
pub trait WasmEngine: Send + Sync {
    /// Valida el binario sin ejecutarlo (formato, features habilitadas).
    fn validate(&self, bytes: &[u8]) -> Result<(), ModuleRejected>;
    /// Prepara un módulo que se usará a menudo (los intérpretes de los runtimes): el motor puede
    /// compilarlo por adelantado y conservarlo. Por defecto, igual que [`Self::validate`].
    fn preload(&self, bytes: &[u8]) -> Result<(), ModuleRejected> {
        self.validate(bytes)
    }
    async fn execute(&self, job: Job) -> Result<ExecutionOutcome, EngineError>;
}

/// Evento de auditoría de una ejecución.
///
/// `correlation` es el id de la petición en el sistema que llama (p. ej. el `requestId` del
/// MCP Gateway), para cruzar esta bitácora con su auditoría.
#[derive(Debug, Clone, PartialEq, Eq)]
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
        program: Program,
        violations: Vec<PolicyViolation>,
    },
    Started {
        correlation: Option<CorrelationId>,
        id: ExecutionId,
        principal: Principal,
        program: Program,
        /// El binario que de verdad corre: el módulo pedido o el intérprete del runtime.
        module: ModuleDigest,
        authorization: Authorization,
    },
    Finished {
        correlation: Option<CorrelationId>,
        id: ExecutionId,
        principal: Principal,
        result: Result<ExecutionOutcome, EngineError>,
    },
    /// El invitado pidió una herramienta. Se registra **antes** de llamar al gateway: sin este
    /// evento la llamada no sale. Los argumentos no se auditan aquí (pueden llevar datos).
    ToolRequested {
        correlation: Option<CorrelationId>,
        id: ExecutionId,
        principal: Principal,
        sequence: u64,
        tool: ToolName,
        /// `false` si la concesión de la ejecución no la incluye: no sale del sandbox.
        granted: bool,
    },
    /// El control de admisión rechazó una ejecución autorizada (sobrecarga). No es una decisión
    /// de seguridad, pero se audita: explica por qué un agente no obtuvo su ejecución.
    Throttled {
        correlation: Option<CorrelationId>,
        principal: Principal,
        program: Program,
        reason: Overloaded,
    },
    /// Se pidió detener una ejecución en curso (ADR 0013). Se registra **antes** de dar la señal;
    /// el `Finished` posterior dice cómo terminó (normalmente `Cancelled`).
    CancelRequested {
        correlation: Option<CorrelationId>,
        id: ExecutionId,
        /// Dueño de la ejecución (solo él puede cancelarla; en el apagado, el sistema por él).
        principal: Principal,
        reason: CancelReason,
    },
    /// Resultado de una llamada que salió al gateway.
    ToolCompleted {
        correlation: Option<CorrelationId>,
        id: ExecutionId,
        principal: Principal,
        sequence: u64,
        tool: ToolName,
        status: ToolStatus,
        response_bytes: usize,
        elapsed: Duration,
        /// Detalle para operadores cuando el gateway no respondió (nunca llega al invitado).
        detail: Option<String>,
    },
}

/// Quién pidió cancelar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelReason {
    /// El agente, con `cancel_run`.
    Requested,
    /// El servidor se está apagando.
    Shutdown,
}

impl CancelReason {
    pub fn as_str(self) -> &'static str {
        match self {
            CancelReason::Requested => "requested",
            CancelReason::Shutdown => "shutdown",
        }
    }
}

/// Bitácora de auditoría. Si no se puede registrar el inicio, no se ejecuta.
#[async_trait]
pub trait ExecutionJournal: Send + Sync {
    async fn record(&self, entry: JournalEntry) -> Result<(), PortError>;
}

pub trait IdGenerator: Send + Sync {
    fn execution_id(&self) -> ExecutionId;
}

/// Llamada a una herramienta, ya autorizada por la [`ToolSession`] de la ejecución.
#[derive(Clone)]
pub struct ToolInvocation {
    pub principal: Principal,
    pub execution_id: ExecutionId,
    pub correlation: Option<CorrelationId>,
    /// 1, 2, 3… dentro de la ejecución: con el id forma una referencia única para el gateway.
    pub sequence: u64,
    pub tool: ToolName,
    /// Argumentos tal como los escribió el invitado (se espera un objeto JSON en UTF-8; el
    /// adaptador lo valida).
    pub arguments: Vec<u8>,
}

/// Los argumentos pueden llevar datos del usuario: `Debug` no los muestra.
impl fmt::Debug for ToolInvocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolInvocation")
            .field("principal", &self.principal)
            .field("execution_id", &self.execution_id)
            .field("sequence", &self.sequence)
            .field("tool", &self.tool)
            .field("arguments", &format_args!("<{} bytes>", self.arguments.len()))
            .finish_non_exhaustive()
    }
}

/// Respuesta de la herramienta: el resultado MCP (`content`, `structuredContent`, `isError`)
/// como JSON, sin reinterpretar.
#[derive(Clone, PartialEq, Eq)]
pub struct ToolReply {
    /// `isError` del resultado MCP: la herramienta corrió y falló (o el gateway la negó).
    pub is_error: bool,
    pub body: Vec<u8>,
}

impl fmt::Debug for ToolReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ToolReply(is_error: {}, <{} bytes>)",
            self.is_error,
            self.body.len()
        )
    }
}

/// Por qué una llamada no obtuvo respuesta de la herramienta.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ToolGatewayError {
    /// Los argumentos no son un objeto JSON. El mensaje sí puede verlo el invitado.
    #[error("argumentos inválidos: {0}")]
    InvalidArguments(String),
    /// El gateway limitó la tasa de llamadas.
    #[error("el gateway limitó la tasa de llamadas")]
    RateLimited,
    /// Red, credenciales, timeout o respuesta ilegible. Solo para operadores.
    #[error("gateway no disponible: {0}")]
    Unavailable(String),
}

/// Salida al MCP Gateway (ADR 0009). El adaptador se autentica como cliente de servicio del
/// tenant de `invocation.principal`; el gateway vuelve a autorizar, limitar y auditar.
#[async_trait]
pub trait ToolGateway: Send + Sync {
    async fn call(&self, invocation: &ToolInvocation) -> Result<ToolReply, ToolGatewayError>;
}

/// Por qué no se admitió una ejecución.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Overloaded {
    /// El tenant ya tiene `max` ejecuciones en curso (y no se liberó ninguna a tiempo).
    #[error("el tenant ya tiene {max} ejecuciones en curso")]
    Tenant { max: usize },
    /// El sandbox está al máximo de ejecuciones simultáneas.
    #[error("el sandbox está al máximo de {max} ejecuciones simultáneas")]
    Global { max: usize },
}

impl Overloaded {
    pub fn as_str(self) -> &'static str {
        match self {
            Overloaded::Tenant { .. } => "tenant",
            Overloaded::Global { .. } => "global",
        }
    }
}

/// Permiso de ejecución: el cupo se libera al soltarlo (el campo solo se guarda por su `Drop`).
pub struct AdmissionPermit(#[allow(dead_code)] Box<dyn Send + Sync>);

impl AdmissionPermit {
    pub fn new(guard: impl Send + Sync + 'static) -> Self {
        Self(Box::new(guard))
    }
}

impl fmt::Debug for AdmissionPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AdmissionPermit")
    }
}

/// Control de admisión (ADR 0010): acota las ejecuciones simultáneas por tenant y en total,
/// para que un tenant no acapare el host y la carga no crezca sin límite.
#[async_trait]
pub trait AdmissionControl: Send + Sync {
    /// Espera un cupo un tiempo acotado; si no llega, rechaza.
    async fn admit(&self, tenant: &TenantId) -> Result<AdmissionPermit, Overloaded>;
}

/// Runtime instalado y listo: el intérprete y cómo invocarlo.
#[derive(Clone)]
pub struct ResolvedRuntime {
    pub name: RuntimeName,
    pub version: String,
    pub module: ModuleBytes,
    pub digest: ModuleDigest,
    /// `argv` del intérprete antes de la ruta del script (p. ej. `["python", "-I"]`).
    pub argv: Vec<String>,
    /// Dónde ve el intérprete el script (bajo `/runtime`).
    pub source_path: GuestPath,
}

impl fmt::Debug for ResolvedRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedRuntime")
            .field("name", &self.name)
            .field("version", &self.version)
            .field("digest", &self.digest)
            .field("argv", &self.argv)
            .field("source_path", &self.source_path)
            .finish_non_exhaustive()
    }
}

/// Nombre y versión de un runtime instalado (lo que ve el agente).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeInfo {
    pub name: RuntimeName,
    pub version: String,
}

/// Runtimes de lenguaje que instaló el operador (ADR 0011). Son los mismos para todos los
/// tenants; la política decide cuáles puede usar cada uno.
#[async_trait]
pub trait RuntimeCatalog: Send + Sync {
    async fn resolve(&self, name: &RuntimeName) -> Result<Option<ResolvedRuntime>, PortError>;
    async fn installed(&self) -> Result<Vec<RuntimeInfo>, PortError>;
}

/// Trabajo en segundo plano: una ejecución que sigue después de responder al agente.
pub type BackgroundTask = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// Lanza trabajos en segundo plano (el runtime async en producción). La aplicación no depende de
/// ninguno: decide **qué** corre en segundo plano; el adaptador, **dónde**.
pub trait TaskSpawner: Send + Sync {
    fn spawn(&self, task: BackgroundTask);
}
