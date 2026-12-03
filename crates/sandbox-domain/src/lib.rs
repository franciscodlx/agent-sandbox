//! Núcleo puro del sandbox de agentes.
//!
//! Sin IO, sin async, sin dependencias de Wasmtime: aquí viven las reglas que deciden **qué**
//! puede hacer un módulo (capacidades, límites, política). El **cómo** se aísla lo resuelve la
//! infraestructura. Ver `docs/adr/0001` y `docs/adr/0003`.

pub mod capability;
pub mod execution;
pub mod files;
pub mod identity;
#[cfg(any(test, feature = "invariants"))]
pub mod invariants;
pub mod limits;
pub mod module;
pub mod outcome;
pub mod policy;
pub mod program;

pub use capability::{
    Access, CapabilityRequest, EnvName, EnvValue, Grant, GuestPath, InvalidCapability, Mount, RelativePath,
    ToolName, VolumeName,
};
pub use execution::{CorrelationId, ExecutionId, ExecutionRequest};
pub use files::FileSet;
pub use identity::{InvalidIdentifier, Principal, Subject, TenantId};
pub use limits::{ABSOLUTE_MAX, InvalidLimitPolicy, LimitKind, LimitPolicy, LimitRequest, ResourceLimits};
pub use module::{InvalidDigest, ModuleDigest};
pub use outcome::{
    Artifacts, BoundedBuffer, CapturedOutput, ExecutionOutcome, ResourceUsage, Termination, Trap,
};
pub use policy::{Authorization, InputLimits, PolicyViolation, SandboxPolicy};
pub use program::{InvalidRuntime, Program, RUNTIME_ROOT, RuntimeName, Script, SourceCode};
