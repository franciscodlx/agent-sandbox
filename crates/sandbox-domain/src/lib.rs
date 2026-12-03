//! Núcleo puro del sandbox de agentes.
//!
//! Sin IO, sin async, sin dependencias de Wasmtime: aquí viven las reglas que deciden **qué**
//! puede hacer un módulo (capacidades, límites, política). El **cómo** se aísla lo resuelve la
//! infraestructura. Ver `docs/adr/0001` y `docs/adr/0003`.

pub mod capability;
pub mod execution;
pub mod identity;
pub mod limits;
pub mod module;
pub mod outcome;
pub mod policy;

pub use capability::{
    Access, CapabilityRequest, EnvName, EnvValue, Grant, GuestPath, InvalidCapability, Mount, ToolName,
    VolumeName,
};
pub use execution::{ExecutionId, ExecutionRequest};
pub use identity::{InvalidIdentifier, Principal, Subject, TenantId};
pub use limits::{ABSOLUTE_MAX, InvalidLimitPolicy, LimitKind, LimitPolicy, LimitRequest, ResourceLimits};
pub use module::{InvalidDigest, ModuleDigest};
pub use outcome::{BoundedBuffer, CapturedOutput, ExecutionOutcome, ResourceUsage, Termination, Trap};
pub use policy::{Authorization, InputLimits, PolicyViolation, SandboxPolicy};
