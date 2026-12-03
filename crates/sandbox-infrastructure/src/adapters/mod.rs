//! Adaptadores de persistencia, del MCP Gateway y utilidades de los puertos.

mod admission;
mod gateway;
mod ids;
mod journal;
mod modules;
mod runtimes;
mod tasks;

pub use admission::{AdmissionSettings, SemaphoreAdmission};
pub use gateway::{GatewaySettings, McpGatewayTools, ORIGIN_META_KEY, Secret, ServiceClient};
pub use ids::UuidIds;
pub use journal::JsonlJournal;
pub use modules::{FsModuleRepository, digest_of};
pub use runtimes::{InstalledRuntimes, RuntimeDefinition};
pub use tasks::TokioSpawner;
