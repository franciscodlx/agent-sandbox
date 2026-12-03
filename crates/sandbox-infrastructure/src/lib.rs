//! Adaptadores de infraestructura del sandbox.
//!
//! - [`wasm`]: motor Wasmtime + WASI preview 1 que implementa `WasmEngine` (ADR 0002, 0004, 0005, 0006).
//! - [`adapters`]: almacén de módulos en disco, bitácora JSONL e ids (ADR 0007) y cliente del
//!   MCP Gateway para las herramientas del invitado (ADR 0009).
//! - [`config`]: configuración TOML validada y políticas por tenant (ADR 0007).

pub mod adapters;
pub mod config;
mod paths;
pub mod wasm;

pub use adapters::{
    FsModuleRepository, GatewaySettings, JsonlJournal, McpGatewayTools, Secret, ServiceClient, UuidIds,
    digest_of,
};
pub use config::{ConfigEnv, ConfigError, SandboxConfig, StaticPolicies, TOKEN_HASHES_ENV};
pub use wasm::{EngineSettings, VolumeSettings, WasmtimeEngine};
