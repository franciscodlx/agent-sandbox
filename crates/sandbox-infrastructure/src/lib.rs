//! Adaptadores de infraestructura del sandbox.
//!
//! - [`wasm`]: motor Wasmtime + WASI preview 1 que implementa `WasmEngine` (ADR 0002, 0004, 0005, 0006).
//! - [`adapters`]: almacén de módulos en disco, bitácora JSONL e ids (ADR 0007).
//! - [`config`]: configuración TOML validada y políticas por tenant (ADR 0007).

pub mod adapters;
pub mod config;
mod paths;
pub mod wasm;

pub use adapters::{FsModuleRepository, JsonlJournal, UuidIds, digest_of};
pub use config::{ConfigError, SandboxConfig, StaticPolicies, TOKEN_HASHES_ENV};
pub use wasm::{EngineSettings, VolumeSettings, WasmtimeEngine};
