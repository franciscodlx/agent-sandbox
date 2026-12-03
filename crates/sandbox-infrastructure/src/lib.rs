//! Adaptadores de infraestructura del sandbox.
//!
//! - [`wasm`]: motor Wasmtime + WASI preview 1 que implementa `WasmEngine` (ADR 0002, 0004, 0005).

pub mod wasm;

pub use wasm::{EngineSettings, WasmtimeEngine};
