//! Casos de uso del sandbox y los puertos que necesitan.
//!
//! Depende solo del dominio y de `async-trait`: nada de Wasmtime, HTTP ni disco (ADR 0001).

pub mod ports;
mod run_in_sandbox;
mod upload_module;

pub use run_in_sandbox::{ExecutionReport, RunError, RunInSandbox};
pub use upload_module::{UploadError, UploadModule};
