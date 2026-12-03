//! Casos de uso del sandbox y los puertos que necesitan.
//!
//! Depende solo del dominio y de `async-trait`: nada de Wasmtime, HTTP ni disco (ADR 0001).

mod background;
pub mod control;
mod describe_policy;
pub mod ports;
mod run_in_sandbox;
pub mod tools;
mod upload_module;

pub use background::{
    BackgroundError, BackgroundRuns, BackgroundSettings, CancelOutcome, RunStarted, RunStatus,
};
pub use describe_policy::{DescribeError, DescribePolicy, PolicyView};
pub use run_in_sandbox::{ExecutionReport, PreparedRun, RunDependencies, RunError, RunInSandbox};
pub use upload_module::{UploadError, UploadModule};
