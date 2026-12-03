//! Estado de cada `Store`: todo lo que el host sabe de **una** ejecución.

use sandbox_application::tools::ToolSession;
use wasmtime_wasi::p1::WasiP1Ctx;

use super::disk_quota::DiskBudget;
use super::limiter::MemoryLimiter;

pub(crate) struct GuestState {
    pub(crate) wasi: WasiP1Ctx,
    pub(crate) limiter: MemoryLimiter,
    pub(crate) disk: DiskBudget,
    /// Puerta a las herramientas del gateway (ADR 0009).
    pub(crate) tools: ToolSession,
    /// Resultado de la última llamada a una herramienta, a la espera de `read_result`.
    pub(crate) pending_tool_result: Option<Vec<u8>>,
}
