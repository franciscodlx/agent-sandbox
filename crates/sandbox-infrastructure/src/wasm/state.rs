//! Estado de cada `Store`: todo lo que el host sabe de **una** ejecución.

use wasmtime_wasi::p1::WasiP1Ctx;

use super::disk_quota::DiskBudget;
use super::limiter::MemoryLimiter;

pub(crate) struct GuestState {
    pub(crate) wasi: WasiP1Ctx,
    pub(crate) limiter: MemoryLimiter,
    pub(crate) disk: DiskBudget,
}
