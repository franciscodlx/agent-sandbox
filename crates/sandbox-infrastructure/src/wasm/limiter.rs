//! Límite de memoria por ejecución (ADR 0004).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use thiserror::Error;
use wasmtime::ResourceLimiter;

/// Error con el que se interrumpe al invitado al pedir más memoria de la permitida.
#[derive(Debug, Error)]
#[error("límite de memoria del sandbox alcanzado")]
pub(crate) struct MemoryLimitExceeded;

/// Métricas de la ejecución observables desde fuera del `Store`: sobreviven aunque el
/// futuro del invitado se cancele por tiempo.
#[derive(Debug)]
pub(crate) struct GuestStats {
    peak_memory: AtomicU64,
    memory_exceeded: AtomicBool,
    fuel_left: AtomicU64,
}

impl GuestStats {
    pub(crate) fn new(fuel: u64) -> Arc<Self> {
        Arc::new(Self {
            peak_memory: AtomicU64::new(0),
            memory_exceeded: AtomicBool::new(false),
            fuel_left: AtomicU64::new(fuel),
        })
    }

    pub(crate) fn peak_memory(&self) -> u64 {
        self.peak_memory.load(Ordering::Relaxed)
    }

    pub(crate) fn memory_exceeded(&self) -> bool {
        self.memory_exceeded.load(Ordering::Relaxed)
    }

    pub(crate) fn fuel_left(&self) -> u64 {
        self.fuel_left.load(Ordering::Relaxed)
    }

    pub(crate) fn record_fuel_left(&self, fuel: u64) {
        self.fuel_left.store(fuel, Ordering::Relaxed);
    }
}

/// Limitador del store: una instancia, una memoria, tablas acotadas.
///
/// Pasarse del límite de memoria **interrumpe** la ejecución en vez de devolver `-1` a
/// `memory.grow`: así el resultado es siempre `LimitExceeded { Memory }` y no un trap
/// genérico del `malloc` del invitado, más difícil de diagnosticar para el agente.
#[derive(Debug)]
pub(crate) struct MemoryLimiter {
    memory_bytes: usize,
    table_elements: usize,
    stats: Arc<GuestStats>,
}

impl MemoryLimiter {
    pub(crate) fn new(memory_bytes: u64, table_elements: usize, stats: Arc<GuestStats>) -> Self {
        Self {
            memory_bytes: usize::try_from(memory_bytes).unwrap_or(usize::MAX),
            table_elements,
            stats,
        }
    }
}

impl ResourceLimiter for MemoryLimiter {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if desired > self.memory_bytes {
            self.stats.memory_exceeded.store(true, Ordering::Relaxed);
            return Err(wasmtime::Error::new(MemoryLimitExceeded));
        }
        self.stats
            .peak_memory
            .fetch_max(desired as u64, Ordering::Relaxed);
        Ok(true)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        Ok(desired <= self.table_elements)
    }

    fn instances(&self) -> usize {
        1
    }

    fn memories(&self) -> usize {
        1
    }

    fn tables(&self) -> usize {
        4
    }
}
