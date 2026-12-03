//! Cuota de disco aplicada **antes** de escribir (ADR 0006).
//!
//! Medir el disco por sondeo llega tarde: la caché de páginas absorbe GB/s y un invitado puede
//! pasarse decenas de veces de su cuota entre dos mediciones. Por eso el módulo se instrumenta
//! ([`super::instrument`]) para que estas funciones del host corran alrededor de las WASI que
//! hacen crecer archivos:
//!
//! - `fd_write` / `fd_pwrite` → `admit_write` **antes**: suma los bytes de los iovecs. Mientras la
//!   estimación quepa no se mide nada; si no cabe, se mide de verdad y, si sigue sin caber, la
//!   ejecución se interrumpe sin escribir.
//! - `fd_allocate` / `fd_filestat_set_size` → `verify_disk` **después**: el crecimiento depende
//!   del tamaño actual, así que se mide justo después.
//! - stdout/stderr (fd 1 y 2) no cuentan: van a búferes acotados, no a disco. Si el invitado
//!   cierra o reemplaza uno (`fd_close` / `fd_renumber` → `fd_replaced`), pierde la exención.
//!
//! La estimación cuenta sobrescrituras (sobreestima); la medición real la corrige. El sondeo
//! del motor queda como respaldo para el número de entradas.

use std::path::PathBuf;

use thiserror::Error;
use wasmtime::{Caller, Extern, Linker};

use super::filesystem::{DiskUsage, measure};
use super::instrument::{HOST_MODULE, HostFn};
use super::state::GuestState;

/// Error con el que se interrumpe al invitado al agotar la cuota de disco.
#[derive(Debug, Error)]
#[error("cuota de disco del sandbox agotada")]
pub(crate) struct DiskQuotaExceeded;

/// Contabilidad de disco de una ejecución.
#[derive(Debug)]
pub(crate) struct DiskBudget {
    writable: Vec<PathBuf>,
    baseline: u64,
    limit: u64,
    max_entries: usize,
    /// Crecimiento real en la última medición.
    measured_growth: u64,
    /// Bytes admitidos desde la última medición (estimación pesimista).
    pending: u64,
    /// stdout (1) y stderr (2) siguen siendo los flujos acotados originales.
    stdio_intact: [bool; 2],
}

impl DiskBudget {
    pub(crate) fn new(writable: Vec<PathBuf>, baseline: u64, limit: u64, max_entries: usize) -> Self {
        Self {
            writable,
            baseline,
            limit,
            max_entries,
            measured_growth: 0,
            pending: 0,
            stdio_intact: [true; 2],
        }
    }

    /// Sin nada escribible no hay nada que contabilizar.
    pub(crate) fn unlimited() -> Self {
        Self::new(Vec::new(), 0, u64::MAX, usize::MAX)
    }

    /// `true` si escribir en `fd` va a un flujo acotado y no a disco.
    fn is_bounded_stream(&self, fd: i32) -> bool {
        matches!(fd, 1 | 2) && self.stdio_intact[usize::from(fd == 2)]
    }

    fn replaced(&mut self, fd: i32) {
        if matches!(fd, 1 | 2) {
            self.stdio_intact[usize::from(fd == 2)] = false;
        }
    }

    fn fits(&self, bytes: u64) -> bool {
        self.writable.is_empty()
            || self
                .measured_growth
                .saturating_add(self.pending)
                .saturating_add(bytes)
                <= self.limit
    }

    fn remeasured(&mut self, usage: DiskUsage) {
        self.measured_growth = usage.bytes.saturating_sub(self.baseline);
        self.pending = 0;
    }

    fn over(&self, usage: DiskUsage, extra: u64) -> bool {
        usage.entries > self.max_entries || self.measured_growth.saturating_add(extra) > self.limit
    }
}

/// Registra en `linker` las funciones de contabilidad que llaman los shims de [`super::instrument`].
pub(crate) fn install(linker: &mut Linker<GuestState>) -> wasmtime::Result<()> {
    linker.func_wrap_async(
        HOST_MODULE,
        HostFn::AdmitWrite.name(),
        |mut caller: Caller<'_, GuestState>, (fd, iovs, iovs_len): (i32, i32, i32)| {
            Box::new(async move {
                if caller.data().disk.is_bounded_stream(fd) {
                    return Ok(());
                }
                let bytes = iovec_bytes(&mut caller, iovs, iovs_len);
                admit(&mut caller, bytes).await
            })
        },
    )?;
    linker.func_wrap_async(
        HOST_MODULE,
        HostFn::VerifyDisk.name(),
        |mut caller: Caller<'_, GuestState>, (): ()| Box::new(async move { verify(&mut caller).await }),
    )?;
    linker.func_wrap(
        HOST_MODULE,
        HostFn::FdReplaced.name(),
        |mut caller: Caller<'_, GuestState>, fd: i32| {
            caller.data_mut().disk.replaced(fd);
        },
    )?;
    Ok(())
}

/// Admite `bytes` nuevos o interrumpe. Solo mide cuando la estimación no cabe.
async fn admit(caller: &mut Caller<'_, GuestState>, bytes: u64) -> wasmtime::Result<()> {
    if caller.data().disk.fits(bytes) {
        caller.data_mut().disk.pending += bytes;
        return Ok(());
    }
    let usage = measure_now(caller).await?;
    let disk = &mut caller.data_mut().disk;
    disk.remeasured(usage);
    if disk.over(usage, bytes) {
        return Err(wasmtime::Error::new(DiskQuotaExceeded));
    }
    disk.pending = bytes;
    Ok(())
}

/// Mide después de una operación cuyo crecimiento no se conoce de antemano.
async fn verify(caller: &mut Caller<'_, GuestState>) -> wasmtime::Result<()> {
    if caller.data().disk.writable.is_empty() {
        return Ok(());
    }
    let usage = measure_now(caller).await?;
    let disk = &mut caller.data_mut().disk;
    disk.remeasured(usage);
    if disk.over(usage, 0) {
        Err(wasmtime::Error::new(DiskQuotaExceeded))
    } else {
        Ok(())
    }
}

/// Mide lo escribible fuera del runtime. Copia lo necesario antes de esperar: el `Caller` no
/// puede mantenerse prestado a través de un `await` (su estado no es `Sync`).
async fn measure_now(caller: &mut Caller<'_, GuestState>) -> wasmtime::Result<DiskUsage> {
    let dirs = caller.data().disk.writable.clone();
    let max_entries = caller.data().disk.max_entries;
    tokio::task::spawn_blocking(move || measure(&dirs, max_entries))
        .await
        .map_err(|error| wasmtime::format_err!("medición de disco: {error}"))?
        .map_err(|error| wasmtime::format_err!("medición de disco: {error}"))
}

/// Suma las longitudes de los iovecs del invitado. Punteros fuera de rango cuentan 0 (la
/// función WASI devolverá el error correspondiente). Un mismo búfer repetido en varios iovecs
/// cuenta cada vez: es lo que se escribiría.
fn iovec_bytes(caller: &mut Caller<'_, GuestState>, iovs: i32, iovs_len: i32) -> u64 {
    let Some(Extern::Memory(memory)) = caller.get_export("memory") else {
        return 0;
    };
    let data = memory.data(&*caller);
    let base = iovs.cast_unsigned() as usize;
    (0..iovs_len.cast_unsigned() as usize)
        .map_while(|i| {
            let at = base.checked_add(i.checked_mul(8)?)?.checked_add(4)?;
            let len: [u8; 4] = data.get(at..at.checked_add(4)?)?.try_into().ok()?;
            Some(u64::from(u32::from_le_bytes(len)))
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage(bytes: u64, entries: usize) -> DiskUsage {
        DiskUsage { bytes, entries }
    }

    #[test]
    fn estimate_admits_without_measuring_until_the_limit() {
        let mut budget = DiskBudget::new(vec![PathBuf::from("/w")], 100, 50, 10);
        assert!(budget.fits(50));
        budget.pending = 40;
        assert!(!budget.fits(11), "40 pendientes + 11 > 50");
    }

    #[test]
    fn measuring_corrects_the_pessimistic_estimate() {
        let mut budget = DiskBudget::new(vec![PathBuf::from("/w")], 100, 50, 10);
        budget.pending = 45; // p. ej. sobrescrituras del mismo archivo
        budget.remeasured(usage(110, 2));
        assert_eq!((budget.measured_growth, budget.pending), (10, 0));
        assert!(!budget.over(usage(110, 2), 40));
        assert!(budget.over(usage(110, 2), 41));
        assert!(budget.over(usage(110, 11), 0), "demasiadas entradas");
    }

    #[test]
    fn stdout_and_stderr_are_exempt_until_replaced() {
        let mut budget = DiskBudget::new(vec![PathBuf::from("/w")], 0, 10, 10);
        assert!(budget.is_bounded_stream(1) && budget.is_bounded_stream(2));
        assert!(!budget.is_bounded_stream(0) && !budget.is_bounded_stream(3));
        budget.replaced(1);
        assert!(!budget.is_bounded_stream(1), "un archivo pudo ocupar el fd 1");
        assert!(budget.is_bounded_stream(2));
    }

    #[test]
    fn nothing_writable_means_nothing_to_account() {
        assert!(DiskBudget::unlimited().fits(u64::MAX));
    }
}
