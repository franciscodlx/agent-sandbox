//! Reloj virtual para ejecuciones sin la capacidad de reloj real (ADR 0003).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use wasmtime_wasi::{HostMonotonicClock, HostWallClock};

/// Época del reloj virtual: 2026-01-01T00:00:00Z.
pub(crate) const VIRTUAL_EPOCH: Duration = Duration::from_secs(1_767_225_600);
/// Cada lectura avanza el reloj 1 µs: el tiempo progresa (los bucles de espera terminan)
/// pero depende solo del número de lecturas, así que es reproducible.
const STEP_NANOS: u64 = 1_000;

/// Reloj determinista compartido por el reloj de pared y el monotónico del invitado.
#[derive(Debug, Clone, Default)]
pub(crate) struct VirtualClock(Arc<AtomicU64>);

impl VirtualClock {
    fn advance(&self) -> u64 {
        self.0.fetch_add(STEP_NANOS, Ordering::Relaxed) + STEP_NANOS
    }
}

impl HostWallClock for VirtualClock {
    fn resolution(&self) -> Duration {
        Duration::from_nanos(STEP_NANOS)
    }

    fn now(&self) -> Duration {
        VIRTUAL_EPOCH + Duration::from_nanos(self.advance())
    }
}

impl HostMonotonicClock for VirtualClock {
    fn resolution(&self) -> u64 {
        STEP_NANOS
    }

    fn now(&self) -> u64 {
        self.advance()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_reads_give_same_times() {
        let (a, b) = (VirtualClock::default(), VirtualClock::default());
        let first: Vec<_> = (0..3).map(|_| HostWallClock::now(&a)).collect();
        let second: Vec<_> = (0..3).map(|_| HostWallClock::now(&b)).collect();
        assert_eq!(first, second);
        assert!(first[0] > VIRTUAL_EPOCH && first[0] < first[1]);
    }
}
