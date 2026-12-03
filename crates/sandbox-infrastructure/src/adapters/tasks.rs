//! Trabajos en segundo plano sobre el runtime de Tokio (ADR 0013).

use sandbox_application::ports::{BackgroundTask, TaskSpawner};
use tracing::Instrument as _;

/// Lanza cada trabajo con `tokio::spawn`, dentro del span de quien lo pidió (las trazas de la
/// ejecución siguen colgando de la petición `start_run`).
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioSpawner;

impl TaskSpawner for TokioSpawner {
    fn spawn(&self, task: BackgroundTask) {
        tokio::spawn(task.in_current_span());
    }
}
