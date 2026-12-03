//! Control de una ejecución en curso (ADR 0013): su salida, visible mientras corre, y la señal
//! de cancelación.
//!
//! Lo crea el caso de uso con los límites ya autorizados y lo comparten el motor (escribe la
//! salida y consulta la señal) y quien sigue la ejecución (lee la salida, la cancela). No usa
//! ningún runtime async: el motor sondea la señal en cada tick de época.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sandbox_domain::{BoundedBuffer, CapturedOutput};

/// Flujo de salida (stdout o stderr) con tope, compartido entre el motor y los lectores.
#[derive(Clone)]
pub struct LiveOutput(Arc<Mutex<BoundedBuffer>>);

impl LiveOutput {
    fn new(limit: u64) -> Self {
        Self(Arc::new(Mutex::new(BoundedBuffer::new(
            usize::try_from(limit).unwrap_or(usize::MAX),
        ))))
    }

    /// Escribe lo que quepa; el exceso se descarta y marca `truncated` (el invitado no lo nota).
    pub fn write(&self, data: &[u8]) {
        self.buffer().write(data);
    }

    /// Lo capturado hasta ahora.
    pub fn snapshot(&self) -> CapturedOutput {
        self.buffer().snapshot()
    }

    fn buffer(&self) -> MutexGuard<'_, BoundedBuffer> {
        // Un pánico con el candado tomado no deja el búfer inconsistente: se sigue usando.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// La salida puede llevar datos del usuario: `Debug` solo muestra el tamaño.
impl fmt::Debug for LiveOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LiveOutput(<{} bytes>)", self.buffer().len())
    }
}

/// Salida en vivo y cancelación de una ejecución. Barato de clonar.
#[derive(Debug, Clone)]
pub struct RunControl {
    inner: Arc<ControlState>,
}

#[derive(Debug)]
struct ControlState {
    cancelled: AtomicBool,
    stdout: LiveOutput,
    stderr: LiveOutput,
}

impl RunControl {
    /// `output_limit` es el límite de salida **autorizado** (por flujo).
    pub fn new(output_limit: u64) -> Self {
        Self {
            inner: Arc::new(ControlState {
                cancelled: AtomicBool::new(false),
                stdout: LiveOutput::new(output_limit),
                stderr: LiveOutput::new(output_limit),
            }),
        }
    }

    /// Pide detener la ejecución. Devuelve `true` solo la primera vez.
    pub fn cancel(&self) -> bool {
        !self.inner.cancelled.swap(true, Ordering::SeqCst)
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::SeqCst)
    }

    pub fn stdout(&self) -> &LiveOutput {
        &self.inner.stdout
    }

    pub fn stderr(&self) -> &LiveOutput {
        &self.inner.stderr
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelling_twice_reports_only_the_first_request() {
        let control = RunControl::new(16);
        assert!(!control.is_cancelled());
        assert!(control.cancel());
        assert!(!control.cancel());
        assert!(control.clone().is_cancelled(), "los clones comparten la señal");
    }

    #[test]
    fn output_is_visible_while_it_is_written_and_capped() {
        let control = RunControl::new(5);
        let engine_side = control.clone();
        engine_side.stdout().write(b"hola");
        assert_eq!(control.stdout().snapshot().lossy(), "hola");
        engine_side.stdout().write(b" mundo");
        let output = control.stdout().snapshot();
        assert_eq!(output.lossy(), "hola ");
        assert!(output.truncated);
        assert_eq!(control.stderr().snapshot().bytes, Vec::<u8>::new());
    }
}
