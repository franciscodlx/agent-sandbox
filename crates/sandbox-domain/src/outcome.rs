//! Resultado de una ejecución: cómo terminó, qué escribió y cuánto consumió.

use std::borrow::Cow;
use std::fmt;
use std::time::Duration;

use crate::files::FileSet;
use crate::limits::LimitKind;

/// Trap de WebAssembly, sin detalles del host (rutas, direcciones) que puedan filtrarse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trap {
    Unreachable,
    MemoryOutOfBounds,
    StackOverflow,
    IntegerDivisionByZero,
    IntegerOverflow,
    IndirectCallMismatch,
    Other,
}

impl fmt::Display for Trap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Trap::Unreachable => "instrucción unreachable",
            Trap::MemoryOutOfBounds => "acceso a memoria fuera de rango",
            Trap::StackOverflow => "desbordamiento de pila",
            Trap::IntegerDivisionByZero => "división entera entre cero",
            Trap::IntegerOverflow => "desbordamiento entero",
            Trap::IndirectCallMismatch => "llamada indirecta con firma incorrecta",
            Trap::Other => "trap",
        })
    }
}

/// Cómo terminó el invitado. Agotar un límite no es un error del sistema: es un resultado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Termination {
    /// `proc_exit(code)` o retorno normal de `_start` (código 0).
    Exited {
        code: i32,
    },
    /// Se cortó al agotar un límite.
    LimitExceeded {
        kind: LimitKind,
    },
    Trapped {
        trap: Trap,
    },
    /// Se detuvo porque se pidió cancelarla (el agente con `cancel_run` o el apagado del
    /// servidor). La salida y los artefactos hasta ese momento se conservan (ADR 0013).
    Cancelled,
}

impl fmt::Display for Termination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Termination::Exited { code } => write!(f, "terminó con código {code}"),
            Termination::LimitExceeded { kind } => write!(f, "límite de {kind} agotado"),
            Termination::Trapped { trap } => write!(f, "trap: {trap}"),
            Termination::Cancelled => f.write_str("cancelada"),
        }
    }
}

/// Salida capturada de un flujo, posiblemente truncada.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapturedOutput {
    pub bytes: Vec<u8>,
    pub truncated: bool,
}

impl CapturedOutput {
    pub fn lossy(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.bytes)
    }
}

/// Búfer con tope: acepta hasta `limit` bytes y marca el resto como truncado.
///
/// El invitado no recibe error al pasarse (no puede usarlo para sondear el límite);
/// simplemente deja de capturarse.
#[derive(Debug, Clone)]
pub struct BoundedBuffer {
    limit: usize,
    output: CapturedOutput,
}

impl BoundedBuffer {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            output: CapturedOutput::default(),
        }
    }

    /// Escribe lo que quepa y devuelve cuántos bytes se capturaron.
    pub fn write(&mut self, data: &[u8]) -> usize {
        let room = self.limit - self.output.bytes.len();
        let accepted = data.len().min(room);
        self.output.bytes.extend_from_slice(&data[..accepted]);
        if accepted < data.len() {
            self.output.truncated = true;
        }
        accepted
    }

    pub fn len(&self) -> usize {
        self.output.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.output.bytes.is_empty()
    }

    pub fn into_output(self) -> CapturedOutput {
        self.output
    }

    /// Copia de lo capturado hasta ahora (la ejecución puede seguir escribiendo).
    pub fn snapshot(&self) -> CapturedOutput {
        self.output.clone()
    }
}

/// Archivos nuevos o modificados que el invitado dejó en su espacio de trabajo.
///
/// Comparten el límite de salida: se incluyen completos en orden de ruta hasta agotarlo; los
/// que no caben se omiten y se marca `truncated`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Artifacts {
    pub files: FileSet,
    pub truncated: bool,
}

/// Consumo medido de la ejecución.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResourceUsage {
    /// Exacto y reproducible, salvo si la ejecución se cortó por tiempo real: entonces es
    /// una cota inferior (el motor puede no haber sincronizado el contador; ADR 0005).
    pub fuel_consumed: u64,
    pub peak_memory_bytes: u64,
    /// Incluye la espera de las herramientas: cuentan contra el límite de tiempo real.
    pub wall_time: Duration,
    /// Llamadas a herramientas que el host atendió (concedidas o no).
    pub tool_calls: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionOutcome {
    pub termination: Termination,
    pub stdout: CapturedOutput,
    pub stderr: CapturedOutput,
    pub artifacts: Artifacts,
    pub usage: ResourceUsage,
}

impl ExecutionOutcome {
    pub fn succeeded(&self) -> bool {
        self.termination == Termination::Exited { code: 0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_buffer_captures_up_to_the_limit_and_flags_the_rest() {
        let mut buffer = BoundedBuffer::new(5);
        assert_eq!(buffer.write(b"hola"), 4);
        assert_eq!(buffer.write(b" mundo"), 1);
        assert_eq!(buffer.write(b"!"), 0);
        let output = buffer.into_output();
        assert_eq!(output.lossy(), "hola ");
        assert!(output.truncated);
    }

    #[test]
    fn exact_fit_is_not_truncation() {
        let mut buffer = BoundedBuffer::new(3);
        buffer.write(b"abc");
        assert!(!buffer.into_output().truncated);
    }

    #[test]
    fn only_exit_code_zero_is_success() {
        let outcome = |termination| ExecutionOutcome {
            termination,
            stdout: CapturedOutput::default(),
            stderr: CapturedOutput::default(),
            artifacts: Artifacts::default(),
            usage: ResourceUsage::default(),
        };
        assert!(outcome(Termination::Exited { code: 0 }).succeeded());
        assert!(!outcome(Termination::Exited { code: 1 }).succeeded());
        assert!(
            !outcome(Termination::LimitExceeded {
                kind: LimitKind::Fuel
            })
            .succeeded()
        );
        assert!(!outcome(Termination::Cancelled).succeeded());
    }

    #[test]
    fn a_snapshot_does_not_stop_the_capture() {
        let mut buffer = BoundedBuffer::new(8);
        buffer.write(b"uno ");
        let early = buffer.snapshot();
        buffer.write(b"dos");
        assert_eq!(early.lossy(), "uno ");
        assert_eq!(buffer.into_output().lossy(), "uno dos");
    }
}
