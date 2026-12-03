//! stdout/stderr del invitado capturados en búferes acotados (ADR 0004).

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};

use bytes::Bytes;
use sandbox_domain::{BoundedBuffer, CapturedOutput};
use tokio::io::AsyncWrite;
use wasmtime_wasi::cli::{IsTerminal, StdoutStream};
use wasmtime_wasi::p2::{OutputStream, Pollable, StreamResult};

/// Cuánto se le ofrece escribir al invitado por llamada. No revela el límite real.
const WRITE_PERMIT: usize = 64 * 1024;

/// Flujo de salida que nunca falla: lo que excede el límite se descarta y se marca
/// `truncated`. El invitado no puede usar errores de escritura para sondear el límite.
#[derive(Debug, Clone)]
pub(crate) struct CappedPipe(Arc<Mutex<BoundedBuffer>>);

impl CappedPipe {
    pub(crate) fn new(limit: u64) -> Self {
        Self(Arc::new(Mutex::new(BoundedBuffer::new(
            usize::try_from(limit).unwrap_or(usize::MAX),
        ))))
    }

    /// Extrae lo capturado (deja el flujo vacío y sin capacidad).
    pub(crate) fn take(&self) -> CapturedOutput {
        std::mem::replace(&mut *self.buffer(), BoundedBuffer::new(0)).into_output()
    }

    fn buffer(&self) -> MutexGuard<'_, BoundedBuffer> {
        // Un pánico con el candado tomado no deja el búfer inconsistente: se sigue usando.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl IsTerminal for CappedPipe {
    fn is_terminal(&self) -> bool {
        false
    }
}

impl StdoutStream for CappedPipe {
    fn p2_stream(&self) -> Box<dyn OutputStream> {
        Box::new(self.clone())
    }

    fn async_stream(&self) -> Box<dyn AsyncWrite + Send + Sync> {
        Box::new(self.clone())
    }
}

#[async_trait::async_trait]
impl OutputStream for CappedPipe {
    fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
        self.buffer().write(&bytes);
        Ok(())
    }

    fn flush(&mut self) -> StreamResult<()> {
        Ok(())
    }

    fn check_write(&mut self) -> StreamResult<usize> {
        Ok(WRITE_PERMIT)
    }
}

#[async_trait::async_trait]
impl Pollable for CappedPipe {
    async fn ready(&mut self) {}
}

impl AsyncWrite for CappedPipe {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.buffer().write(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
