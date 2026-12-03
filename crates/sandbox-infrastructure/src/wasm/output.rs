//! stdout/stderr del invitado capturados en búferes acotados (ADR 0004), visibles mientras la
//! ejecución corre (ADR 0013): escriben en el [`LiveOutput`] del control de la ejecución.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use sandbox_application::control::LiveOutput;
use sandbox_domain::CapturedOutput;
use tokio::io::AsyncWrite;
use wasmtime_wasi::cli::{IsTerminal, StdoutStream};
use wasmtime_wasi::p2::{OutputStream, Pollable, StreamResult};

/// Cuánto se le ofrece escribir al invitado por llamada. No revela el límite real.
const WRITE_PERMIT: usize = 64 * 1024;

/// Flujo de salida que nunca falla: lo que excede el límite se descarta y se marca
/// `truncated`. El invitado no puede usar errores de escritura para sondear el límite.
#[derive(Debug, Clone)]
pub(crate) struct CappedPipe(LiveOutput);

impl CappedPipe {
    pub(crate) fn new(output: LiveOutput) -> Self {
        Self(output)
    }

    /// Lo capturado (los lectores en vivo siguen viéndolo hasta que la ejecución se descarta).
    pub(crate) fn captured(&self) -> CapturedOutput {
        self.0.snapshot()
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
        self.0.write(&bytes);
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
        self.0.write(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
