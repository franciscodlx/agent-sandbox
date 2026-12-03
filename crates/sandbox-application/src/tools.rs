//! Llamadas del invitado a herramientas del MCP Gateway (ADR 0009).
//!
//! El motor no decide nada: entrega cada llamada a la [`ToolSession`] de la ejecución, que
//! aplica en orden:
//!
//! 1. **Presupuesto** (`LimitKind::ToolCalls`): cuenta todo intento, concedido o no, para que
//!    un invitado no pueda sondear en bucle.
//! 2. **Forma**: nombre de herramienta válido y argumentos dentro del tamaño máximo.
//! 3. **Concesión**: solo herramientas en el `Grant` de la ejecución (que la política ya acotó).
//! 4. **Auditoría previa** (`ToolRequested`): si no se puede registrar, la llamada no sale.
//! 5. **Gateway**, que vuelve a autorizar con su propio rol, limita la tasa y audita.
//! 6. **Auditoría posterior** (`ToolCompleted`).

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use sandbox_domain::{CorrelationId, ExecutionId, Principal, ToolName};

use crate::ports::{ExecutionJournal, JournalEntry, ToolGateway, ToolGatewayError, ToolInvocation};

/// Tamaño máximo de los argumentos de una llamada. La auditoría del gateway trunca los
/// argumentos; volúmenes de datos deben ir por archivos, no por herramientas.
pub const MAX_ARGUMENT_BYTES: usize = 64 * 1024;

/// Código que recibe el invitado. Estable: es parte de la ABI de `agent_sandbox_tools` (ADR 0009).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum ToolStatus {
    /// La herramienta respondió; el cuerpo es su resultado MCP.
    Ok = 0,
    /// La herramienta (o el gateway) respondió `isError`; el cuerpo es el resultado MCP.
    ToolError = 1,
    /// La ejecución no tiene concedida esa herramienta.
    Denied = 2,
    /// Se agotó el límite de llamadas de la ejecución.
    BudgetExhausted = 3,
    /// Nombre o argumentos inválidos.
    InvalidRequest = 4,
    /// El gateway no respondió (red, credenciales, timeout) o limitó la tasa.
    Unavailable = 5,
}

impl ToolStatus {
    pub fn code(self) -> i32 {
        self as i32
    }

    /// Nombre estable para bitácoras y para el invitado.
    pub fn as_str(self) -> &'static str {
        match self {
            ToolStatus::Ok => "ok",
            ToolStatus::ToolError => "tool_error",
            ToolStatus::Denied => "denied",
            ToolStatus::BudgetExhausted => "budget_exhausted",
            ToolStatus::InvalidRequest => "invalid_request",
            ToolStatus::Unavailable => "unavailable",
        }
    }
}

impl fmt::Display for ToolStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lo que ve el invitado tras una llamada.
#[derive(Clone, PartialEq, Eq)]
pub enum ToolResponse {
    /// Resultado MCP de la herramienta (JSON).
    Success(Vec<u8>),
    /// Resultado MCP con `isError` (JSON).
    ToolError(Vec<u8>),
    Denied,
    BudgetExhausted,
    /// Mensaje apto para el invitado.
    InvalidRequest(String),
    /// Sin detalle: el motivo queda en la bitácora para operadores.
    Unavailable,
}

impl ToolResponse {
    pub fn status(&self) -> ToolStatus {
        match self {
            ToolResponse::Success(_) => ToolStatus::Ok,
            ToolResponse::ToolError(_) => ToolStatus::ToolError,
            ToolResponse::Denied => ToolStatus::Denied,
            ToolResponse::BudgetExhausted => ToolStatus::BudgetExhausted,
            ToolResponse::InvalidRequest(_) => ToolStatus::InvalidRequest,
            ToolResponse::Unavailable => ToolStatus::Unavailable,
        }
    }
}

impl fmt::Debug for ToolResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ToolResponse::Success(body) | ToolResponse::ToolError(body) => {
                write!(f, "{}(<{} bytes>)", self.status(), body.len())
            }
            ToolResponse::InvalidRequest(message) => write!(f, "invalid_request({message})"),
            other => f.write_str(other.status().as_str()),
        }
    }
}

/// Puerta de las herramientas para **una** ejecución. Barata de clonar.
#[derive(Clone)]
pub struct ToolSession {
    inner: Arc<Inner>,
}

struct Inner {
    gateway: Option<Arc<dyn ToolGateway>>,
    journal: Option<Arc<dyn ExecutionJournal>>,
    principal: Principal,
    execution_id: ExecutionId,
    correlation: Option<CorrelationId>,
    granted: BTreeSet<ToolName>,
    budget: u64,
    attempts: AtomicU64,
}

impl fmt::Debug for ToolSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolSession")
            .field("execution_id", &self.inner.execution_id)
            .field("granted", &self.inner.granted)
            .field("budget", &self.inner.budget)
            .field("attempts", &self.attempts())
            .finish_non_exhaustive()
    }
}

/// Datos de la ejecución a la que pertenece una sesión.
#[derive(Debug, Clone)]
pub struct SessionScope {
    pub principal: Principal,
    pub execution_id: ExecutionId,
    pub correlation: Option<CorrelationId>,
    pub granted: BTreeSet<ToolName>,
    pub budget: u64,
}

impl ToolSession {
    pub fn new(
        gateway: Arc<dyn ToolGateway>,
        journal: Arc<dyn ExecutionJournal>,
        scope: SessionScope,
    ) -> Self {
        Self::build(Some(gateway), Some(journal), scope)
    }

    /// Sesión sin salida: toda llamada es `Denied`. Para ejecuciones fuera de un caso de uso
    /// (herramientas de línea de comandos, tests del motor).
    pub fn offline(principal: Principal, execution_id: ExecutionId) -> Self {
        Self::build(
            None,
            None,
            SessionScope {
                principal,
                execution_id,
                correlation: None,
                granted: BTreeSet::new(),
                budget: u64::MAX,
            },
        )
    }

    fn build(
        gateway: Option<Arc<dyn ToolGateway>>,
        journal: Option<Arc<dyn ExecutionJournal>>,
        scope: SessionScope,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                gateway,
                journal,
                principal: scope.principal,
                execution_id: scope.execution_id,
                correlation: scope.correlation,
                granted: scope.granted,
                budget: scope.budget,
                attempts: AtomicU64::new(0),
            }),
        }
    }

    /// Intentos hechos hasta ahora (incluidos los negados), hasta el presupuesto.
    pub fn attempts(&self) -> u64 {
        self.inner.attempts.load(Ordering::SeqCst).min(self.inner.budget)
    }

    /// Atiende una llamada del invitado. Nunca falla: todo desenlace es una [`ToolResponse`].
    pub async fn call(&self, tool: &str, arguments: Vec<u8>) -> ToolResponse {
        let inner = &self.inner;
        let sequence = inner.attempts.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        if sequence > inner.budget {
            return ToolResponse::BudgetExhausted;
        }
        let Ok(tool) = ToolName::parse(tool) else {
            return ToolResponse::InvalidRequest("nombre de herramienta inválido".into());
        };
        if arguments.len() > MAX_ARGUMENT_BYTES {
            return ToolResponse::InvalidRequest(format!(
                "los argumentos ocupan {} bytes; el máximo es {MAX_ARGUMENT_BYTES}",
                arguments.len()
            ));
        }
        let (Some(gateway), Some(journal)) = (&inner.gateway, &inner.journal) else {
            return ToolResponse::Denied;
        };

        let granted = inner.granted.contains(&tool);
        let requested = JournalEntry::ToolRequested {
            correlation: inner.correlation.clone(),
            id: inner.execution_id.clone(),
            principal: inner.principal.clone(),
            sequence,
            tool: tool.clone(),
            granted,
        };
        if journal.record(requested).await.is_err() {
            // Sin auditoría previa, la llamada no sale (igual que una ejecución sin `Started`).
            return ToolResponse::Unavailable;
        }
        if !granted {
            return ToolResponse::Denied;
        }

        let invocation = ToolInvocation {
            principal: inner.principal.clone(),
            execution_id: inner.execution_id.clone(),
            correlation: inner.correlation.clone(),
            sequence,
            tool: tool.clone(),
            arguments,
        };
        let started = Instant::now();
        let result = gateway.call(&invocation).await;
        let elapsed = started.elapsed();

        let (response, detail) = match result {
            Ok(reply) if reply.is_error => (ToolResponse::ToolError(reply.body), None),
            Ok(reply) => (ToolResponse::Success(reply.body), None),
            Err(ToolGatewayError::InvalidArguments(message)) => (ToolResponse::InvalidRequest(message), None),
            Err(error @ (ToolGatewayError::RateLimited | ToolGatewayError::Unavailable(_))) => {
                (ToolResponse::Unavailable, Some(error.to_string()))
            }
        };
        let response_bytes = match &response {
            ToolResponse::Success(body) | ToolResponse::ToolError(body) => body.len(),
            _ => 0,
        };
        let completed = JournalEntry::ToolCompleted {
            correlation: inner.correlation.clone(),
            id: inner.execution_id.clone(),
            principal: inner.principal.clone(),
            sequence,
            tool,
            status: response.status(),
            response_bytes,
            elapsed,
            detail,
        };
        // La llamada ya ocurrió (y el gateway la auditó): si este registro falla, el invitado
        // no recibe la respuesta, para que no actúe sobre algo que el sandbox no registró.
        if journal.record(completed).await.is_err() {
            return ToolResponse::Unavailable;
        }
        response
    }
}
