//! Adaptador de entrada MCP: herramientas sobre los casos de uso.
//!
//! - `describe_policy`: qué puede pedir el tenant (para no adivinar).
//! - `upload_module`: sube un binario WASI y devuelve su digest.
//! - `run`: ejecuta un módulo con capacidades y límites y responde al terminar.
//! - `start_run` / `get_run` / `cancel_run`: lo mismo en segundo plano, con la salida visible
//!   mientras corre y cancelación (ADR 0013).
//!
//! Los nombres no llevan prefijo: el MCP Gateway los califica con el namespace del upstream
//! (p. ej. `sandbox.run`).

pub mod dto;
pub mod errors;
pub mod identity;

use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, RequestMetaObject};
use rmcp::{ErrorData, ServerHandler, tool, tool_handler, tool_router};
use sandbox_application::ports::ModuleBytes;
use sandbox_application::{BackgroundRuns, DescribePolicy, RunInSandbox, RunStatus, UploadModule};
use sandbox_domain::{CorrelationId, ExecutionId};
use serde::Serialize;
use tracing::Instrument as _;

use self::dto::{
    CancelRunInput, CancelRunOutput, GetRunInput, GetRunOutput, PolicyOutput, RunInput, RunOutput,
    StartRunOutput, UploadInput, UploadOutput,
};
use self::errors::ToolFailure;
use self::identity::caller_from;

/// Casos de uso que las herramientas exponen.
#[derive(Debug, Clone)]
pub struct Services {
    pub upload: UploadModule,
    pub run: RunInSandbox,
    pub background: BackgroundRuns,
    pub describe: DescribePolicy,
}

/// Espera máxima de `get_run`: por debajo de los timeouts típicos de un proxy (y del gateway).
const MAX_WAIT: Duration = Duration::from_secs(20);
/// Cada cuánto se mira si hay salida nueva durante la espera.
const WAIT_POLL: Duration = Duration::from_millis(50);

fn execution_id(raw: &str) -> Result<ExecutionId, ToolFailure> {
    ExecutionId::parse(raw).map_err(|e| ToolFailure::invalid_input(vec![format!("execution_id: {e}")]))
}

/// ¿Hay algo que contar? Terminó, o hay salida más allá de lo que el agente ya leyó.
fn has_news(status: &RunStatus, input: &GetRunInput) -> bool {
    match status {
        RunStatus::Finished(_) => true,
        RunStatus::Running { stdout, stderr, .. } => {
            stdout.bytes.len() > input.stdout_offset || stderr.bytes.len() > input.stderr_offset
        }
    }
}

#[derive(Debug, Clone)]
pub struct SandboxTools {
    services: Arc<Services>,
}

type ToolResult = Result<CallToolResult, ErrorData>;

fn respond<T: Serialize>(outcome: Result<T, ToolFailure>) -> CallToolResult {
    match outcome.and_then(|output| {
        serde_json::to_value(output).map_err(|e| ToolFailure::invalid_input(vec![e.to_string()]))
    }) {
        Ok(value) => CallToolResult::structured(value),
        Err(failure) => failure.into_result(),
    }
}

#[tool_router]
impl SandboxTools {
    pub fn new(services: Services) -> Self {
        Self {
            services: Arc::new(services),
        }
    }

    #[tool(
        name = "describe_policy",
        description = "Muestra qué puede pedir tu tenant en `run`: límites por defecto y máximos, volúmenes y su acceso, si hay espacio de trabajo, variables de entorno permitidas, reloj y aleatoriedad reales, herramientas y runtimes de lenguaje (con versión). Consúltala antes de pedir capacidades.",
        annotations(
            title = "Política del sandbox",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn describe_policy(&self, meta: RequestMetaObject) -> ToolResult {
        let outcome = async {
            let principal = caller_from(&meta)?.principal;
            let view = self.services.describe.describe(&principal).await?;
            Ok::<_, ToolFailure>(PolicyOutput::new(&principal, &view))
        };
        Ok(respond(outcome.await))
    }

    #[tool(
        name = "upload_module",
        description = "Sube un módulo WebAssembly (WASI preview 1, con `_start`; p. ej. Rust `--target wasm32-wasip1`) en base64. Devuelve su digest `sha256:…` para `run`. Subir el mismo binario dos veces devuelve el mismo digest.",
        annotations(
            title = "Subir módulo Wasm",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn upload_module(
        &self,
        meta: RequestMetaObject,
        Parameters(input): Parameters<UploadInput>,
    ) -> ToolResult {
        let outcome = async {
            let caller = caller_from(&meta)?;
            let bytes = BASE64
                .decode(input.wasm_base64.trim())
                .map_err(|e| ToolFailure::invalid_input(vec![format!("wasm_base64: {e}")]))?;
            let size = bytes.len();
            let digest = self
                .services
                .upload
                .upload(
                    &caller.principal,
                    caller.correlation.clone(),
                    ModuleBytes::from(bytes),
                )
                .await?;
            tracing::info!(
                tenant = %caller.principal.tenant,
                correlation_id = caller.correlation.as_ref().map(CorrelationId::as_str),
                module = %digest,
                bytes = size,
                "módulo subido"
            );
            Ok::<_, ToolFailure>(UploadOutput {
                module: digest.to_string(),
                bytes: size,
            })
        };
        Ok(respond(outcome.await.inspect_err(|f: &ToolFailure| {
            tracing::info!(code = f.code(), "subida rechazada");
        })))
    }

    #[tool(
        name = "run",
        description = "Ejecuta en un sandbox aislado (sin red) un módulo subido (`module`) o código fuente para un runtime de lenguaje (`script: {runtime, source}`, p. ej. Python o JavaScript, sin subir nada). Todo se niega por defecto: pide solo las capacidades que necesitas (espacio de trabajo con archivos de entrada, volúmenes, env, reloj/azar reales) dentro de tu política. Agotar un límite o un trap NO es un error: llega en `termination`. Los archivos nuevos del espacio de trabajo vuelven en `artifacts`.",
        annotations(
            title = "Ejecutar en el sandbox",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn run(&self, meta: RequestMetaObject, Parameters(input): Parameters<RunInput>) -> ToolResult {
        let span = tracing::info_span!(
            "sandbox.run",
            tenant = tracing::field::Empty,
            correlation_id = tracing::field::Empty,
            execution_id = tracing::field::Empty,
        );
        let outcome = async {
            let caller = caller_from(&meta)?;
            let current = tracing::Span::current();
            current.record("tenant", caller.principal.tenant.as_str());
            if let Some(correlation) = &caller.correlation {
                current.record("correlation_id", correlation.as_str());
            }
            let (tenant, correlation) = (caller.principal.tenant.clone(), caller.correlation.clone());
            let request = input.into_request(caller).map_err(ToolFailure::invalid_input)?;
            let report = self.services.run.run(request).await?;
            tracing::Span::current().record("execution_id", report.id.as_str());
            tracing::info!(
                tenant = %tenant,
                correlation_id = correlation.as_ref().map(CorrelationId::as_str),
                execution_id = %report.id,
                termination = %report.outcome.termination,
                fuel = report.outcome.usage.fuel_consumed,
                "ejecución terminada"
            );
            Ok::<_, ToolFailure>(RunOutput::new(
                report.id.to_string(),
                report.authorization.limits(),
                report.outcome,
            ))
        };
        let result = outcome.instrument(span).await;
        Ok(respond(result.inspect_err(|f: &ToolFailure| {
            tracing::info!(code = f.code(), "ejecución rechazada");
        })))
    }

    #[tool(
        name = "start_run",
        description = "Como `run` (mismos campos, mismas reglas y errores), pero responde en cuanto la ejecución arranca con su `execution_id`: úsalo para trabajos largos. Sigue la salida con `get_run` y detenla con `cancel_run`. Cuenta como ejecución en curso de tu tenant hasta que termina.",
        annotations(
            title = "Ejecutar en segundo plano",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn start_run(
        &self,
        meta: RequestMetaObject,
        Parameters(input): Parameters<RunInput>,
    ) -> ToolResult {
        let outcome = async {
            let caller = caller_from(&meta)?;
            let (tenant, correlation) = (caller.principal.tenant.clone(), caller.correlation.clone());
            let request = input.into_request(caller).map_err(ToolFailure::invalid_input)?;
            let started = self.services.background.start(request).await?;
            tracing::info!(
                tenant = %tenant,
                correlation_id = correlation.as_ref().map(CorrelationId::as_str),
                execution_id = %started.id,
                "ejecución en segundo plano iniciada"
            );
            Ok::<_, ToolFailure>(StartRunOutput {
                execution_id: started.id.to_string(),
                state: "running",
                limits: started.limits.into(),
            })
        };
        let span = tracing::info_span!("sandbox.start_run");
        Ok(respond(outcome.instrument(span).await.inspect_err(
            |f: &ToolFailure| {
                tracing::info!(code = f.code(), "ejecución rechazada");
            },
        )))
    }

    #[tool(
        name = "get_run",
        description = "Estado de una ejecución de `start_run`. Mientras corre: stdout/stderr nuevos desde `stdout_offset`/`stderr_offset` (pasa el `next_offset` anterior para leer solo lo nuevo). Al terminar: `result`, igual que la respuesta de `run`. Con `wait_ms` espera (máx. 20 s) a que haya salida nueva o termine, en vez de preguntar en bucle. Los resultados se conservan un tiempo limitado.",
        annotations(
            title = "Seguir una ejecución",
            read_only_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_run(
        &self,
        meta: RequestMetaObject,
        Parameters(input): Parameters<GetRunInput>,
    ) -> ToolResult {
        let outcome = async {
            let principal = caller_from(&meta)?.principal;
            let id = execution_id(&input.execution_id)?;
            let deadline = Instant::now() + Duration::from_millis(input.wait_ms).min(MAX_WAIT);
            let status = loop {
                let status = self.services.background.status(&principal, &id)?;
                if has_news(&status, &input) || Instant::now() >= deadline {
                    break status;
                }
                tokio::time::sleep(WAIT_POLL).await;
            };
            Ok::<_, ToolFailure>(match status {
                RunStatus::Running {
                    elapsed,
                    stdout,
                    stderr,
                    cancel_requested,
                } => GetRunOutput::running(
                    id.to_string(),
                    elapsed,
                    (&stdout, &stderr),
                    (input.stdout_offset, input.stderr_offset),
                    cancel_requested,
                ),
                // Si el motor falló, el agente recibe el mismo código que con `run`.
                RunStatus::Finished(result) => GetRunOutput::finished((*result)?),
            })
        };
        Ok(respond(outcome.await))
    }

    #[tool(
        name = "cancel_run",
        description = "Detiene una ejecución de `start_run`. El invitado se corta en milisegundos; la salida y los artefactos hasta ese momento llegan en `get_run` con `termination.kind = cancelled`. Idempotente: si ya terminó, no hace nada.",
        annotations(
            title = "Cancelar una ejecución",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn cancel_run(
        &self,
        meta: RequestMetaObject,
        Parameters(input): Parameters<CancelRunInput>,
    ) -> ToolResult {
        let outcome = async {
            let caller = caller_from(&meta)?;
            let id = execution_id(&input.execution_id)?;
            let cancel = self
                .services
                .background
                .cancel(&caller.principal, caller.correlation.clone(), &id)
                .await?;
            tracing::info!(
                tenant = %caller.principal.tenant,
                correlation_id = caller.correlation.as_ref().map(CorrelationId::as_str),
                execution_id = %id,
                cancel = cancel.as_str(),
                "cancelación pedida"
            );
            Ok::<_, ToolFailure>(CancelRunOutput {
                execution_id: id.to_string(),
                cancel: cancel.as_str(),
            })
        };
        Ok(respond(outcome.await))
    }
}

// El macro genera métodos `async` triviales (`get_info`, `list_tools`).
#[allow(clippy::unused_async_trait_impl)]
#[tool_handler(
    name = "agent-sandbox",
    instructions = "Sandbox para ejecutar código generado por agentes como WebAssembly aislado. Flujo: `describe_policy` → `run` con `script` (Python/JavaScript) o `upload_module` (base64) → `run` con el digest. Para trabajos largos: `start_run` → `get_run` (con `wait_ms` y offsets) → `cancel_run` si hace falta. Sin red; capacidades explícitas; límites de CPU, memoria, tiempo, salida y disco."
)]
impl ServerHandler for SandboxTools {}
