//! Adaptador de entrada MCP: tres herramientas sobre los casos de uso.
//!
//! - `describe_policy`: qué puede pedir el tenant (para no adivinar).
//! - `upload_module`: sube un binario WASI y devuelve su digest.
//! - `run`: ejecuta un módulo con capacidades y límites.
//!
//! Los nombres no llevan prefijo: el MCP Gateway los califica con el namespace del upstream
//! (p. ej. `sandbox.run`).

pub mod dto;
pub mod errors;
pub mod identity;

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, RequestMetaObject};
use rmcp::{ErrorData, ServerHandler, tool, tool_handler, tool_router};
use sandbox_application::ports::ModuleBytes;
use sandbox_application::{DescribePolicy, RunInSandbox, UploadModule};
use sandbox_domain::CorrelationId;
use serde::Serialize;
use tracing::Instrument as _;

use self::dto::{PolicyOutput, RunInput, RunOutput, UploadInput, UploadOutput};
use self::errors::ToolFailure;
use self::identity::caller_from;

/// Casos de uso que las herramientas exponen.
#[derive(Debug, Clone)]
pub struct Services {
    pub upload: UploadModule,
    pub run: RunInSandbox,
    pub describe: DescribePolicy,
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
}

// El macro genera métodos `async` triviales (`get_info`, `list_tools`).
#[allow(clippy::unused_async_trait_impl)]
#[tool_handler(
    name = "agent-sandbox",
    instructions = "Sandbox para ejecutar código generado por agentes como WebAssembly aislado. Flujo: `describe_policy` → `run` con `script` (Python/JavaScript) o `upload_module` (base64) → `run` con el digest. Sin red; capacidades explícitas; límites de CPU, memoria, tiempo, salida y disco."
)]
impl ServerHandler for SandboxTools {}
