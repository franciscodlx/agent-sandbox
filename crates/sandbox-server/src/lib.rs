//! Servidor MCP del sandbox y raíz de composición (ADR 0001, 0007).

pub mod auth;
pub mod confinement;
pub mod mcp;

use std::sync::Arc;

use axum::Router;
use axum::routing::get;
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::{StreamableHttpServerConfig, StreamableHttpService};
use sandbox_application::ports::WasmEngine as _;
use sandbox_application::ports::{ToolGateway, ToolGatewayError, ToolInvocation, ToolReply};
use sandbox_application::{BackgroundRuns, DescribePolicy, RunDependencies, RunInSandbox, UploadModule};
use sandbox_infrastructure::telemetry::{MeteredJournal, PrometheusHandle};
use sandbox_infrastructure::{
    FsModuleRepository, InstalledRuntimes, JsonlJournal, McpGatewayTools, SandboxConfig, SemaphoreAdmission,
    TokioSpawner, UuidIds, WasmtimeEngine,
};

use crate::auth::{ServiceTokens, require_service_token};
use crate::mcp::{SandboxTools, Services};

/// Ruta del endpoint MCP (Streamable HTTP).
pub const MCP_PATH: &str = "/mcp";

#[derive(Debug, thiserror::Error)]
pub enum BootstrapError {
    #[error("motor: {0}")]
    Engine(String),
    #[error("bitácora: {0}")]
    Journal(#[from] std::io::Error),
    #[error("gateway: {0}")]
    Gateway(String),
    #[error("runtimes: {0}")]
    Runtimes(String),
}

/// Sin `[gateway]` ningún tenant tiene herramientas (la configuración lo garantiza): si aun
/// así llegara una llamada, no sale.
#[derive(Debug)]
struct NoGateway;

#[async_trait::async_trait]
impl ToolGateway for NoGateway {
    async fn call(&self, _: &ToolInvocation) -> Result<ToolReply, ToolGatewayError> {
        Err(ToolGatewayError::Unavailable(
            "no hay [gateway] configurado".into(),
        ))
    }
}

/// Ajustes HTTP del endpoint MCP.
#[derive(Debug, Clone)]
pub struct HttpSettings {
    pub allowed_hosts: Vec<String>,
    pub max_request_bytes: usize,
}

/// Construye los adaptadores y los casos de uso a partir de la configuración.
pub async fn services(config: &SandboxConfig) -> Result<Services, BootstrapError> {
    let policies = Arc::new(config.policies.clone());
    let modules = Arc::new(FsModuleRepository::new(&config.modules_dir));
    let engine = Arc::new(
        WasmtimeEngine::new(config.engine.clone()).map_err(|e| BootstrapError::Engine(e.to_string()))?,
    );
    // Las métricas de negocio se derivan de lo que se audita (ADR 0010).
    let journal = Arc::new(MeteredJournal::new(
        JsonlJournal::open(&config.journal_path, config.journal_fsync).await?,
    ));
    let runtimes =
        Arc::new(InstalledRuntimes::load(&config.runtimes).map_err(|e| BootstrapError::Runtimes(e.0))?);
    preload_interpreters(&engine, &runtimes);
    let tools: Arc<dyn ToolGateway> = match &config.gateway {
        Some(settings) => Arc::new(
            McpGatewayTools::new(settings.clone()).map_err(|e| BootstrapError::Gateway(e.to_string()))?,
        ),
        None => Arc::new(NoGateway),
    };
    let run = RunInSandbox::new(RunDependencies {
        policies: policies.clone(),
        modules: modules.clone(),
        engine: engine.clone(),
        journal: journal.clone(),
        ids: Arc::new(UuidIds),
        tools,
        admission: Arc::new(SemaphoreAdmission::new(config.admission.clone())),
        runtimes: runtimes.clone(),
    });
    Ok(Services {
        upload: UploadModule::new(
            policies.clone(),
            modules,
            engine,
            journal.clone(),
            config.max_module_bytes,
        ),
        // Comparte cupos, bitácora y motor con `run`: una ejecución en segundo plano es la misma
        // ejecución, solo que se responde antes (ADR 0013).
        background: BackgroundRuns::new(run.clone(), journal, Arc::new(TokioSpawner), config.background),
        run,
        describe: DescribePolicy::new(policies, runtimes),
    })
}

/// Compila y fija los intérpretes en segundo plano: el servidor atiende de inmediato y, si llega
/// un script antes, el motor compila por su cuenta (mismo resultado, solo más lento esa vez).
fn preload_interpreters(engine: &Arc<WasmtimeEngine>, runtimes: &InstalledRuntimes) {
    for runtime in runtimes.modules() {
        let engine = engine.clone();
        let (name, version, module) = (
            runtime.name.clone(),
            runtime.version.clone(),
            runtime.module.clone(),
        );
        tokio::task::spawn_blocking(move || {
            let started = std::time::Instant::now();
            match engine.preload(&module) {
                Ok(()) => {
                    let ms = started.elapsed().as_millis();
                    tracing::info!(runtime = %name, %version, ms, "intérprete compilado y fijado");
                }
                Err(error) => {
                    tracing::error!(runtime = %name, %error, "el intérprete no es un módulo válido para el sandbox");
                }
            }
        });
    }
}

/// Ajustes HTTP derivados de la configuración: el cuerpo admite el módulo más grande en base64.
pub fn http_settings(config: &SandboxConfig) -> HttpSettings {
    HttpSettings {
        allowed_hosts: config.allowed_hosts.clone(),
        max_request_bytes: config.max_module_bytes.saturating_mul(4) / 3 + 64 * 1024,
    }
}

/// Rutas: `/mcp` (con credencial de servicio) y `/healthz` (abierta).
pub fn router(services: Services, tokens: ServiceTokens, http: &HttpSettings) -> Router {
    let tools = SandboxTools::new(services);
    let mcp = StreamableHttpService::new(
        move || Ok(tools.clone()),
        Arc::new(NeverSessionManager::default()),
        StreamableHttpServerConfig::default()
            // Sin sesiones: cada petición es independiente (igual que el gateway, ADR 004 allí).
            .with_legacy_session_mode(false)
            .with_json_response(true)
            .with_allowed_hosts(http.allowed_hosts.clone())
            .with_max_request_body_bytes(http.max_request_bytes),
    );
    let protected = Router::new()
        .nest_service(MCP_PATH, mcp)
        .layer(axum::middleware::from_fn_with_state(
            tokens,
            require_service_token,
        ));
    Router::new()
        .merge(protected)
        .route("/healthz", get(|| async { "ok" }))
}

/// `/metrics` en formato Prometheus, para servirse en una dirección aparte (`server.metrics_listen`).
pub fn metrics_router(handle: PrometheusHandle) -> Router {
    Router::new().route("/metrics", get(move || std::future::ready(handle.render())))
}
