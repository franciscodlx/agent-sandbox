//! Servidor MCP del sandbox y raíz de composición (ADR 0001, 0007).

pub mod auth;
pub mod mcp;

use std::sync::Arc;

use axum::Router;
use axum::routing::get;
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::{StreamableHttpServerConfig, StreamableHttpService};
use sandbox_application::ports::{ToolGateway, ToolGatewayError, ToolInvocation, ToolReply};
use sandbox_application::{DescribePolicy, RunDependencies, RunInSandbox, UploadModule};
use sandbox_infrastructure::telemetry::{MeteredJournal, PrometheusHandle};
use sandbox_infrastructure::{
    FsModuleRepository, JsonlJournal, McpGatewayTools, SandboxConfig, SemaphoreAdmission, UuidIds,
    WasmtimeEngine,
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
    let tools: Arc<dyn ToolGateway> = match &config.gateway {
        Some(settings) => Arc::new(
            McpGatewayTools::new(settings.clone()).map_err(|e| BootstrapError::Gateway(e.to_string()))?,
        ),
        None => Arc::new(NoGateway),
    };
    Ok(Services {
        upload: UploadModule::new(
            policies.clone(),
            modules.clone(),
            engine.clone(),
            journal.clone(),
            config.max_module_bytes,
        ),
        run: RunInSandbox::new(RunDependencies {
            policies: policies.clone(),
            modules,
            engine,
            journal,
            ids: Arc::new(UuidIds),
            tools,
            admission: Arc::new(SemaphoreAdmission::new(config.admission.clone())),
        }),
        describe: DescribePolicy::new(policies),
    })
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
