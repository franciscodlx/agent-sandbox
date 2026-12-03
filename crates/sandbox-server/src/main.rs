//! Binario `agent-sandbox`.
//!
//! ```text
//! agent-sandbox serve --config sandbox.toml       servidor MCP (Streamable HTTP)
//! agent-sandbox check-config --config sandbox.toml valida configuración y políticas
//! agent-sandbox token generate                     credencial de servicio nueva + su hash
//! echo -n "$TOKEN" | agent-sandbox token hash       hash SHA-256 para la configuración
//! agent-sandbox self-check                         confinamiento real del proceso (contenedor)
//! ```
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::io::Read as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use sandbox_infrastructure::telemetry::{TelemetryConfig, TelemetryGuard, init_tracing, install_prometheus};
use sandbox_infrastructure::{InstalledRuntimes, SandboxConfig};
use sandbox_server::auth::{ServiceTokens, hash_token};
use sandbox_server::confinement;
use sandbox_server::{MCP_PATH, http_settings, metrics_router, router, services};

#[derive(Debug, Parser)]
#[command(
    name = "agent-sandbox",
    version,
    about = "Sandbox de agentes: WebAssembly aislado detrás de MCP"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Arranca el servidor MCP.
    Serve {
        #[arg(long, env = "SANDBOX_CONFIG", default_value = "config/sandbox.toml")]
        config: PathBuf,
        /// Sobrescribe `server.listen` (p. ej. `0.0.0.0:7700` dentro de un contenedor).
        #[arg(long, env = "SANDBOX_LISTEN")]
        listen: Option<SocketAddr>,
    },
    /// Valida la configuración y las políticas sin arrancar.
    CheckConfig {
        #[arg(long, env = "SANDBOX_CONFIG", default_value = "config/sandbox.toml")]
        config: PathBuf,
    },
    /// Comprueba `/healthz` del servidor local (para el HEALTHCHECK del contenedor).
    Healthcheck {
        #[arg(long, env = "SANDBOX_LISTEN", default_value = "127.0.0.1:7700")]
        listen: SocketAddr,
    },
    /// Comprueba el confinamiento del proceso: uid, capacidades, `no_new_privs`, seccomp, raíz de
    /// solo lectura y ausencia de shell. Falla si falta alguno (`docker exec … self-check`).
    SelfCheck,
    /// Credenciales de servicio.
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },
}

#[derive(Debug, Subcommand)]
enum TokenAction {
    /// Genera una credencial aleatoria y muestra su hash para la configuración.
    Generate,
    /// Lee una credencial de stdin y muestra su hash SHA-256.
    Hash,
}

/// Logs (texto o JSON con `LOG_FORMAT=json`) y trazas OTLP si hay `OTEL_EXPORTER_OTLP_ENDPOINT`.
fn init_telemetry() -> Result<TelemetryGuard, String> {
    init_tracing(&TelemetryConfig {
        service_name: std::env::var("OTEL_SERVICE_NAME").unwrap_or_else(|_| "agent-sandbox".into()),
        json_logs: std::env::var("LOG_FORMAT").is_ok_and(|format| format == "json"),
        otlp_endpoint: std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
            .ok()
            .filter(|endpoint| !endpoint.is_empty()),
    })
    .map_err(|e| e.to_string())
}

fn load(path: &Path) -> Result<SandboxConfig, String> {
    SandboxConfig::load(path).map_err(|e| e.to_string())
}

async fn serve(path: &Path, listen: Option<SocketAddr>) -> Result<(), String> {
    let mut config = load(path)?;
    if let Some(listen) = listen {
        config.listen = listen;
    }
    if let Some(address) = config.metrics_listen {
        let handle = install_prometheus().map_err(|e| e.to_string())?;
        let listener = tokio::net::TcpListener::bind(address)
            .await
            .map_err(|e| format!("{address}: {e}"))?;
        tracing::info!(addr = %address, "métricas en /metrics");
        tokio::spawn(async move {
            if let Err(error) = axum::serve(listener, metrics_router(handle)).await {
                tracing::error!(%error, "el servidor de métricas se detuvo");
            }
        });
    }
    let services = services(&config).await.map_err(|e| e.to_string())?;
    let background = services.background.clone();
    let app = router(
        services,
        ServiceTokens::new(config.service_token_hashes.clone()),
        &http_settings(&config),
    );
    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .map_err(|e| format!("{}: {e}", config.listen))?;
    tracing::info!(
        addr = %config.listen,
        path = MCP_PATH,
        tenants = config.policies.tenants().len(),
        gateway = config.gateway.as_ref().map(|g| g.base_url.as_str()),
        max_concurrent = config.admission.max_concurrent,
        pooling = config.engine.pooling.is_some(),
        module_cache = config.engine.module_cache_entries,
        "agent-sandbox escuchando"
    );
    // Al recibir la señal se cancelan primero las ejecuciones en segundo plano: así las esperas
    // de `get_run` terminan pronto y el servidor HTTP puede drenar.
    let cancelling = background.clone();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown().await;
            let cancelled = cancelling.cancel_all().await;
            tracing::info!(cancelled, "ejecuciones en segundo plano canceladas");
        })
        .await
        .map_err(|e| e.to_string())?;
    drain(&background, config.shutdown_grace).await;
    Ok(())
}

/// Espera (acotado) a que las ejecuciones canceladas registren su `Finished` en la bitácora.
async fn drain(background: &sandbox_application::BackgroundRuns, grace: std::time::Duration) {
    let deadline = tokio::time::Instant::now() + grace;
    while background.running() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let left = background.running();
    if left > 0 {
        tracing::warn!(left, "apagado: ejecuciones sin terminar al agotar la espera");
    }
}

async fn shutdown() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            signal.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { () = ctrl_c => {}, () = terminate => {} }
    tracing::info!("apagando: se terminan las ejecuciones en curso");
}

/// GET /healthz por HTTP/1.0 sin dependencias: la imagen no trae curl.
fn healthcheck(listen: SocketAddr) -> Result<(), String> {
    use std::io::Write as _;
    let target = SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), listen.port());
    let mut stream = std::net::TcpStream::connect_timeout(&target, std::time::Duration::from_secs(2))
        .map_err(|e| format!("{target}: {e}"))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(b"GET /healthz HTTP/1.0\r\nHost: localhost\r\n\r\n")
        .map_err(|e| e.to_string())?;
    let mut response = String::new();
    stream.read_to_string(&mut response).map_err(|e| e.to_string())?;
    let status = response.lines().next().unwrap_or_default();
    if status.contains(" 200 ") {
        Ok(())
    } else {
        Err(format!("respuesta inesperada: {status}"))
    }
}

fn generate_token() -> String {
    // Dos UUID v4 (≈ 244 bits aleatorios del SO) sin guiones.
    format!(
        "sbx_{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

fn self_check() -> Result<(), String> {
    let checks = confinement::current()?;
    for check in &checks {
        let mark = if check.passed { '✓' } else { '✗' };
        println!("{mark} {:<24} {}", check.name, check.detail);
    }
    let failed = checks.iter().filter(|c| !c.passed).count();
    if failed == 0 {
        Ok(())
    } else {
        Err(format!("{failed} capa(s) de confinamiento ausentes"))
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Serve { config, listen } => match init_telemetry() {
            // El guardia vive mientras sirve: al soltarse vacía las trazas pendientes.
            Ok(_guard) => serve(&config, listen).await,
            Err(error) => Err(error),
        },
        Command::CheckConfig { config } => load(&config).and_then(|loaded| {
            println!(
                "✓ configuración válida: {} tenant(s), escucha en {}",
                loaded.policies.tenants().len(),
                loaded.listen
            );
            for tenant in loaded.policies.tenants() {
                println!("  - {tenant}");
            }
            match &loaded.gateway {
                Some(gateway) => println!(
                    "  herramientas vía {} (clientes de servicio: {})",
                    gateway.base_url,
                    gateway
                        .clients
                        .keys()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                None => println!("  sin [gateway]: ninguna herramienta disponible"),
            }
            // Los intérpretes se leen y se comparan con su sha256 fijado, como al arrancar.
            InstalledRuntimes::load(&loaded.runtimes).map_err(|e| e.0)?;
            for runtime in &loaded.runtimes {
                println!(
                    "  runtime {} {} ✓ sha256 verificado ({})",
                    runtime.name,
                    runtime.version,
                    runtime.module.display()
                );
            }
            Ok(())
        }),
        Command::Healthcheck { listen } => healthcheck(listen),
        Command::SelfCheck => self_check(),
        Command::Token {
            action: TokenAction::Generate,
        } => {
            let token = generate_token();
            println!("credencial (dásela al MCP Gateway, no la guardes en git): {token}");
            println!(
                "hash para server.service_token_sha256:                     {}",
                hash_token(&token)
            );
            Ok(())
        }
        Command::Token {
            action: TokenAction::Hash,
        } => {
            let mut token = String::new();
            std::io::stdin()
                .read_to_string(&mut token)
                .map_err(|e| e.to_string())
                .map(|_| println!("{}", hash_token(&token)))
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("✗ {error}");
            ExitCode::FAILURE
        }
    }
}
