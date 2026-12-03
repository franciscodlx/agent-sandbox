//! Configuración del servidor en TOML y políticas estáticas por tenant (ADR 0007).
//!
//! Todo se valida al cargar: un error en la política de un tenant impide arrancar en vez de
//! descubrirse en producción. `deny_unknown_fields` convierte un error de tipeo
//! (`wall_clok = true`) en un error explícito en lugar de un permiso ignorado.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sandbox_application::BackgroundSettings;
use sandbox_application::ports::{PolicyRepository, PortError};
use sandbox_domain::{
    Access, EnvName, GuestPath, InputLimits, LimitPolicy, ModuleDigest, ResourceLimits, RuntimeName,
    SandboxPolicy, TenantId, ToolName, VolumeName,
};
use serde::Deserialize;
use thiserror::Error;

use crate::adapters::{AdmissionSettings, GatewaySettings, RuntimeDefinition, Secret, ServiceClient};
use crate::wasm::{EngineSettings, PoolingSettings, RuntimeSettings, VolumeSettings};

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("no se pudo leer {path}: {source}")]
    Read { path: PathBuf, source: std::io::Error },
    #[error("TOML inválido en {path}: {source}")]
    Parse {
        path: PathBuf,
        source: Box<toml::de::Error>,
    },
    #[error("configuración inválida: {0}")]
    Invalid(String),
}

/// Variable de entorno con hashes de credenciales adicionales, separados por comas o espacios.
/// Permite inyectar el secreto en el despliegue sin versionarlo.
pub const TOKEN_HASHES_ENV: &str = "SANDBOX_SERVICE_TOKEN_SHA256";

fn invalid(message: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(message.into())
}

// ---------- Esquema del archivo ----------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    server: ServerSection,
    #[serde(default)]
    storage: StorageSection,
    #[serde(default)]
    engine: EngineSection,
    #[serde(default)]
    admission: AdmissionSection,
    /// Ejecuciones en segundo plano (ADR 0013).
    #[serde(default)]
    background: BackgroundSection,
    /// Salida a las herramientas del MCP Gateway (ADR 0009). Sin esta sección, ningún tenant
    /// puede tener herramientas permitidas.
    gateway: Option<GatewaySection>,
    /// Runtimes de lenguaje (ADR 0011).
    #[serde(default)]
    runtimes: Vec<RuntimeSection>,
    #[serde(default)]
    tenants: Vec<TenantSection>,
}

/// Un intérprete WASI instalado por el operador (`scripts/fetch-runtimes.sh`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeSection {
    name: String,
    version: String,
    /// Ruta del `.wasm` en el host.
    module: PathBuf,
    /// SHA-256 esperado (hex): si el archivo no coincide, no arranca.
    sha256: String,
    /// `argv` antes de la ruta del script.
    argv: Vec<String>,
    /// Dónde ve el intérprete el script (bajo `/runtime`).
    source: String,
    #[serde(default)]
    env: BTreeMap<String, String>,
    /// Directorios de solo lectura: `"/runtime/lib" = "<ruta en el host>"`.
    #[serde(default)]
    assets: BTreeMap<String, PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewaySection {
    /// URL base del gateway, sin `/mcp` (p. ej. `http://gateway:7400`).
    url: String,
    #[serde(default = "default_call_timeout_ms")]
    call_timeout_ms: u64,
    #[serde(default = "default_max_response_kib")]
    max_response_kib: usize,
}

/// Cliente de servicio del gateway con el que el tenant llama herramientas. El secreto nunca
/// va en el archivo: se lee de la variable de entorno nombrada.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayClientSection {
    client_id: String,
    client_secret_env: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerSection {
    #[serde(default = "default_listen")]
    listen: String,
    /// Valores aceptados en la cabecera `Host` (protección contra DNS rebinding).
    #[serde(default = "default_allowed_hosts")]
    allowed_hosts: Vec<String>,
    #[serde(default = "default_max_module_kib")]
    max_module_kib: usize,
    /// SHA-256 (hex) de cada credencial de servicio aceptada. Nunca la credencial en claro.
    /// También por la variable de entorno [`TOKEN_HASHES_ENV`] (se suman).
    #[serde(default)]
    service_token_sha256: Vec<String>,
    /// Dirección de `/metrics` (Prometheus), separada de `/mcp`: las métricas no requieren la
    /// credencial y no deben publicarse junto al endpoint de los agentes. Sin valor, no se sirven.
    metrics_listen: Option<String>,
}

/// Ejecuciones simultáneas (ADR 0010).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdmissionSection {
    #[serde(default = "default_max_concurrent")]
    max_concurrent: usize,
    #[serde(default = "default_per_tenant")]
    max_concurrent_per_tenant: usize,
    #[serde(default = "default_queue_timeout_ms")]
    queue_timeout_ms: u64,
}

impl Default for AdmissionSection {
    fn default() -> Self {
        Self {
            max_concurrent: default_max_concurrent(),
            max_concurrent_per_tenant: default_per_tenant(),
            queue_timeout_ms: default_queue_timeout_ms(),
        }
    }
}

/// Resultados de `start_run` y apagado ordenado (ADR 0013).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackgroundSection {
    /// Cuánto se conserva el resultado de una ejecución terminada para `get_run`.
    #[serde(default = "default_retention_secs")]
    retention_secs: u64,
    /// Resultados conservados por tenant; se descartan los más viejos.
    #[serde(default = "default_max_finished_per_tenant")]
    max_finished_per_tenant: usize,
    /// Al apagar: espera máxima para que las ejecuciones canceladas registren su `Finished`.
    #[serde(default = "default_shutdown_grace_ms")]
    shutdown_grace_ms: u64,
}

impl Default for BackgroundSection {
    fn default() -> Self {
        Self {
            retention_secs: default_retention_secs(),
            max_finished_per_tenant: default_max_finished_per_tenant(),
            shutdown_grace_ms: default_shutdown_grace_ms(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PoolingSection {
    max_instances: u32,
    max_memory_mib: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StorageSection {
    #[serde(default = "default_data_dir")]
    data_dir: PathBuf,
    #[serde(default = "default_true")]
    journal_fsync: bool,
}

impl Default for StorageSection {
    fn default() -> Self {
        Self {
            data_dir: default_data_dir(),
            journal_fsync: true,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct EngineSection {
    /// Raíz de cada volumen en el host (`nombre = "ruta"`).
    #[serde(default)]
    volumes: BTreeMap<String, PathBuf>,
    workspace_root: Option<PathBuf>,
    epoch_tick_ms: Option<u64>,
    disk_poll_ms: Option<u64>,
    max_entries: Option<usize>,
    module_cache_entries: Option<usize>,
    pooling: Option<PoolingSection>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TenantSection {
    id: String,
    limits: LimitsSection,
    #[serde(default)]
    capabilities: CapabilitiesSection,
    #[serde(default)]
    input: Option<InputSection>,
    gateway_client: Option<GatewayClientSection>,
    /// Ejecuciones simultáneas de este tenant (por defecto `admission.max_concurrent_per_tenant`).
    max_concurrent: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsSection {
    defaults: LimitValues,
    ceiling: LimitValues,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitValues {
    memory_mib: u64,
    fuel: u64,
    wall_ms: u64,
    output_kib: u64,
    disk_mib: u64,
    #[serde(default = "default_tool_calls")]
    tool_calls: u64,
}

impl From<LimitValues> for ResourceLimits {
    fn from(v: LimitValues) -> Self {
        ResourceLimits {
            memory_bytes: v.memory_mib.saturating_mul(1 << 20),
            fuel: v.fuel,
            wall_time: Duration::from_millis(v.wall_ms),
            output_bytes: v.output_kib.saturating_mul(1 << 10),
            disk_bytes: v.disk_mib.saturating_mul(1 << 20),
            tool_calls: v.tool_calls,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CapabilitiesSection {
    #[serde(default)]
    workspace: bool,
    #[serde(default)]
    wall_clock: bool,
    #[serde(default)]
    random: bool,
    #[serde(default)]
    env: Vec<String>,
    #[serde(default)]
    tools: Vec<String>,
    /// Runtimes de lenguaje que el tenant puede usar (deben estar en `[[runtimes]]`).
    #[serde(default)]
    runtimes: Vec<String>,
    /// `volumen = "ro" | "rw"`: acceso máximo.
    #[serde(default)]
    volumes: BTreeMap<String, AccessValue>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum AccessValue {
    Ro,
    Rw,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_field_names)] // claves del TOML, iguales a `InputLimits`
struct InputSection {
    max_args: usize,
    max_arg_bytes: usize,
    max_stdin_kib: usize,
    max_files: usize,
    max_files_kib: usize,
    #[serde(default = "default_max_source_kib")]
    max_source_kib: usize,
}

fn default_listen() -> String {
    "127.0.0.1:7700".into()
}
fn default_allowed_hosts() -> Vec<String> {
    vec!["localhost".into(), "127.0.0.1".into()]
}
fn default_max_module_kib() -> usize {
    8 * 1024
}
fn default_data_dir() -> PathBuf {
    PathBuf::from(".data")
}
fn default_true() -> bool {
    true
}
fn default_max_source_kib() -> usize {
    256
}
fn default_max_concurrent() -> usize {
    16
}
fn default_per_tenant() -> usize {
    8
}
fn default_queue_timeout_ms() -> u64 {
    2_000
}
fn default_retention_secs() -> u64 {
    900
}
fn default_max_finished_per_tenant() -> usize {
    32
}
fn default_shutdown_grace_ms() -> u64 {
    10_000
}
fn default_tool_calls() -> u64 {
    8
}
fn default_call_timeout_ms() -> u64 {
    10_000
}
fn default_max_response_kib() -> usize {
    256
}

/// Lo que la configuración toma del entorno del proceso. Separado para poder probarla sin
/// tocar variables globales.
pub struct ConfigEnv<'a> {
    /// Hashes de credenciales adicionales ([`TOKEN_HASHES_ENV`]).
    pub token_hashes: &'a [String],
    /// Lee una variable de entorno (para los secretos de los clientes del gateway).
    pub var: &'a dyn Fn(&str) -> Option<String>,
}

impl std::fmt::Debug for ConfigEnv<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigEnv")
            .field("token_hashes", &self.token_hashes.len())
            .finish_non_exhaustive()
    }
}

impl ConfigEnv<'_> {
    /// Sin nada del entorno.
    pub const EMPTY: ConfigEnv<'static> = ConfigEnv {
        token_hashes: &[],
        var: &|_| None,
    };
}

// ---------- Configuración validada ----------

/// Configuración lista para la raíz de composición.
#[derive(Debug, Clone)]
pub struct SandboxConfig {
    pub listen: SocketAddr,
    pub allowed_hosts: Vec<String>,
    pub max_module_bytes: usize,
    /// SHA-256 de las credenciales de servicio aceptadas.
    pub service_token_hashes: Vec<[u8; 32]>,
    pub modules_dir: PathBuf,
    pub journal_path: PathBuf,
    pub journal_fsync: bool,
    pub engine: EngineSettings,
    pub policies: StaticPolicies,
    /// `None` si no hay `[gateway]`: entonces ningún tenant tiene herramientas.
    pub gateway: Option<GatewaySettings>,
    pub admission: AdmissionSettings,
    /// Retención de resultados de las ejecuciones en segundo plano.
    pub background: BackgroundSettings,
    /// Al apagar, cuánto esperar a que las ejecuciones canceladas terminen y se auditen.
    pub shutdown_grace: Duration,
    /// Dónde servir `/metrics`; `None` = no se sirven.
    pub metrics_listen: Option<SocketAddr>,
    /// Intérpretes a cargar y verificar al arrancar (sus archivos ya están en `engine.runtimes`).
    pub runtimes: Vec<RuntimeDefinition>,
}

impl SandboxConfig {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        let base = path.parent().unwrap_or(Path::new("."));
        let from_env: Vec<String> = std::env::var(TOKEN_HASHES_ENV)
            .unwrap_or_default()
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|hash| !hash.is_empty())
            .map(str::to_owned)
            .collect();
        let env = ConfigEnv {
            token_hashes: &from_env,
            var: &|name| std::env::var(name).ok(),
        };
        Self::parse_with_env(&text, base, &env).map_err(|error| match error {
            ConfigError::Parse { source, .. } => ConfigError::Parse {
                path: path.to_owned(),
                source,
            },
            other => other,
        })
    }

    /// Interpreta `text`; las rutas relativas se resuelven contra `base`.
    pub fn parse(text: &str, base: &Path) -> Result<Self, ConfigError> {
        Self::parse_with_env(text, base, &ConfigEnv::EMPTY)
    }

    /// Como [`Self::parse`], con lo que aporta el entorno (credenciales y secretos).
    pub fn parse_with_env(text: &str, base: &Path, env: &ConfigEnv<'_>) -> Result<Self, ConfigError> {
        let extra_token_hashes = env.token_hashes;
        let file: FileConfig = toml::from_str(text).map_err(|source| ConfigError::Parse {
            path: PathBuf::new(),
            source: Box::new(source),
        })?;
        let resolve = |p: &Path| {
            if p.is_absolute() {
                p.to_owned()
            } else {
                base.join(p)
            }
        };

        let listen = file
            .server
            .listen
            .parse()
            .map_err(|_| invalid(format!("server.listen inválido: {:?}", file.server.listen)))?;
        let service_token_hashes = token_hashes(&file.server.service_token_sha256, extra_token_hashes)?;

        let data_dir = resolve(&file.storage.data_dir);
        let mut engine = engine_settings(&file.engine, &data_dir, &resolve)?;
        let runtimes = runtime_definitions(&file.runtimes, &resolve, &mut engine)?;
        let metrics_listen = file
            .server
            .metrics_listen
            .as_deref()
            .map(|raw| {
                raw.parse()
                    .map_err(|_| invalid(format!("server.metrics_listen inválido: {raw:?}")))
            })
            .transpose()?;

        let Tenants {
            policies: by_tenant,
            clients,
            per_tenant,
        } = tenants(&file, &engine.volumes, &engine.runtimes, env)?;
        let admission = admission_settings(&file.admission, per_tenant)?;
        let background = background_settings(&file.background)?;
        check_pooling(&engine, &admission, &by_tenant)?;
        let gateway = file
            .gateway
            .as_ref()
            .map(|section| gateway_settings(section, clients))
            .transpose()?;

        Ok(Self {
            listen,
            allowed_hosts: file.server.allowed_hosts,
            max_module_bytes: file.server.max_module_kib.saturating_mul(1024),
            service_token_hashes,
            modules_dir: data_dir.join("modules"),
            journal_path: data_dir.join("journal.jsonl"),
            journal_fsync: file.storage.journal_fsync,
            engine,
            policies: StaticPolicies(Arc::new(by_tenant)),
            gateway,
            admission,
            background,
            shutdown_grace: Duration::from_millis(file.background.shutdown_grace_ms),
            metrics_listen,
            runtimes,
        })
    }
}

/// Valida `[[runtimes]]`: nombres únicos, hash fijado, y todo lo que ve el invitado bajo
/// `/runtime` sin solaparse. Los archivos del runtime van a `engine.runtimes`.
fn runtime_definitions(
    sections: &[RuntimeSection],
    resolve: &dyn Fn(&Path) -> PathBuf,
    engine: &mut EngineSettings,
) -> Result<Vec<RuntimeDefinition>, ConfigError> {
    let mut definitions = Vec::new();
    for section in sections {
        let in_runtime = |e: String| invalid(format!("runtime '{}': {e}", section.name));
        let name = RuntimeName::parse(&section.name).map_err(|e| in_runtime(e.to_string()))?;
        let sha256 = ModuleDigest::parse(&section.sha256).map_err(|e| in_runtime(e.to_string()))?;
        let reserved = |raw: &str| -> Result<GuestPath, ConfigError> {
            let path = GuestPath::parse(raw).map_err(|e| in_runtime(e.to_string()))?;
            if sandbox_domain::program::is_reserved(&path) && path.as_str() != sandbox_domain::RUNTIME_ROOT {
                Ok(path)
            } else {
                Err(in_runtime(format!(
                    "{raw} debe estar bajo {}/",
                    sandbox_domain::RUNTIME_ROOT
                )))
            }
        };
        let source_path = reserved(&section.source)?;
        let source_dir = section
            .source
            .rsplit_once('/')
            .map_or_else(String::new, |(dir, _)| dir.to_owned());
        let source_dir = reserved(&source_dir)?;
        let mut guest_paths = vec![source_dir];
        let mut assets = Vec::new();
        for (guest, host) in &section.assets {
            let guest = reserved(guest)?;
            if guest_paths.iter().any(|other| other.overlaps(&guest)) {
                return Err(in_runtime(format!("{guest} se solapa con otra ruta del runtime")));
            }
            guest_paths.push(guest.clone());
            assets.push((guest, resolve(host)));
        }
        if section.argv.is_empty() {
            return Err(in_runtime(
                "argv no puede estar vacío (argv[0] es el intérprete)".into(),
            ));
        }
        let settings = RuntimeSettings {
            assets,
            env: section.env.clone().into_iter().collect(),
        };
        if engine.runtimes.insert(name.clone(), settings).is_some() {
            return Err(in_runtime("duplicado".into()));
        }
        definitions.push(RuntimeDefinition {
            name,
            version: section.version.clone(),
            module: resolve(&section.module),
            sha256,
            argv: section.argv.clone(),
            source_path,
        });
    }
    Ok(definitions)
}

fn token_hashes(in_file: &[String], extra: &[String]) -> Result<Vec<[u8; 32]>, ConfigError> {
    let hashes: Vec<&String> = in_file.iter().chain(extra).collect();
    if hashes.is_empty() {
        return Err(invalid(
            "no hay credenciales de servicio (server.service_token_sha256 o SANDBOX_SERVICE_TOKEN_SHA256): el sandbox no acepta llamadas anónimas",
        ));
    }
    hashes
        .into_iter()
        .map(|h| {
            parse_sha256(h).ok_or_else(|| invalid(format!("hash de credencial inválido: {h:?} (64 hex)")))
        })
        .collect()
}

fn engine_settings(
    section: &EngineSection,
    data_dir: &Path,
    resolve: &dyn Fn(&Path) -> PathBuf,
) -> Result<EngineSettings, ConfigError> {
    let mut roots = BTreeMap::new();
    for (name, root) in &section.volumes {
        roots.insert(parse_volume(name)?, resolve(root));
    }
    let defaults = EngineSettings::default();
    let volume_defaults = VolumeSettings::default();
    Ok(EngineSettings {
        epoch_tick: section
            .epoch_tick_ms
            .map_or(defaults.epoch_tick, Duration::from_millis),
        volumes: VolumeSettings {
            workspace_root: section
                .workspace_root
                .as_deref()
                .map_or_else(|| data_dir.join("workspaces"), resolve),
            disk_poll: section
                .disk_poll_ms
                .map_or(volume_defaults.disk_poll, Duration::from_millis),
            max_entries: section.max_entries.unwrap_or(volume_defaults.max_entries),
            roots,
        },
        module_cache_entries: section
            .module_cache_entries
            .unwrap_or(defaults.module_cache_entries),
        pooling: section.pooling.as_ref().map(|pool| PoolingSettings {
            max_instances: pool.max_instances,
            max_memory_bytes: pool.max_memory_mib.saturating_mul(1 << 20),
        }),
        ..defaults
    })
}

/// Lo que se deriva de las secciones `[[tenants]]`.
struct Tenants {
    policies: BTreeMap<TenantId, SandboxPolicy>,
    clients: BTreeMap<TenantId, ServiceClient>,
    per_tenant: BTreeMap<TenantId, usize>,
}

fn tenants(
    file: &FileConfig,
    volumes: &VolumeSettings,
    runtimes: &BTreeMap<RuntimeName, RuntimeSettings>,
    env: &ConfigEnv<'_>,
) -> Result<Tenants, ConfigError> {
    let mut out = Tenants {
        policies: BTreeMap::new(),
        clients: BTreeMap::new(),
        per_tenant: BTreeMap::new(),
    };
    for tenant in &file.tenants {
        let id = TenantId::parse(&tenant.id).map_err(|e| invalid(e.to_string()))?;
        let in_tenant = |e: String| invalid(format!("tenant '{}': {e}", tenant.id));
        let policy = tenant_policy(tenant, volumes, runtimes).map_err(in_tenant)?;
        if let Some(client) = service_client(tenant, file.gateway.is_some(), env).map_err(in_tenant)? {
            out.clients.insert(id.clone(), client);
        }
        if let Some(max) = tenant.max_concurrent {
            if max == 0 {
                return Err(in_tenant("max_concurrent debe ser mayor que 0".into()));
            }
            out.per_tenant.insert(id.clone(), max);
        }
        if out.policies.insert(id, policy).is_some() {
            return Err(invalid(format!("tenant '{}' duplicado", tenant.id)));
        }
    }
    Ok(out)
}

fn background_settings(section: &BackgroundSection) -> Result<BackgroundSettings, ConfigError> {
    if section.retention_secs == 0 || section.max_finished_per_tenant == 0 {
        return Err(invalid(
            "background.retention_secs y background.max_finished_per_tenant deben ser mayores que 0 \
             (sin retención, `get_run` nunca vería el resultado)",
        ));
    }
    Ok(BackgroundSettings {
        retention: Duration::from_secs(section.retention_secs),
        max_finished_per_tenant: section.max_finished_per_tenant,
    })
}

fn admission_settings(
    section: &AdmissionSection,
    per_tenant: BTreeMap<TenantId, usize>,
) -> Result<AdmissionSettings, ConfigError> {
    if section.max_concurrent == 0 || section.max_concurrent_per_tenant == 0 {
        return Err(invalid(
            "admission.max_concurrent y admission.max_concurrent_per_tenant deben ser mayores que 0",
        ));
    }
    Ok(AdmissionSettings {
        max_concurrent: section.max_concurrent,
        queue_timeout: Duration::from_millis(section.queue_timeout_ms),
        default_per_tenant: section.max_concurrent_per_tenant,
        per_tenant,
    })
}

/// Con pool, cada ejecución admitida debe caber en una ranura: si no, fallaría al instanciar
/// (o al crecer la memoria) en lugar de rechazarse de forma explícita.
fn check_pooling(
    engine: &EngineSettings,
    admission: &AdmissionSettings,
    policies: &BTreeMap<TenantId, SandboxPolicy>,
) -> Result<(), ConfigError> {
    let Some(pool) = engine.pooling else {
        return Ok(());
    };
    if pool.max_instances == 0 || pool.max_memory_bytes == 0 {
        return Err(invalid(
            "engine.pooling: max_instances y max_memory_mib deben ser mayores que 0",
        ));
    }
    if admission.max_concurrent > pool.max_instances as usize {
        return Err(invalid(format!(
            "admission.max_concurrent ({}) supera engine.pooling.max_instances ({})",
            admission.max_concurrent, pool.max_instances
        )));
    }
    for (tenant, policy) in policies {
        let ceiling = policy.limits().ceiling().memory_bytes;
        if ceiling > pool.max_memory_bytes {
            return Err(invalid(format!(
                "tenant '{tenant}': su techo de memoria ({} MiB) supera engine.pooling.max_memory_mib ({} MiB)",
                ceiling >> 20,
                pool.max_memory_bytes >> 20
            )));
        }
    }
    Ok(())
}

fn gateway_settings(
    section: &GatewaySection,
    clients: BTreeMap<TenantId, ServiceClient>,
) -> Result<GatewaySettings, ConfigError> {
    let url = section.url.trim_end_matches('/').to_owned();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(invalid(format!("gateway.url debe ser http(s): {url:?}")));
    }
    if url.ends_with("/mcp") {
        return Err(invalid("gateway.url es la URL base, sin /mcp"));
    }
    if section.call_timeout_ms == 0 || section.max_response_kib == 0 {
        return Err(invalid(
            "gateway.call_timeout_ms y gateway.max_response_kib deben ser mayores que 0",
        ));
    }
    Ok(GatewaySettings {
        base_url: url,
        call_timeout: Duration::from_millis(section.call_timeout_ms),
        max_response_bytes: section.max_response_kib.saturating_mul(1024),
        clients,
    })
}

/// Cliente de servicio del tenant. Herramientas sin gateway (o sin cliente) es un error de
/// configuración: la capacidad se concedería y fallaría en cada llamada.
fn service_client(
    tenant: &TenantSection,
    gateway_configured: bool,
    env: &ConfigEnv<'_>,
) -> Result<Option<ServiceClient>, String> {
    let wants_tools = !tenant.capabilities.tools.is_empty();
    let Some(section) = &tenant.gateway_client else {
        return if wants_tools {
            Err("tiene herramientas permitidas pero no gateway_client".into())
        } else {
            Ok(None)
        };
    };
    if !gateway_configured {
        return Err("gateway_client requiere la sección [gateway]".into());
    }
    if section.client_id.trim().is_empty() {
        return Err("gateway_client.client_id vacío".into());
    }
    let secret = (env.var)(&section.client_secret_env)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            format!(
                "la variable de entorno {} (secreto del cliente de servicio) no está definida",
                section.client_secret_env
            )
        })?;
    Ok(Some(ServiceClient {
        client_id: section.client_id.clone(),
        client_secret: Secret::new(secret),
    }))
}

fn tenant_policy(
    tenant: &TenantSection,
    volumes: &VolumeSettings,
    runtimes: &BTreeMap<RuntimeName, RuntimeSettings>,
) -> Result<SandboxPolicy, String> {
    let limits = LimitPolicy::new(tenant.limits.defaults.into(), tenant.limits.ceiling.into())
        .map_err(|e| e.to_string())?;
    let caps = &tenant.capabilities;
    let mut policy = SandboxPolicy::deny_all(limits);
    if let Some(input) = &tenant.input {
        policy = policy.with_input_limits(InputLimits {
            max_args: input.max_args,
            max_arg_bytes: input.max_arg_bytes,
            max_stdin_bytes: input.max_stdin_kib.saturating_mul(1024),
            max_files: input.max_files,
            max_files_bytes: input.max_files_kib.saturating_mul(1024),
            max_source_bytes: input.max_source_kib.saturating_mul(1024),
        });
    }
    for (name, access) in &caps.volumes {
        let volume = parse_volume(name).map_err(|e| e.to_string())?;
        if !volumes.roots.contains_key(&volume) {
            return Err(format!("el volumen '{name}' no está en [engine.volumes]"));
        }
        let access = match access {
            AccessValue::Ro => Access::ReadOnly,
            AccessValue::Rw => Access::ReadWrite,
        };
        policy = policy.allow_volume(volume, access);
    }
    for name in &caps.env {
        policy = policy.allow_env(EnvName::parse(name).map_err(|e| e.to_string())?);
    }
    for name in &caps.runtimes {
        let runtime = RuntimeName::parse(name).map_err(|e| e.to_string())?;
        if !runtimes.contains_key(&runtime) {
            return Err(format!("el runtime '{name}' no está en [[runtimes]]"));
        }
        policy = policy.allow_runtime(runtime);
    }
    for name in &caps.tools {
        policy = policy.allow_tool(ToolName::parse(name).map_err(|e| e.to_string())?);
    }
    if caps.workspace {
        policy = policy.allow_workspace();
    }
    if caps.wall_clock {
        policy = policy.allow_wall_clock();
    }
    if caps.random {
        policy = policy.allow_random();
    }
    Ok(policy)
}

fn parse_volume(name: &str) -> Result<VolumeName, ConfigError> {
    VolumeName::parse(name).map_err(|e| invalid(e.to_string()))
}

fn parse_sha256(hex_text: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(hex_text).ok()?;
    bytes.try_into().ok()
}

/// Políticas cargadas de la configuración (inmutables mientras el proceso vive).
#[derive(Debug, Clone, Default)]
pub struct StaticPolicies(Arc<BTreeMap<TenantId, SandboxPolicy>>);

impl StaticPolicies {
    pub fn tenants(&self) -> BTreeSet<&TenantId> {
        self.0.keys().collect()
    }
}

#[async_trait]
impl PolicyRepository for StaticPolicies {
    async fn policy_for(&self, tenant: &TenantId) -> Result<Option<SandboxPolicy>, PortError> {
        Ok(self.0.get(tenant).cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    fn config(tenants: &str) -> String {
        format!(
            r#"
[server]
listen = "0.0.0.0:7700"
service_token_sha256 = ["{HASH}"]

[engine.volumes]
datasets = "volumes/datasets"

{tenants}"#
        )
    }

    const ACME: &str = r#"
[[tenants]]
id = "acme"
limits.defaults = { memory_mib = 32, fuel = 1000000, wall_ms = 1000, output_kib = 64, disk_mib = 8 }
limits.ceiling  = { memory_mib = 128, fuel = 9000000, wall_ms = 5000, output_kib = 256, disk_mib = 64 }
capabilities = { workspace = true, random = true, env = ["LANG"], volumes = { datasets = "ro" } }
"#;

    #[test]
    fn a_valid_file_becomes_policies_and_settings() {
        let loaded = SandboxConfig::parse(&config(ACME), Path::new("/etc/sandbox")).unwrap();
        assert_eq!(loaded.listen.port(), 7700);
        assert_eq!(loaded.modules_dir, Path::new("/etc/sandbox/.data/modules"));
        let root = &loaded.engine.volumes.roots[&VolumeName::parse("datasets").unwrap()];
        assert_eq!(
            root,
            Path::new("/etc/sandbox/volumes/datasets"),
            "relativo al archivo de configuración"
        );

        let policy = loaded.policies.0[&TenantId::parse("acme").unwrap()].clone();
        assert!(policy.workspace_allowed() && policy.random_allowed() && !policy.wall_clock_allowed());
        assert_eq!(policy.limits().ceiling().memory_bytes, 128 << 20);
    }

    #[test]
    fn typos_are_errors_not_silently_ignored_permissions() {
        let typo = ACME.replace("random = true", "randon = true");
        let error = SandboxConfig::parse(&config(&typo), Path::new(".")).unwrap_err();
        assert!(error.to_string().contains("randon"), "{error}");
    }

    #[test]
    fn incoherent_configurations_are_rejected() {
        let unknown_volume = ACME.replace("datasets = \"ro\"", "secrets = \"rw\"");
        assert!(SandboxConfig::parse(&config(&unknown_volume), Path::new(".")).is_err());

        let duplicated = format!("{ACME}{ACME}");
        assert!(
            SandboxConfig::parse(&config(&duplicated), Path::new("."))
                .unwrap_err()
                .to_string()
                .contains("duplicado")
        );

        let default_above_ceiling = ACME.replace("memory_mib = 32", "memory_mib = 512");
        assert!(SandboxConfig::parse(&config(&default_above_ceiling), Path::new(".")).is_err());

        let anonymous = config(ACME).replace(&format!("[\"{HASH}\"]"), "[]");
        assert!(SandboxConfig::parse(&anonymous, Path::new(".")).is_err());
        let hashes = [HASH.to_owned()];
        let env = ConfigEnv {
            token_hashes: &hashes,
            var: &|_| None,
        };
        let injected = SandboxConfig::parse_with_env(&anonymous, Path::new("."), &env).unwrap();
        assert_eq!(
            injected.service_token_hashes.len(),
            1,
            "la credencial puede llegar por entorno"
        );
    }

    const TOOLS: &str = r#"
[[tenants]]
id = "acme"
limits.defaults = { memory_mib = 32, fuel = 1000000, wall_ms = 1000, output_kib = 64, disk_mib = 8, tool_calls = 4 }
limits.ceiling  = { memory_mib = 128, fuel = 9000000, wall_ms = 5000, output_kib = 256, disk_mib = 64, tool_calls = 16 }
capabilities = { tools = ["finance.get_invoice"] }
gateway_client = { client_id = "svc-sandbox-acme", client_secret_env = "ACME_SECRET" }
"#;

    const GATEWAY: &str = "[gateway]\nurl = \"http://gateway:7400/\"\n";

    fn with_secret(name: &str) -> Option<String> {
        (name == "ACME_SECRET").then(|| "s3cr3t".to_owned())
    }

    fn parse_env(text: &str, var: &dyn Fn(&str) -> Option<String>) -> Result<SandboxConfig, ConfigError> {
        SandboxConfig::parse_with_env(
            text,
            Path::new("."),
            &ConfigEnv {
                token_hashes: &[],
                var,
            },
        )
    }

    #[test]
    fn tools_come_with_a_gateway_and_a_per_tenant_service_client() {
        let loaded = parse_env(&config(&format!("{GATEWAY}{TOOLS}")), &with_secret).unwrap();
        let gateway = loaded.gateway.unwrap();
        assert_eq!(gateway.base_url, "http://gateway:7400");
        let client = &gateway.clients[&TenantId::parse("acme").unwrap()];
        assert_eq!(client.client_id, "svc-sandbox-acme");
        assert!(!format!("{client:?}").contains("s3cr3t"));

        let policy = loaded.policies.0[&TenantId::parse("acme").unwrap()].clone();
        assert_eq!(policy.limits().defaults().tool_calls, 4);
        assert_eq!(policy.tools_allowed().len(), 1);
    }

    #[test]
    fn tools_without_a_way_out_are_a_configuration_error() {
        let no_gateway = parse_env(&config(TOOLS), &with_secret).unwrap_err();
        assert!(no_gateway.to_string().contains("[gateway]"), "{no_gateway}");

        let no_client = TOOLS.replace(
            "gateway_client = { client_id = \"svc-sandbox-acme\", client_secret_env = \"ACME_SECRET\" }",
            "",
        );
        let error = parse_env(&config(&format!("{GATEWAY}{no_client}")), &with_secret).unwrap_err();
        assert!(error.to_string().contains("gateway_client"), "{error}");

        let error = parse_env(&config(&format!("{GATEWAY}{TOOLS}")), &|_| None).unwrap_err();
        assert!(error.to_string().contains("ACME_SECRET"), "{error}");

        let with_mcp = GATEWAY.replace("7400/", "7400/mcp");
        assert!(parse_env(&config(&format!("{with_mcp}{TOOLS}")), &with_secret).is_err());
    }

    #[test]
    fn the_tool_call_limit_defaults_when_omitted() {
        let loaded = SandboxConfig::parse(&config(ACME), Path::new(".")).unwrap();
        let policy = loaded.policies.0[&TenantId::parse("acme").unwrap()].clone();
        assert_eq!(policy.limits().defaults().tool_calls, 8);
        assert!(loaded.gateway.is_none());
    }

    #[test]
    fn admission_and_pooling_are_checked_together() {
        let base = config(ACME);
        let loaded = SandboxConfig::parse(&base, Path::new(".")).unwrap();
        assert_eq!(loaded.admission.max_concurrent, 16);
        assert!(loaded.engine.pooling.is_none());

        let pooled = format!("[engine.pooling]\nmax_instances = 16\nmax_memory_mib = 128\n{base}");
        let loaded = SandboxConfig::parse(&pooled, Path::new(".")).unwrap();
        assert_eq!(loaded.engine.pooling.unwrap().max_memory_bytes, 128 << 20);

        let small_slots = pooled.replace("max_memory_mib = 128", "max_memory_mib = 64");
        let error = SandboxConfig::parse(&small_slots, Path::new(".")).unwrap_err();
        assert!(error.to_string().contains("techo de memoria"), "{error}");

        let too_many = format!("[admission]\nmax_concurrent = 32\n{pooled}");
        let error = SandboxConfig::parse(&too_many, Path::new(".")).unwrap_err();
        assert!(error.to_string().contains("max_instances"), "{error}");
    }

    #[test]
    fn background_retention_has_defaults_and_cannot_be_zero() {
        let loaded = SandboxConfig::parse(&config(ACME), Path::new(".")).unwrap();
        assert_eq!(loaded.background.retention, Duration::from_secs(900));
        assert_eq!(loaded.background.max_finished_per_tenant, 32);
        assert_eq!(loaded.shutdown_grace, Duration::from_secs(10));

        let custom = format!(
            "[background]\nretention_secs = 60\nshutdown_grace_ms = 500\n{}",
            config(ACME)
        );
        let loaded = SandboxConfig::parse(&custom, Path::new(".")).unwrap();
        assert_eq!(loaded.background.retention, Duration::from_secs(60));
        assert_eq!(loaded.shutdown_grace, Duration::from_millis(500));

        let none = format!("[background]\nmax_finished_per_tenant = 0\n{}", config(ACME));
        assert!(SandboxConfig::parse(&none, Path::new(".")).is_err());
    }

    #[test]
    fn per_tenant_concurrency_overrides_the_default() {
        let text = config(&format!("{ACME}max_concurrent = 2\n"));
        let loaded = SandboxConfig::parse(&text, Path::new(".")).unwrap();
        assert_eq!(loaded.admission.per_tenant[&TenantId::parse("acme").unwrap()], 2);
    }

    const RUNTIME: &str = r#"
[[runtimes]]
name = "python"
version = "3.15.2"
module = "runtimes/python/python.wasm"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
argv = ["python", "-I"]
source = "/runtime/src/main.py"
env = { PYTHONHOME = "/runtime" }
assets = { "/runtime/lib" = "runtimes/python/lib" }
"#;

    #[test]
    fn runtimes_are_declared_once_and_granted_per_tenant() {
        let acme = ACME.replace(
            "capabilities = { workspace = true,",
            "capabilities = { runtimes = [\"python\"], workspace = true,",
        );
        let loaded =
            SandboxConfig::parse(&config(&format!("{RUNTIME}{acme}")), Path::new("/etc/sbx")).unwrap();

        let definition = &loaded.runtimes[0];
        assert_eq!(
            definition.module,
            Path::new("/etc/sbx/runtimes/python/python.wasm")
        );
        assert_eq!(definition.source_path.as_str(), "/runtime/src/main.py");
        let settings = &loaded.engine.runtimes[&definition.name];
        assert_eq!(settings.assets[0].1, Path::new("/etc/sbx/runtimes/python/lib"));
        assert_eq!(settings.env, [("PYTHONHOME".to_owned(), "/runtime".to_owned())]);
        let policy = loaded.policies.0[&TenantId::parse("acme").unwrap()].clone();
        assert!(policy.runtimes_allowed().contains(&definition.name));
    }

    #[test]
    fn runtime_files_must_live_under_the_reserved_root() {
        for (from, to) in [
            ("source = \"/runtime/src/main.py\"", "source = \"/src/main.py\""),
            ("\"/runtime/lib\" = ", "\"/usr/lib\" = "),
            ("\"/runtime/lib\" = ", "\"/runtime/src/lib\" = "),
            ("argv = [\"python\", \"-I\"]", "argv = []"),
        ] {
            let broken = RUNTIME.replace(from, to);
            assert!(
                SandboxConfig::parse(&config(&format!("{broken}{ACME}")), Path::new(".")).is_err(),
                "{to} debería rechazarse"
            );
        }
        let unknown = ACME.replace(
            "capabilities = { workspace = true,",
            "capabilities = { runtimes = [\"ruby\"], workspace = true,",
        );
        let error =
            SandboxConfig::parse(&config(&format!("{RUNTIME}{unknown}")), Path::new(".")).unwrap_err();
        assert!(error.to_string().contains("[[runtimes]]"), "{error}");
    }
}
