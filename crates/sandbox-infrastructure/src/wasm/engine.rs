//! `WasmEngine` sobre Wasmtime: un `Store` nuevo por ejecución, WASI preview 1 con solo las
//! capacidades concedidas, y los límites del ADR 0004 (más disco, ADR 0006). Módulos compilados
//! en caché por digest y, opcionalmente, instancias desde un pool preasignado (ADR 0010).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use metrics::histogram;
use rand::SeedableRng;
use rand::rngs::StdRng;
use sandbox_application::control::RunControl;
use sandbox_application::ports::{EngineError, Job, ModuleBytes, ModuleRejected, WasmEngine};
use sandbox_application::tools::ToolSession;
use sandbox_domain::{
    Artifacts, ExecutionId, ExecutionOutcome, FileSet, LimitKind, ModuleDigest, Principal, ResourceLimits,
    ResourceUsage, RuntimeName, Subject, TenantId, Termination, Trap,
};
use tracing::Instrument as _;
use wasmtime::{
    AsContext, Config, Engine, ExternType, InstanceAllocationStrategy, Linker, Module,
    PoolingAllocationConfig, Store, UpdateDeadline,
};
use wasmtime_wasi::p1::WasiP1Ctx;
use wasmtime_wasi::p2::pipe::MemoryInputPipe;
use wasmtime_wasi::{I32Exit, WasiCtxBuilder};

use super::cache::ModuleCache;
use super::clock::VirtualClock;
use super::disk_quota::{self, DiskBudget, DiskQuotaExceeded};
use super::filesystem::{DiskUsage, PreparedFs, RuntimeSettings, VolumeSettings, measure};
use super::instrument;
use super::limiter::{GuestStats, MemoryLimiter};
use super::output::CappedPipe;
use super::state::GuestState;
use super::ticker::EpochTicker;
use super::tools;
use crate::adapters::digest_of;

/// Función de entrada de un módulo WASI "comando".
const ENTRYPOINT: &str = "_start";
/// Semilla de la aleatoriedad determinista (sin la capacidad `random`).
const DETERMINISTIC_SEED: u64 = 0x5EED_5A2D_B0C5;

/// Ajustes del motor (no de cada ejecución: esos vienen de la política).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineSettings {
    /// Cada cuánto avanza la época: granularidad del límite de tiempo real y del cede al runtime.
    pub epoch_tick: Duration,
    /// Pila máxima del invitado; al excederla hay trap `StackOverflow`, no un fallo del host.
    pub max_wasm_stack: usize,
    /// Elementos máximos por tabla (punteros a función).
    pub max_table_elements: usize,
    /// Volúmenes del host y espacios de trabajo.
    pub volumes: VolumeSettings,
    /// Módulos compilados que se conservan (LRU). 0 = compilar en cada ejecución.
    pub module_cache_entries: usize,
    /// Instancias desde un pool preasignado en lugar de `mmap` por ejecución. `None` = bajo demanda.
    pub pooling: Option<PoolingSettings>,
    /// Archivos y entorno de cada runtime de lenguaje instalado (ADR 0011).
    pub runtimes: BTreeMap<RuntimeName, RuntimeSettings>,
}

/// Pool de instancias (ADR 0010). Reserva memoria **virtual** para `max_instances` ranuras.
///
/// Invariantes que valida la configuración: ningún techo de memoria de un tenant supera
/// `max_memory_bytes`, y el control de admisión no admite más de `max_instances` ejecuciones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolingSettings {
    pub max_instances: u32,
    pub max_memory_bytes: u64,
}

impl Default for EngineSettings {
    fn default() -> Self {
        Self {
            epoch_tick: Duration::from_millis(10),
            max_wasm_stack: 512 * 1024,
            max_table_elements: 10_000,
            volumes: VolumeSettings::default(),
            module_cache_entries: 64,
            pooling: None,
            runtimes: BTreeMap::new(),
        }
    }
}

/// Motor Wasmtime. Barato de clonar; comparte el compilador y el hilo de épocas.
#[derive(Clone)]
pub struct WasmtimeEngine {
    inner: Arc<Inner>,
}

struct Inner {
    engine: Engine,
    /// WASI p1 + herramientas + las funciones de contabilidad que llaman los shims de la
    /// instrumentación.
    linker: Linker<GuestState>,
    /// `(módulo, nombre)` de cada función que un módulo **puede importar**: WASI y
    /// `agent_sandbox_tools`. Las de contabilidad las añade la instrumentación, nunca el autor.
    supported_imports: BTreeSet<(String, String)>,
    cache: ModuleCache,
    settings: EngineSettings,
    _ticker: EpochTicker,
}

impl fmt::Debug for WasmtimeEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmtimeEngine")
            .field("settings", &self.inner.settings)
            .finish_non_exhaustive()
    }
}

impl WasmtimeEngine {
    pub fn new(settings: EngineSettings) -> Result<Self, EngineError> {
        let mut config = Config::new();
        config
            .consume_fuel(true)
            .epoch_interruption(true)
            .max_wasm_stack(settings.max_wasm_stack);
        if let Some(pool) = settings.pooling {
            config.allocation_strategy(InstanceAllocationStrategy::Pooling(pooling(pool, &settings)?));
        }
        let engine = Engine::new(&config).map_err(internal)?;

        let mut linker = Linker::new(&engine);
        wasmtime_wasi::p1::add_to_linker_async(&mut linker, |state: &mut GuestState| &mut state.wasi)
            .map_err(internal)?;
        tools::install(&mut linker).map_err(internal)?;
        let supported_imports = {
            let mut probe = Store::new(&engine, GuestState::probe());
            linker
                .iter(&mut probe)
                .map(|(module, name, _)| (module.to_owned(), name.to_owned()))
                .collect()
        };
        disk_quota::install(&mut linker).map_err(internal)?;

        let ticker = EpochTicker::start(engine.clone(), settings.epoch_tick).map_err(internal)?;
        Ok(Self {
            inner: Arc::new(Inner {
                engine,
                linker,
                supported_imports,
                cache: ModuleCache::new(settings.module_cache_entries),
                settings,
                _ticker: ticker,
            }),
        })
    }
}

#[async_trait]
impl WasmEngine for WasmtimeEngine {
    /// Valida compilando, y deja el módulo en caché: subir y luego ejecutar no compila dos veces.
    fn validate(&self, bytes: &[u8]) -> Result<(), ModuleRejected> {
        let digest = digest_of(bytes);
        if self.inner.cache.get(&digest).is_some() {
            return Ok(());
        }
        let module = self.inner.compile_timed(bytes).map_err(|error| match error {
            EngineError::Rejected(rejected) => rejected,
            other => ModuleRejected(other.to_string()),
        })?;
        self.inner.cache.insert(digest, module);
        Ok(())
    }

    /// Compila y fija el módulo: los intérpretes de los runtimes no compiten con los módulos de
    /// los tenants en la caché.
    fn preload(&self, bytes: &[u8]) -> Result<(), ModuleRejected> {
        let digest = digest_of(bytes);
        let module = self.inner.compile_timed(bytes).map_err(|error| match error {
            EngineError::Rejected(rejected) => rejected,
            other => ModuleRejected(other.to_string()),
        })?;
        self.inner.cache.pin(digest, module);
        Ok(())
    }

    async fn execute(&self, job: Job) -> Result<ExecutionOutcome, EngineError> {
        let span = tracing::info_span!(
            "wasm.execute",
            execution_id = %job.execution_id,
            module = %job.digest,
            cache_hit = tracing::field::Empty,
            termination = tracing::field::Empty,
        );
        Inner::run(&self.inner, job).instrument(span).await
    }
}

impl GuestState {
    /// Estado mínimo para enumerar las importaciones del linker.
    fn probe() -> Self {
        Self {
            wasi: WasiCtxBuilder::new().build_p1(),
            limiter: MemoryLimiter::new(0, 0, GuestStats::new(0)),
            disk: DiskBudget::unlimited(),
            tools: ToolSession::offline(probe_principal(), probe_execution()),
            pending_tool_result: None,
        }
    }
}

impl Inner {
    /// Compila y verifica la forma: solo importaciones ofrecidas y `_start` exportado.
    fn compile(&self, bytes: &[u8]) -> Result<Module, EngineError> {
        let rejected = |what: &str, error: &dyn fmt::Display| {
            EngineError::Rejected(ModuleRejected(format!("{what}: {error}")))
        };
        let analysis =
            instrument::analyze(bytes).map_err(|e| rejected("binario WebAssembly inválido", &e))?;
        if let Some((module, name)) = analysis
            .imports
            .iter()
            .find(|key| !self.supported_imports.contains(*key))
        {
            return Err(EngineError::UnsupportedImport(format!("{module}::{name}")));
        }
        let instrumented = instrument::rewrite(bytes, &analysis)
            .map_err(|e| rejected("no se pudo instrumentar el módulo", &e))?;
        let module = Module::new(&self.engine, &instrumented)
            .map_err(|e| rejected("binario WebAssembly inválido", &e))?;
        match module.get_export(ENTRYPOINT) {
            Some(ExternType::Func(_)) => Ok(module),
            _ => Err(EngineError::Rejected(ModuleRejected(format!(
                "falta la función exportada `{ENTRYPOINT}` (se espera un módulo WASI comando)"
            )))),
        }
    }

    /// Archivos y entorno de un runtime. Un script de un runtime que este motor no conoce no se
    /// ejecuta sin ellos: el intérprete fallaría de formas confusas.
    fn runtime(&self, name: &RuntimeName) -> Result<&RuntimeSettings, EngineError> {
        self.settings.runtimes.get(name).ok_or_else(|| {
            EngineError::CapabilityUnavailable(format!("el runtime '{name}' no está configurado en el motor"))
        })
    }

    /// Compila midiendo la duración.
    fn compile_timed(&self, bytes: &[u8]) -> Result<Module, EngineError> {
        let started = Instant::now();
        let module = self.compile(bytes)?;
        histogram!("sandbox_compile_duration_seconds").record(started.elapsed().as_secs_f64());
        Ok(module)
    }

    /// Módulo compilado de la caché o, si no está, compilado fuera del runtime async (Cranelift
    /// ocupa CPU durante milisegundos o segundos y no debe bloquear otras ejecuciones).
    ///
    /// La clave es el digest **recalculado** de los bytes: la caché nunca confía en el digest que
    /// trae el trabajo (un almacén corrupto ejecutaría otro código). Que no coincidan es un fallo
    /// del sistema, no del invitado.
    async fn module_for(
        self: &Arc<Self>,
        claimed: &ModuleDigest,
        bytes: &ModuleBytes,
    ) -> Result<Module, EngineError> {
        let digest = &digest_of(bytes);
        if digest != claimed {
            return Err(EngineError::Internal(format!(
                "el módulo no corresponde a su digest ({claimed} ≠ {digest})"
            )));
        }
        let hit = self.cache.get(digest);
        tracing::Span::current().record("cache_hit", hit.is_some());
        if let Some(module) = hit {
            return Ok(module);
        }
        let inner = Arc::clone(self);
        let source = bytes.clone();
        let module = tokio::task::spawn_blocking(move || inner.compile_timed(&source))
            .await
            .map_err(internal)??;
        self.cache.insert(digest.clone(), module.clone());
        Ok(module)
    }

    async fn run(self: &Arc<Self>, job: Job) -> Result<ExecutionOutcome, EngineError> {
        let limits = job.authorization.limits();
        let module = self.module_for(&job.digest, &job.module).await?;
        let fs = self.prepare_fs(&job).await?;

        let stdout = CappedPipe::new(job.control.stdout().clone());
        let stderr = CappedPipe::new(job.control.stderr().clone());
        let runtime_env = match &job.script {
            Some(script) => self.runtime(&script.runtime)?.env.clone(),
            None => Vec::new(),
        };
        let wasi = wasi_context(&job, &fs, &runtime_env, &stdout, &stderr)?;
        let stats = GuestStats::new(limits.fuel);
        let guest_state = GuestState {
            wasi,
            limiter: MemoryLimiter::new(
                limits.memory_bytes,
                self.settings.max_table_elements,
                stats.clone(),
            ),
            disk: DiskBudget::new(
                fs.writable_dirs(),
                fs.baseline_bytes(),
                limits.disk_bytes,
                self.settings.volumes.max_entries,
            ),
            tools: job.tools.clone(),
            pending_tool_result: None,
        };

        let mut store = Store::new(&self.engine, guest_state);
        store.limiter(|state| &mut state.limiter);
        store.set_fuel(limits.fuel).map_err(internal)?;

        // El tiempo real empieza a contar después de compilar: se limita al invitado, no al host.
        let started = Instant::now();
        let deadline = started + limits.wall_time;
        let tick_stats = stats.clone();
        let control = job.control.clone();
        store.epoch_deadline_callback(move |state| {
            if let Ok(fuel) = state.as_context().get_fuel() {
                tick_stats.record_fuel_left(fuel);
            }
            // Cede al runtime en cada tick (un invitado de CPU no acapara el hilo) y corta al
            // llegar al límite o al cancelarse (ADR 0013).
            Ok(if Instant::now() >= deadline || control.is_cancelled() {
                UpdateDeadline::Interrupt
            } else {
                UpdateDeadline::Yield(1)
            })
        });
        store.set_epoch_deadline(1);

        let guest = async {
            let termination = self.run_guest(&mut store, &module, &stats).await;
            if let Ok(fuel) = store.get_fuel() {
                stats.record_fuel_left(fuel);
            }
            termination
        };
        let disk = watch_disk(
            fs.writable_dirs(),
            fs.baseline_bytes(),
            limits.disk_bytes,
            self.settings.volumes.clone(),
        );
        // Lo primero que ocurra. Soltar el futuro del invitado lo cancela en su siguiente cesión.
        let termination = tokio::select! {
            result = guest => result?,
            // Respaldo para esperas dentro del host (p. ej. `poll_oneoff`), donde las épocas no actúan.
            () = tokio::time::sleep_until(deadline.into()) => Termination::LimitExceeded { kind: LimitKind::WallTime },
            () = disk => Termination::LimitExceeded { kind: LimitKind::Disk },
            // Igual para la cancelación: también corta esperas del host (herramientas, `sleep`).
            () = cancelled(&job.control) => Termination::Cancelled,
        };
        // La interrupción por época no dice por qué se interrumpió: si se pidió cancelar, fue eso.
        let termination = match termination {
            Termination::LimitExceeded {
                kind: LimitKind::WallTime,
            } if job.control.is_cancelled() => Termination::Cancelled,
            other => other,
        };
        let wall_time = started.elapsed();
        drop(store);
        tracing::Span::current().record("termination", tracing::field::display(&termination));

        let (termination, artifacts) = self.finish_fs(fs, termination, job.files, limits).await?;
        Ok(ExecutionOutcome {
            termination,
            stdout: stdout.captured(),
            stderr: stderr.captured(),
            artifacts,
            usage: ResourceUsage {
                fuel_consumed: limits.fuel.saturating_sub(stats.fuel_left()),
                peak_memory_bytes: stats.peak_memory(),
                wall_time,
                tool_calls: job.tools.attempts(),
            },
        })
    }

    /// Resuelve volúmenes y crea el espacio de trabajo (IO bloqueante, fuera del runtime).
    async fn prepare_fs(&self, job: &Job) -> Result<PreparedFs, EngineError> {
        let settings = self.settings.volumes.clone();
        let tenant = job.tenant.clone();
        let grant = job.authorization.grant().clone();
        let files = job.files.clone();
        let script = match &job.script {
            Some(script) => Some((script.clone(), self.runtime(&script.runtime)?.clone())),
            None => None,
        };
        tokio::task::spawn_blocking(move || {
            let script = script.as_ref().map(|(script, runtime)| (script, runtime));
            PreparedFs::prepare(&settings, &tenant, &grant, &files, script)
        })
        .await
        .map_err(internal)?
    }

    /// Medición final de disco, recolección de artefactos y borrado del espacio de trabajo.
    async fn finish_fs(
        &self,
        fs: PreparedFs,
        termination: Termination,
        inputs: FileSet,
        limits: ResourceLimits,
    ) -> Result<(Termination, Artifacts), EngineError> {
        let settings = self.settings.volumes.clone();
        tokio::task::spawn_blocking(move || {
            // Un invitado rápido puede pasarse entre dos mediciones y terminar: también cuenta.
            let over_quota = termination == (Termination::Exited { code: 0 })
                && fs.has_writable()
                && fs
                    .usage(settings.max_entries)
                    .is_ok_and(|usage| exceeds(usage, fs.baseline_bytes(), limits.disk_bytes, &settings));
            let termination = if over_quota {
                Termination::LimitExceeded {
                    kind: LimitKind::Disk,
                }
            } else {
                termination
            };
            let artifacts = fs.collect_artifacts(&inputs, limits.output_bytes, settings.max_entries);
            drop(fs); // borra el espacio de trabajo
            (termination, artifacts)
        })
        .await
        .map_err(internal)
    }

    async fn run_guest(
        &self,
        store: &mut Store<GuestState>,
        module: &Module,
        stats: &GuestStats,
    ) -> Result<Termination, EngineError> {
        let instance = match self.linker.instantiate_async(&mut *store, module).await {
            Ok(instance) => instance,
            Err(error) => {
                return classify(&error, stats).ok_or_else(|| {
                    EngineError::Rejected(ModuleRejected(format!(
                        "no se pudo instanciar el módulo: {error}"
                    )))
                });
            }
        };
        let start = instance
            .get_typed_func::<(), ()>(&mut *store, ENTRYPOINT)
            .map_err(|error| {
                EngineError::Rejected(ModuleRejected(format!("`{ENTRYPOINT}` inválido: {error}")))
            })?;
        Ok(match start.call_async(&mut *store, ()).await {
            Ok(()) => Termination::Exited { code: 0 },
            Err(error) => classify(&error, stats).unwrap_or(Termination::Trapped { trap: Trap::Other }),
        })
    }
}

/// Construye el contexto WASI con **solo** lo concedido. Sin red, sin archivos, sin heredar
/// nada del proceso host.
fn wasi_context(
    job: &Job,
    fs: &PreparedFs,
    runtime_env: &[(String, String)],
    stdout: &CappedPipe,
    stderr: &CappedPipe,
) -> Result<WasiP1Ctx, EngineError> {
    let grant = job.authorization.grant();
    let mut builder = WasiCtxBuilder::new();
    builder
        .args(&job.args)
        .stdin(MemoryInputPipe::new(job.stdin.clone()))
        .stdout(stdout.clone())
        .stderr(stderr.clone());
    // Las variables del runtime (p. ej. PYTHONHOME) prevalecen: el agente no puede redirigir
    // al intérprete a otra biblioteca.
    for (name, value) in grant.env() {
        if !runtime_env.iter().any(|(reserved, _)| reserved == name.as_str()) {
            builder.env(name.as_str(), value.as_str());
        }
    }
    for (name, value) in runtime_env {
        builder.env(name, value);
    }
    if !grant.wall_clock() {
        let clock = VirtualClock::default();
        builder.wall_clock(clock.clone()).monotonic_clock(clock);
    }
    if !grant.random() {
        builder
            .secure_random(StdRng::seed_from_u64(DETERMINISTIC_SEED))
            .insecure_random(StdRng::seed_from_u64(DETERMINISTIC_SEED.rotate_left(1)))
            .insecure_random_seed(u128::from(DETERMINISTIC_SEED));
    }
    for preopen in &fs.preopens {
        builder
            .preopened_dir(&preopen.host, &preopen.guest, preopen.perms)
            .map_err(internal)?;
    }
    Ok(builder.build_p1())
}

/// Cada cuánto se mira la señal de cancelación fuera del invitado (dentro, la mira cada tick).
const CANCEL_POLL: Duration = Duration::from_millis(25);

/// Termina cuando se pide cancelar la ejecución.
async fn cancelled(control: &RunControl) {
    while !control.is_cancelled() {
        tokio::time::sleep(CANCEL_POLL).await;
    }
}

/// Termina solo si lo escribible crece más de `limit` bytes (o pasa de `max_entries` entradas).
async fn watch_disk(writable: Vec<PathBuf>, baseline: u64, limit: u64, settings: VolumeSettings) {
    if writable.is_empty() {
        return std::future::pending().await;
    }
    loop {
        tokio::time::sleep(settings.disk_poll).await;
        let dirs = writable.clone();
        let max_entries = settings.max_entries;
        // Un error de lectura (p. ej. un archivo borrado a mitad del recorrido) se reintenta.
        if let Ok(Ok(usage)) = tokio::task::spawn_blocking(move || measure(&dirs, max_entries)).await
            && exceeds(usage, baseline, limit, &settings)
        {
            return;
        }
    }
}

fn exceeds(usage: DiskUsage, baseline: u64, limit: u64, settings: &VolumeSettings) -> bool {
    usage.entries > settings.max_entries || usage.bytes.saturating_sub(baseline) > limit
}

/// Configuración del pool: ranuras para `max_instances` ejecuciones de un módulo con una
/// memoria y una tabla (lo que admite la lista blanca de módulos WASI comando).
fn pooling(pool: PoolingSettings, settings: &EngineSettings) -> Result<PoolingAllocationConfig, EngineError> {
    let max_memory = usize::try_from(pool.max_memory_bytes)
        .map_err(|_| EngineError::Internal("pooling.max_memory_bytes no cabe en usize".into()))?;
    let mut config = PoolingAllocationConfig::default();
    config
        .total_core_instances(pool.max_instances)
        .total_memories(pool.max_instances)
        .total_tables(pool.max_instances)
        .total_stacks(pool.max_instances)
        .max_memories_per_module(1)
        .max_tables_per_module(1)
        .max_memory_size(max_memory)
        .table_elements(settings.max_table_elements);
    Ok(config)
}

/// Identidad de relleno para enumerar las importaciones del linker (nunca ejecuta nada).
#[allow(clippy::unwrap_used)] // literales válidos por construcción
fn probe_principal() -> Principal {
    Principal {
        tenant: TenantId::parse("probe").unwrap(),
        subject: Subject::parse("probe").unwrap(),
    }
}

#[allow(clippy::unwrap_used)]
fn probe_execution() -> ExecutionId {
    ExecutionId::parse("probe").unwrap()
}

/// Traduce un error de Wasmtime a cómo terminó el invitado. `None` = no es culpa del invitado.
fn classify(error: &wasmtime::Error, stats: &GuestStats) -> Option<Termination> {
    if let Some(exit) = error.downcast_ref::<I32Exit>() {
        return Some(Termination::Exited { code: exit.0 });
    }
    if error.downcast_ref::<DiskQuotaExceeded>().is_some() {
        return Some(Termination::LimitExceeded {
            kind: LimitKind::Disk,
        });
    }
    if stats.memory_exceeded() {
        return Some(Termination::LimitExceeded {
            kind: LimitKind::Memory,
        });
    }
    let trap = error.downcast_ref::<wasmtime::Trap>()?;
    Some(match trap {
        wasmtime::Trap::OutOfFuel => Termination::LimitExceeded {
            kind: LimitKind::Fuel,
        },
        wasmtime::Trap::Interrupt => Termination::LimitExceeded {
            kind: LimitKind::WallTime,
        },
        other => Termination::Trapped {
            trap: map_trap(*other),
        },
    })
}

fn map_trap(trap: wasmtime::Trap) -> Trap {
    match trap {
        wasmtime::Trap::UnreachableCodeReached => Trap::Unreachable,
        wasmtime::Trap::MemoryOutOfBounds | wasmtime::Trap::HeapMisaligned => Trap::MemoryOutOfBounds,
        wasmtime::Trap::StackOverflow => Trap::StackOverflow,
        wasmtime::Trap::IntegerDivisionByZero => Trap::IntegerDivisionByZero,
        wasmtime::Trap::IntegerOverflow | wasmtime::Trap::BadConversionToInteger => Trap::IntegerOverflow,
        wasmtime::Trap::BadSignature | wasmtime::Trap::IndirectCallToNull => Trap::IndirectCallMismatch,
        _ => Trap::Other,
    }
}

fn internal(error: impl fmt::Display) -> EngineError {
    EngineError::Internal(error.to_string())
}
