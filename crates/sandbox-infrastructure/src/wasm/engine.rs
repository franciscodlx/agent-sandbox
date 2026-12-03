//! `WasmEngine` sobre Wasmtime: un `Store` nuevo por ejecución, WASI preview 1 con solo las
//! capacidades concedidas, y los cuatro límites del ADR 0004.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use rand::SeedableRng;
use rand::rngs::StdRng;
use sandbox_application::ports::{EngineError, Job, ModuleRejected, WasmEngine};
use sandbox_domain::{ExecutionOutcome, Grant, LimitKind, ResourceUsage, Termination, Trap};
use wasmtime::{AsContext, Config, Engine, ExternType, Linker, Module, Store, UpdateDeadline};
use wasmtime_wasi::p1::WasiP1Ctx;
use wasmtime_wasi::p2::pipe::MemoryInputPipe;
use wasmtime_wasi::{I32Exit, WasiCtxBuilder};

use super::clock::VirtualClock;
use super::limiter::{GuestStats, MemoryLimiter};
use super::output::CappedPipe;
use super::ticker::EpochTicker;

/// Función de entrada de un módulo WASI "comando".
const ENTRYPOINT: &str = "_start";
/// Semilla de la aleatoriedad determinista (sin la capacidad `random`).
const DETERMINISTIC_SEED: u64 = 0x5EED_5A2D_B0C5;

/// Ajustes del motor (no de cada ejecución: esos vienen de la política).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineSettings {
    /// Cada cuánto avanza la época: granularidad del límite de tiempo real y del cede al runtime.
    pub epoch_tick: Duration,
    /// Pila máxima del invitado; al excederla hay trap `StackOverflow`, no un fallo del host.
    pub max_wasm_stack: usize,
    /// Elementos máximos por tabla (punteros a función).
    pub max_table_elements: usize,
}

impl Default for EngineSettings {
    fn default() -> Self {
        Self {
            epoch_tick: Duration::from_millis(10),
            max_wasm_stack: 512 * 1024,
            max_table_elements: 10_000,
        }
    }
}

/// Estado de cada `Store`: el contexto WASI del invitado y su limitador.
struct GuestState {
    wasi: WasiP1Ctx,
    limiter: MemoryLimiter,
}

/// Motor Wasmtime. Barato de clonar; comparte el compilador y el hilo de épocas.
#[derive(Clone)]
pub struct WasmtimeEngine {
    inner: Arc<Inner>,
}

struct Inner {
    engine: Engine,
    linker: Linker<GuestState>,
    /// `(módulo, nombre)` de cada función que el sandbox ofrece al invitado.
    supported_imports: BTreeSet<(String, String)>,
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
        let engine = Engine::new(&config).map_err(internal)?;

        let mut linker = Linker::new(&engine);
        wasmtime_wasi::p1::add_to_linker_async(&mut linker, |state: &mut GuestState| &mut state.wasi)
            .map_err(internal)?;
        let supported_imports = {
            let mut probe = Store::new(
                &engine,
                GuestState::new(WasiCtxBuilder::new().build_p1(), 0, 0, 0),
            );
            linker
                .iter(&mut probe)
                .map(|(module, name, _)| (module.to_owned(), name.to_owned()))
                .collect()
        };

        let ticker = EpochTicker::start(engine.clone(), settings.epoch_tick).map_err(internal)?;
        Ok(Self {
            inner: Arc::new(Inner {
                engine,
                linker,
                supported_imports,
                settings,
                _ticker: ticker,
            }),
        })
    }
}

#[async_trait]
impl WasmEngine for WasmtimeEngine {
    fn validate(&self, bytes: &[u8]) -> Result<(), ModuleRejected> {
        self.inner.compile(bytes).map(drop).map_err(|error| match error {
            EngineError::Rejected(rejected) => rejected,
            other => ModuleRejected(other.to_string()),
        })
    }

    async fn execute(&self, job: Job) -> Result<ExecutionOutcome, EngineError> {
        self.inner.run(job).await
    }
}

impl GuestState {
    fn new(wasi: WasiP1Ctx, memory_bytes: u64, table_elements: usize, fuel: u64) -> Self {
        Self {
            wasi,
            limiter: MemoryLimiter::new(memory_bytes, table_elements, GuestStats::new(fuel)),
        }
    }
}

impl Inner {
    /// Compila y verifica la forma: solo importaciones ofrecidas y `_start` exportado.
    fn compile(&self, bytes: &[u8]) -> Result<Module, EngineError> {
        let module = Module::new(&self.engine, bytes).map_err(|error| {
            EngineError::Rejected(ModuleRejected(format!("binario WebAssembly inválido: {error}")))
        })?;
        for import in module.imports() {
            let key = (import.module().to_owned(), import.name().to_owned());
            if !self.supported_imports.contains(&key) {
                return Err(EngineError::UnsupportedImport(format!("{}::{}", key.0, key.1)));
            }
        }
        match module.get_export(ENTRYPOINT) {
            Some(ExternType::Func(_)) => Ok(module),
            _ => Err(EngineError::Rejected(ModuleRejected(format!(
                "falta la función exportada `{ENTRYPOINT}` (se espera un módulo WASI comando)"
            )))),
        }
    }

    async fn run(&self, job: Job) -> Result<ExecutionOutcome, EngineError> {
        let limits = job.authorization.limits();
        ensure_deliverable(job.authorization.grant())?;
        let module = self.compile(&job.module)?;

        let stdout = CappedPipe::new(limits.output_bytes);
        let stderr = CappedPipe::new(limits.output_bytes);
        let wasi = wasi_context(&job, &stdout, &stderr);
        let stats = GuestStats::new(limits.fuel);
        let guest_state = GuestState {
            wasi,
            limiter: MemoryLimiter::new(
                limits.memory_bytes,
                self.settings.max_table_elements,
                stats.clone(),
            ),
        };

        let mut store = Store::new(&self.engine, guest_state);
        store.limiter(|state| &mut state.limiter);
        store.set_fuel(limits.fuel).map_err(internal)?;

        // El tiempo real empieza a contar después de compilar: se limita al invitado, no al host.
        let started = Instant::now();
        let deadline = started + limits.wall_time;
        let tick_stats = stats.clone();
        store.epoch_deadline_callback(move |state| {
            if let Ok(fuel) = state.as_context().get_fuel() {
                tick_stats.record_fuel_left(fuel);
            }
            // Cede al runtime en cada tick (un invitado de CPU no acapara el hilo) y corta al llegar al límite.
            Ok(if Instant::now() >= deadline {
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
        // Respaldo para esperas dentro del host (p. ej. `poll_oneoff`), donde las épocas no actúan.
        let termination = match tokio::time::timeout_at(deadline.into(), guest).await {
            Ok(result) => result?,
            Err(_elapsed) => Termination::LimitExceeded {
                kind: LimitKind::WallTime,
            },
        };

        Ok(ExecutionOutcome {
            termination,
            stdout: stdout.take(),
            stderr: stderr.take(),
            usage: ResourceUsage {
                fuel_consumed: limits.fuel.saturating_sub(stats.fuel_left()),
                peak_memory_bytes: stats.peak_memory(),
                wall_time: started.elapsed(),
            },
        })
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
fn wasi_context(job: &Job, stdout: &CappedPipe, stderr: &CappedPipe) -> WasiP1Ctx {
    let grant = job.authorization.grant();
    let mut builder = WasiCtxBuilder::new();
    builder
        .args(&job.args)
        .stdin(MemoryInputPipe::new(job.stdin.clone()))
        .stdout(stdout.clone())
        .stderr(stderr.clone());
    for (name, value) in grant.env() {
        builder.env(name.as_str(), value.as_str());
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
    builder.build_p1()
}

/// Capacidades que este motor aún no entrega: volúmenes (iteración 3) y herramientas (iteración 6).
fn ensure_deliverable(grant: &Grant) -> Result<(), EngineError> {
    if let Some(mount) = grant.mounts().first() {
        return Err(EngineError::CapabilityUnavailable(format!(
            "volumen '{}'",
            mount.volume
        )));
    }
    if let Some(tool) = grant.tools().first() {
        return Err(EngineError::CapabilityUnavailable(format!(
            "herramienta '{tool}'"
        )));
    }
    Ok(())
}

/// Traduce un error de Wasmtime a cómo terminó el invitado. `None` = no es culpa del invitado.
fn classify(error: &wasmtime::Error, stats: &GuestStats) -> Option<Termination> {
    if let Some(exit) = error.downcast_ref::<I32Exit>() {
        return Some(Termination::Exited { code: exit.0 });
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
