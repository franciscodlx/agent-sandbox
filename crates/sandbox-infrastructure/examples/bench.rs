//! Mide la latencia de ejecución con y sin las optimizaciones del ADR 0010.
//!
//! ```text
//! cargo run --release -p sandbox-infrastructure --example bench -- <módulo.wasm> [--runs N] [--concurrency C] [-- args]
//! ```
//!
//! Tres configuraciones del motor, el mismo módulo y la misma carga:
//!
//! 1. `sin caché`: compila en cada ejecución (como hasta la iteración 6).
//! 2. `caché`: compila una vez; las siguientes reutilizan el código.
//! 3. `caché + pool`: además, las instancias salen de ranuras preasignadas.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sandbox_application::control::RunControl;
use sandbox_application::ports::{Job, WasmEngine};
use sandbox_application::tools::ToolSession;
use sandbox_domain::{
    CapabilityRequest, ExecutionId, ExecutionRequest, FileSet, LimitPolicy, LimitRequest, Principal, Program,
    ResourceLimits, SandboxPolicy, Subject, TenantId,
};
use sandbox_infrastructure::{EngineSettings, PoolingSettings, WasmtimeEngine, digest_of};

const MIB: u64 = 1 << 20;

struct Options {
    module: Arc<[u8]>,
    runs: usize,
    concurrency: usize,
    args: Vec<String>,
}

fn parse() -> Result<Options, String> {
    let mut argv = std::env::args().skip(1);
    let path = argv
        .next()
        .ok_or("uso: bench <módulo.wasm> [--runs N] [--concurrency C] [-- args]")?;
    let module = std::fs::read(&path).map_err(|e| format!("{path}: {e}"))?;
    let mut options = Options {
        module: Arc::from(module),
        runs: 200,
        concurrency: 4,
        args: vec!["bench".into()],
    };
    while let Some(flag) = argv.next() {
        let mut number = |name: &str| -> Result<usize, String> {
            argv.next()
                .and_then(|v| v.parse().ok())
                .ok_or(format!("{name} necesita un número"))
        };
        match flag.as_str() {
            "--runs" => options.runs = number("--runs")?.max(1),
            "--concurrency" => options.concurrency = number("--concurrency")?.max(1),
            "--" => options.args.extend(argv.by_ref()),
            other => return Err(format!("opción desconocida: {other}")),
        }
    }
    Ok(options)
}

fn job(options: &Options, n: usize) -> Result<Job, String> {
    let limits = ResourceLimits {
        memory_bytes: 64 * MIB,
        fuel: 10_000_000_000,
        wall_time: Duration::from_secs(10),
        output_bytes: 64 * 1024,
        disk_bytes: MIB,
        tool_calls: 1,
    };
    let policy = SandboxPolicy::deny_all(LimitPolicy::new(limits, limits).map_err(|e| e.to_string())?);
    let principal = Principal {
        tenant: TenantId::parse("bench").map_err(|e| e.to_string())?,
        subject: Subject::parse("bench").map_err(|e| e.to_string())?,
    };
    let digest = digest_of(&options.module);
    let request = ExecutionRequest {
        principal: principal.clone(),
        correlation: None,
        program: Program::Module(digest.clone()),
        args: options.args.clone(),
        stdin: Vec::new(),
        files: FileSet::new(),
        capabilities: CapabilityRequest::default(),
        limits: LimitRequest::default(),
    };
    let execution_id = ExecutionId::parse(&format!("bench-{n}")).map_err(|e| e.to_string())?;
    let authorization = policy.authorize(&request).map_err(|v| format!("{v:?}"))?;
    Ok(Job {
        control: RunControl::new(authorization.limits().output_bytes),
        tools: ToolSession::offline(principal.clone(), execution_id.clone()),
        execution_id,
        tenant: principal.tenant,
        digest,
        module: options.module.clone(),
        args: request.args.clone(),
        stdin: Vec::new(),
        files: FileSet::new(),
        authorization,
        script: None,
    })
}

/// Ejecuta `runs` trabajos con `concurrency` a la vez; devuelve latencias y tiempo total.
async fn measure(engine: &WasmtimeEngine, options: &Options) -> Result<(Vec<Duration>, Duration), String> {
    let started = Instant::now();
    let mut latencies = Vec::with_capacity(options.runs);
    let mut next = 0;
    while next < options.runs {
        let batch = (next..options.runs.min(next + options.concurrency))
            .map(|n| {
                let engine = engine.clone();
                let job = job(options, n);
                tokio::spawn(async move {
                    let job = job?;
                    let t = Instant::now();
                    let outcome = engine.execute(job).await.map_err(|e| e.to_string())?;
                    if !outcome.succeeded() {
                        return Err(format!("la ejecución no terminó bien: {}", outcome.termination));
                    }
                    Ok::<_, String>(t.elapsed())
                })
            })
            .collect::<Vec<_>>();
        next += batch.len();
        for handle in batch {
            latencies.push(handle.await.map_err(|e| e.to_string())??);
        }
    }
    let total = started.elapsed();
    latencies.sort();
    Ok((latencies, total))
}

fn percentile(sorted: &[Duration], p: usize) -> Duration {
    sorted[(sorted.len() * p / 100).min(sorted.len() - 1)]
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

async fn bench(options: Options) -> Result<(), String> {
    let configs = [
        (
            "sin caché",
            EngineSettings {
                module_cache_entries: 0,
                ..EngineSettings::default()
            },
        ),
        ("caché", EngineSettings::default()),
        (
            "caché + pool",
            EngineSettings {
                pooling: Some(PoolingSettings {
                    max_instances: u32::try_from(options.concurrency).unwrap_or(u32::MAX),
                    max_memory_bytes: 64 * MIB,
                }),
                ..EngineSettings::default()
            },
        ),
    ];
    println!(
        "módulo de {} KiB · {} ejecuciones · {} a la vez\n",
        options.module.len() / 1024,
        options.runs,
        options.concurrency
    );
    println!(
        "{:<14} {:>10} {:>10} {:>10} {:>12}",
        "motor", "p50 ms", "p95 ms", "p99 ms", "ejec./s"
    );
    for (name, settings) in configs {
        let engine = WasmtimeEngine::new(settings).map_err(|e| e.to_string())?;
        let (latencies, total) = measure(&engine, &options).await?;
        #[allow(clippy::cast_precision_loss)]
        let throughput = options.runs as f64 / total.as_secs_f64();
        println!(
            "{name:<14} {:>10.2} {:>10.2} {:>10.2} {:>12.0}",
            ms(percentile(&latencies, 50)),
            ms(percentile(&latencies, 95)),
            ms(percentile(&latencies, 99)),
            throughput
        );
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match parse() {
        Ok(options) => match bench(options).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("✗ {error}");
                ExitCode::FAILURE
            }
        },
        Err(error) => {
            eprintln!("✗ {error}");
            ExitCode::from(2)
        }
    }
}
