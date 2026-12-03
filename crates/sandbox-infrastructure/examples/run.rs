//! Ejecuta un módulo (`.wasm` o `.wat`) en el sandbox desde la línea de comandos.
//!
//! La política se arma con **exactamente** lo que pidan las banderas (deny-by-default) y pasa
//! por `SandboxPolicy::authorize`, igual que en el servidor.
//!
//! ```text
//! cargo run -p sandbox-infrastructure --example run -- <módulo> [opciones] [-- args del invitado]
//!   --fuel N          combustible (por defecto 1e9)
//!   --memory-mib N    memoria (por defecto 64)
//!   --wall-ms N       tiempo real (por defecto 2000)
//!   --output N        bytes de salida por flujo (por defecto 65536)
//!   --env K=V         variable de entorno concedida (repetible)
//!   --stdin TEXTO     entrada estándar
//!   --clock           conceder reloj real
//!   --random          conceder aleatoriedad real
//! ```
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use sandbox_application::ports::{Job, WasmEngine};
use sandbox_domain::{
    ABSOLUTE_MAX, CapabilityRequest, EnvName, EnvValue, ExecutionId, ExecutionRequest, LimitKind,
    LimitPolicy, LimitRequest, ModuleDigest, Principal, ResourceLimits, SandboxPolicy, Subject, TenantId,
    Termination,
};
use sandbox_infrastructure::{EngineSettings, WasmtimeEngine};

struct Cli {
    path: String,
    request: ExecutionRequest,
}

fn parse(mut argv: impl Iterator<Item = String>) -> Result<Cli, String> {
    let path = argv.next().ok_or("falta la ruta del módulo")?;
    let mut request = ExecutionRequest {
        principal: Principal {
            tenant: TenantId::parse("local").map_err(|e| e.to_string())?,
            subject: Subject::parse("cli").map_err(|e| e.to_string())?,
        },
        // El digest real lo calcula el almacén (iteración 4); aquí no se usa.
        module: ModuleDigest::parse(&"0".repeat(64)).map_err(|e| e.to_string())?,
        args: vec![path.rsplit('/').next().unwrap_or(&path).to_owned()],
        stdin: Vec::new(),
        capabilities: CapabilityRequest::default(),
        limits: LimitRequest::default(),
    };
    let number = |value: Option<String>, flag: &str| -> Result<u64, String> {
        value
            .and_then(|v| v.parse().ok())
            .ok_or(format!("{flag} necesita un número"))
    };
    while let Some(flag) = argv.next() {
        match flag.as_str() {
            "--fuel" => request.limits.fuel = Some(number(argv.next(), "--fuel")?),
            "--memory-mib" => request.limits.memory_bytes = Some(number(argv.next(), "--memory-mib")? << 20),
            "--wall-ms" => {
                request.limits.wall_time = Some(Duration::from_millis(number(argv.next(), "--wall-ms")?));
            }
            "--output" => request.limits.output_bytes = Some(number(argv.next(), "--output")?),
            "--stdin" => request.stdin = argv.next().ok_or("--stdin necesita texto")?.into_bytes(),
            "--clock" => request.capabilities.wall_clock = true,
            "--random" => request.capabilities.random = true,
            "--env" => {
                let pair = argv.next().ok_or("--env necesita K=V")?;
                let (key, value) = pair.split_once('=').ok_or("--env necesita K=V")?;
                let name = EnvName::parse(key).map_err(|e| e.to_string())?;
                let value = EnvValue::parse(&name, value).map_err(|e| e.to_string())?;
                request.capabilities.env.insert(name, value);
            }
            "--" => request.args.extend(argv.by_ref()),
            other => return Err(format!("opción desconocida: {other}")),
        }
    }
    Ok(Cli { path, request })
}

/// Política que concede justo lo pedido: muestra el camino completo de autorización.
fn policy_for(request: &ExecutionRequest) -> Result<SandboxPolicy, String> {
    let defaults = ResourceLimits {
        memory_bytes: 64 << 20,
        fuel: 1_000_000_000,
        wall_time: Duration::from_secs(2),
        output_bytes: 64 * 1024,
    };
    let limits = LimitPolicy::new(defaults, ABSOLUTE_MAX).map_err(|e| e.to_string())?;
    let mut policy = SandboxPolicy::deny_all(limits);
    for name in request.capabilities.env.keys() {
        policy = policy.allow_env(name.clone());
    }
    if request.capabilities.wall_clock {
        policy = policy.allow_wall_clock();
    }
    if request.capabilities.random {
        policy = policy.allow_random();
    }
    Ok(policy)
}

async fn run(cli: Cli) -> Result<Termination, String> {
    let bytes = std::fs::read(&cli.path).map_err(|e| format!("no pude leer {}: {e}", cli.path))?;
    let is_text = std::path::Path::new(&cli.path)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("wat"));
    let module: Arc<[u8]> = if is_text {
        Arc::from(wat::parse_bytes(&bytes).map_err(|e| e.to_string())?.into_owned())
    } else {
        Arc::from(bytes)
    };

    let engine = WasmtimeEngine::new(EngineSettings::default()).map_err(|e| e.to_string())?;
    engine.validate(&module).map_err(|e| e.to_string())?;

    let authorization = policy_for(&cli.request)?
        .authorize(&cli.request)
        .map_err(|violations| {
            violations
                .iter()
                .map(|v| format!("  - {v}"))
                .collect::<Vec<_>>()
                .join("\n")
        })?;
    let limits = authorization.limits();
    eprintln!(
        "▶ límites: memoria {} MiB · combustible {} · tiempo {:?} · salida {} B",
        limits.memory_bytes >> 20,
        limits.fuel,
        limits.wall_time,
        limits.output_bytes
    );

    let job = Job {
        execution_id: ExecutionId::parse("cli").map_err(|e| e.to_string())?,
        tenant: cli.request.principal.tenant.clone(),
        digest: cli.request.module.clone(),
        module,
        args: cli.request.args.clone(),
        stdin: cli.request.stdin.clone(),
        authorization,
    };
    let outcome = engine.execute(job).await.map_err(|e| e.to_string())?;

    print!("{}", outcome.stdout.lossy());
    eprint!("{}", outcome.stderr.lossy());
    if outcome.stdout.truncated || outcome.stderr.truncated {
        eprintln!("… (salida truncada)");
    }
    // Al cortar por tiempo real el combustible es solo una cota inferior (ADR 0005).
    let lower_bound = if outcome.termination
        == (Termination::LimitExceeded {
            kind: LimitKind::WallTime,
        }) {
        " (cota inferior)"
    } else {
        ""
    };
    eprintln!(
        "■ {} · combustible usado {}{lower_bound} · memoria pico {} KiB · tiempo {:?}",
        outcome.termination,
        outcome.usage.fuel_consumed,
        outcome.usage.peak_memory_bytes >> 10,
        outcome.usage.wall_time
    );
    Ok(outcome.termination)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let result = match parse(std::env::args().skip(1)) {
        Ok(cli) => run(cli).await,
        Err(error) => Err(error),
    };
    match result {
        Ok(Termination::Exited { code }) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Ok(_) => ExitCode::from(124),
        Err(error) => {
            eprintln!("✗ {error}");
            ExitCode::from(2)
        }
    }
}
