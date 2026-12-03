//! Ejecuta un módulo (`.wasm` o `.wat`) en el sandbox desde la línea de comandos.
//!
//! La política se arma con **exactamente** lo que pidan las banderas (deny-by-default) y pasa
//! por `SandboxPolicy::authorize`, igual que en el servidor. El tenant es `local`.
//!
//! ```text
//! cargo run -p sandbox-infrastructure --example run -- <módulo> [opciones] [-- args del invitado]
//!   límites      --fuel N  --memory-mib N  --wall-ms N  --output N  --disk-kib N
//!   entrada      --stdin TEXTO  --env K=V (repetible)
//!   capacidades  --clock  --random
//!   archivos     --workspace /ruta            espacio de trabajo efímero en el invitado
//!                --file RUTA_REL=ARCHIVO_LOCAL archivo de entrada (repetible, exige --workspace)
//!                --volume NOMBRE:/ruta:ro|rw   monta un volumen (repetible)
//!                --volume-root NOMBRE=DIR      raíz del volumen en el host (config del operador)
//!                --artifacts DIR               guarda ahí los artefactos devueltos
//! ```
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use sandbox_application::control::RunControl;
use sandbox_application::ports::{Job, WasmEngine};
use sandbox_application::tools::ToolSession;
use sandbox_domain::{
    ABSOLUTE_MAX, Access, CapabilityRequest, EnvName, EnvValue, ExecutionId, ExecutionRequest, FileSet,
    GuestPath, LimitKind, LimitPolicy, LimitRequest, ModuleDigest, Mount, Principal, Program, RelativePath,
    ResourceLimits, SandboxPolicy, Subject, TenantId, Termination, VolumeName,
};
use sandbox_infrastructure::{EngineSettings, VolumeSettings, WasmtimeEngine};

struct Cli {
    path: String,
    request: ExecutionRequest,
    volumes: VolumeSettings,
    artifacts_dir: Option<PathBuf>,
}

fn text<E: std::fmt::Display>(error: E) -> String {
    error.to_string()
}

fn take(argv: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    argv.next().ok_or(format!("{flag} necesita un valor"))
}

fn parse(mut argv: impl Iterator<Item = String>) -> Result<Cli, String> {
    let path = argv.next().ok_or("falta la ruta del módulo")?;
    let mut cli = Cli {
        request: ExecutionRequest {
            principal: Principal {
                tenant: TenantId::parse("local").map_err(text)?,
                subject: Subject::parse("cli").map_err(text)?,
            },
            // Se reemplaza por el digest real al leer el módulo (el motor lo verifica).
            correlation: None,
            program: Program::Module(ModuleDigest::parse(&"0".repeat(64)).map_err(text)?),
            args: vec![path.rsplit('/').next().unwrap_or(&path).to_owned()],
            stdin: Vec::new(),
            files: FileSet::new(),
            capabilities: CapabilityRequest::default(),
            limits: LimitRequest::default(),
        },
        path,
        volumes: VolumeSettings::default(),
        artifacts_dir: None,
    };
    let request = &mut cli.request;
    let number = |raw: String, flag: &str| {
        raw.parse::<u64>()
            .map_err(|_| format!("{flag} necesita un número"))
    };
    while let Some(flag) = argv.next() {
        match flag.as_str() {
            "--fuel" => request.limits.fuel = Some(number(take(&mut argv, &flag)?, &flag)?),
            "--memory-mib" => {
                request.limits.memory_bytes = Some(number(take(&mut argv, &flag)?, &flag)? << 20);
            }
            "--wall-ms" => {
                request.limits.wall_time =
                    Some(Duration::from_millis(number(take(&mut argv, &flag)?, &flag)?));
            }
            "--output" => request.limits.output_bytes = Some(number(take(&mut argv, &flag)?, &flag)?),
            "--disk-kib" => request.limits.disk_bytes = Some(number(take(&mut argv, &flag)?, &flag)? << 10),
            "--stdin" => request.stdin = take(&mut argv, &flag)?.into_bytes(),
            "--clock" => request.capabilities.wall_clock = true,
            "--random" => request.capabilities.random = true,
            "--env" => {
                let pair = take(&mut argv, &flag)?;
                let (key, raw) = pair.split_once('=').ok_or("--env necesita K=V")?;
                let name = EnvName::parse(key).map_err(text)?;
                let env_value = EnvValue::parse(&name, raw).map_err(text)?;
                request.capabilities.env.insert(name, env_value);
            }
            "--workspace" => {
                request.capabilities.workspace =
                    Some(GuestPath::parse(&take(&mut argv, &flag)?).map_err(text)?);
            }
            "--file" => {
                let pair = take(&mut argv, &flag)?;
                let (relative, local) = pair.split_once('=').ok_or("--file necesita RUTA_REL=ARCHIVO")?;
                let contents = std::fs::read(local).map_err(|e| format!("no pude leer {local}: {e}"))?;
                request
                    .files
                    .insert(RelativePath::parse(relative).map_err(text)?, contents);
            }
            "--volume" => {
                let spec = take(&mut argv, &flag)?;
                let mut parts = spec.split(':');
                let (Some(name), Some(guest), access) = (parts.next(), parts.next(), parts.next()) else {
                    return Err("--volume necesita NOMBRE:/ruta[:ro|rw]".into());
                };
                let access = match access.unwrap_or("ro") {
                    "ro" => Access::ReadOnly,
                    "rw" => Access::ReadWrite,
                    other => return Err(format!("acceso desconocido: {other}")),
                };
                request.capabilities.mounts.push(Mount {
                    volume: VolumeName::parse(name).map_err(text)?,
                    guest: GuestPath::parse(guest).map_err(text)?,
                    access,
                });
            }
            "--volume-root" => {
                let pair = take(&mut argv, &flag)?;
                let (name, dir) = pair.split_once('=').ok_or("--volume-root necesita NOMBRE=DIR")?;
                cli.volumes
                    .roots
                    .insert(VolumeName::parse(name).map_err(text)?, PathBuf::from(dir));
            }
            "--artifacts" => cli.artifacts_dir = Some(PathBuf::from(take(&mut argv, &flag)?)),
            "--" => request.args.extend(argv.by_ref()),
            other => return Err(format!("opción desconocida: {other}")),
        }
    }
    Ok(cli)
}

/// Política que concede justo lo pedido: muestra el camino completo de autorización.
fn policy_for(request: &ExecutionRequest) -> Result<SandboxPolicy, String> {
    let defaults = ResourceLimits {
        memory_bytes: 64 << 20,
        fuel: 1_000_000_000,
        wall_time: Duration::from_secs(2),
        output_bytes: 64 * 1024,
        disk_bytes: 64 << 20,
        tool_calls: 8,
    };
    let mut policy = SandboxPolicy::deny_all(LimitPolicy::new(defaults, ABSOLUTE_MAX).map_err(text)?);
    for name in request.capabilities.env.keys() {
        policy = policy.allow_env(name.clone());
    }
    for mount in &request.capabilities.mounts {
        policy = policy.allow_volume(mount.volume.clone(), mount.access);
    }
    if request.capabilities.workspace.is_some() {
        policy = policy.allow_workspace();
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
        Arc::from(wat::parse_bytes(&bytes).map_err(text)?.into_owned())
    } else {
        Arc::from(bytes)
    };

    let engine = WasmtimeEngine::new(EngineSettings {
        volumes: cli.volumes,
        ..EngineSettings::default()
    })
    .map_err(text)?;
    engine.validate(&module).map_err(text)?;

    let authorization = policy_for(&cli.request)?
        .authorize(&cli.request)
        .map_err(|violations| {
            violations
                .iter()
                .map(|v| {
                    format!(
                        "
  - {v}"
                    )
                })
                .collect::<Vec<_>>()
                .concat()
        })?;
    let limits = authorization.limits();
    eprintln!(
        "▶ límites: memoria {} MiB · combustible {} · tiempo {:?} · salida {} B · disco {} KiB",
        limits.memory_bytes >> 20,
        limits.fuel,
        limits.wall_time,
        limits.output_bytes,
        limits.disk_bytes >> 10
    );

    let request = cli.request;
    let execution_id = ExecutionId::parse("cli").map_err(text)?;
    // Sin gateway: aquí toda llamada a herramientas es `denied` (el servidor sí las conecta).
    let tools = ToolSession::offline(request.principal.clone(), execution_id.clone());
    let job = Job {
        control: RunControl::new(authorization.limits().output_bytes),
        execution_id,
        tenant: request.principal.tenant,
        digest: sandbox_infrastructure::digest_of(&module),
        module,
        args: request.args,
        stdin: request.stdin,
        files: request.files,
        authorization,
        script: None,
        tools,
    };
    let outcome = engine.execute(job).await.map_err(text)?;

    print!("{}", outcome.stdout.lossy());
    eprint!("{}", outcome.stderr.lossy());
    if outcome.stdout.truncated || outcome.stderr.truncated {
        eprintln!("… (salida truncada)");
    }
    for (path, contents) in outcome.artifacts.files.iter() {
        eprintln!("📄 artefacto {path} ({} bytes)", contents.len());
        if let Some(dir) = &cli.artifacts_dir {
            let target = path
                .segments()
                .fold(dir.clone(), |acc, segment| acc.join(segment));
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(text)?;
            }
            std::fs::write(&target, contents).map_err(text)?;
        }
    }
    if outcome.artifacts.truncated {
        eprintln!("… (artefactos omitidos por el límite de salida)");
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
