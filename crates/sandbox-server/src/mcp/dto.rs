//! Contrato de las herramientas MCP: lo que el agente envía y recibe.
//!
//! Los DTOs son deliberadamente distintos de los tipos del dominio: unidades amigables
//! (MiB, ms), contenido como texto o base64, y errores de validación acumulados. La traducción
//! valida todo con los constructores del dominio (`*::parse`).

use std::collections::BTreeMap;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use sandbox_application::{ExecutionReport, PolicyView};
use sandbox_domain::{
    Access, CapabilityRequest, CapturedOutput, EnvName, EnvValue, ExecutionOutcome, ExecutionRequest,
    FileSet, GuestPath, LimitKind, LimitRequest, ModuleDigest, Mount, Principal, Program, RelativePath,
    ResourceLimits, RuntimeName, SandboxPolicy, Script, SourceCode, Termination, ToolName, VolumeName,
};
use schemars::JsonSchema;

use super::identity::Caller;
use serde::{Deserialize, Serialize};

// ---------- Entrada ----------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Encoding {
    /// Texto UTF-8 tal cual.
    #[default]
    Utf8,
    /// Bytes arbitrarios en base64 estándar.
    Base64,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UploadInput {
    /// Binario WebAssembly (módulo WASI preview 1 con `_start`) en base64.
    pub wasm_base64: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunInput {
    /// Digest devuelto por `upload_module` (`sha256:…`). Exactamente uno de `module` o `script`.
    #[serde(default)]
    pub module: Option<String>,
    /// Código fuente para un runtime de lenguaje (ver `runtimes` en `describe_policy`).
    #[serde(default)]
    pub script: Option<ScriptInput>,
    /// Argumentos del programa (sin el nombre: el sandbox antepone `module.wasm` o el intérprete
    /// y la ruta del script).
    #[serde(default)]
    pub args: Vec<String>,
    /// Entrada estándar.
    #[serde(default)]
    pub stdin: Option<String>,
    #[serde(default)]
    pub stdin_encoding: Encoding,
    /// Archivos iniciales del espacio de trabajo (exige `capabilities.workspace`).
    #[serde(default)]
    pub files: Vec<InputFile>,
    #[serde(default)]
    pub capabilities: CapabilitiesInput,
    /// Límites pedidos; lo omitido toma el valor por defecto de la política.
    #[serde(default)]
    pub limits: LimitsInput,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScriptInput {
    /// Runtime instalado (p. ej. `python`, `javascript`).
    pub runtime: String,
    /// Código fuente completo (UTF-8). Lee y escribe archivos en el espacio de trabajo pedido.
    pub source: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InputFile {
    /// Ruta relativa dentro del espacio de trabajo (p. ej. `src/main.py`).
    pub path: String,
    pub content: String,
    #[serde(default)]
    pub encoding: Encoding,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CapabilitiesInput {
    /// Ruta del invitado donde montar un espacio de trabajo efímero (p. ej. `/work`).
    #[serde(default)]
    pub workspace: Option<String>,
    #[serde(default)]
    pub mounts: Vec<MountInput>,
    /// Variables de entorno (solo nombres permitidos por la política).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Reloj real. Sin él, el reloj es virtual y reproducible.
    #[serde(default)]
    pub wall_clock: bool,
    /// Aleatoriedad real. Sin ella, es determinista.
    #[serde(default)]
    pub random: bool,
    /// Herramientas del MCP Gateway que el módulo podrá invocar (nombres calificados, p. ej.
    /// `finance.get_invoice`), dentro de las que permite la política. El módulo las llama con
    /// la ABI `agent_sandbox_tools`; cada llamada cuenta contra `limits.tool_calls`.
    #[serde(default)]
    pub tools: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MountInput {
    pub volume: String,
    /// Ruta absoluta en el invitado (p. ej. `/data`).
    pub path: String,
    #[serde(default)]
    pub access: AccessInput,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AccessInput {
    #[default]
    Ro,
    Rw,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LimitsInput {
    pub memory_mib: Option<u64>,
    pub fuel: Option<u64>,
    pub wall_ms: Option<u64>,
    pub output_kib: Option<u64>,
    pub disk_mib: Option<u64>,
    /// Llamadas a herramientas permitidas en la ejecución (concedidas o no, todas cuentan).
    pub tool_calls: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetRunInput {
    /// Id devuelto por `start_run`.
    pub execution_id: String,
    /// Bytes de stdout que ya leíste (`next_offset` de la respuesta anterior): solo llega lo nuevo.
    #[serde(default)]
    pub stdout_offset: usize,
    #[serde(default)]
    pub stderr_offset: usize,
    /// Espera hasta N ms (máximo 20000) a que haya salida nueva o termine. 0 = responder ya.
    #[serde(default)]
    pub wait_ms: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CancelRunInput {
    /// Id devuelto por `start_run`.
    pub execution_id: String,
}

/// Nombre que recibe el invitado como `argv[0]`.
const PROGRAM_NAME: &str = "module.wasm";

impl RunInput {
    /// Traduce y valida. Devuelve **todos** los problemas, no solo el primero.
    pub fn into_request(self, caller: Caller) -> Result<ExecutionRequest, Vec<String>> {
        let mut errors = Vec::new();
        let mut check = |result: Result<(), String>| {
            if let Err(error) = result {
                errors.push(error);
            }
        };

        let program = program(self.module, self.script);
        let stdin = match self.stdin {
            None => Ok(Vec::new()),
            Some(text) => decode(text, self.stdin_encoding).map_err(|e| format!("stdin: {e}")),
        };

        let mut files = FileSet::new();
        for file in self.files {
            let parsed = RelativePath::parse(&file.path)
                .map_err(|e| e.to_string())
                .and_then(|path| {
                    Ok((
                        path,
                        decode(file.content, file.encoding).map_err(|e| format!("{}: {e}", file.path))?,
                    ))
                });
            check(parsed.map(|(path, contents)| {
                files.insert(path, contents);
            }));
        }

        let mut capabilities = CapabilityRequest {
            wall_clock: self.capabilities.wall_clock,
            random: self.capabilities.random,
            ..CapabilityRequest::default()
        };
        if let Some(path) = &self.capabilities.workspace {
            check(
                GuestPath::parse(path)
                    .map(|p| capabilities.workspace = Some(p))
                    .map_err(|e| e.to_string()),
            );
        }
        for mount in &self.capabilities.mounts {
            let parsed = VolumeName::parse(&mount.volume)
                .and_then(|volume| Ok((volume, GuestPath::parse(&mount.path)?)))
                .map_err(|e| e.to_string());
            check(parsed.map(|(volume, guest)| {
                let access = match mount.access {
                    AccessInput::Ro => Access::ReadOnly,
                    AccessInput::Rw => Access::ReadWrite,
                };
                capabilities.mounts.push(Mount {
                    volume,
                    guest,
                    access,
                });
            }));
        }
        for name in &self.capabilities.tools {
            check(
                ToolName::parse(name)
                    .map(|tool| {
                        capabilities.tools.insert(tool);
                    })
                    .map_err(|e| e.to_string()),
            );
        }
        for (name, value) in &self.capabilities.env {
            let parsed = EnvName::parse(name).and_then(|n| Ok((n.clone(), EnvValue::parse(&n, value)?)));
            check(
                parsed
                    .map(|(n, v)| drop(capabilities.env.insert(n, v)))
                    .map_err(|e| e.to_string()),
            );
        }

        let limits = self.limits.into();
        let (program, stdin) = match (program, stdin) {
            (Ok(program), Ok(stdin)) if errors.is_empty() => (program, stdin),
            (program, stdin) => {
                errors.extend(program.err());
                errors.extend(stdin.err());
                return Err(errors);
            }
        };
        // Un módulo recibe `module.wasm` como argv[0]; un script, el intérprete (lo pone el runtime).
        let args = match program {
            Program::Module(_) => std::iter::once(PROGRAM_NAME.to_owned())
                .chain(self.args)
                .collect(),
            Program::Script(_) => self.args,
        };
        Ok(ExecutionRequest {
            principal: caller.principal,
            correlation: caller.correlation,
            program,
            args,
            stdin,
            files,
            capabilities,
            limits,
        })
    }
}

/// Exactamente uno de `module` (digest de `upload_module`) o `script`.
fn program(module: Option<String>, script: Option<ScriptInput>) -> Result<Program, String> {
    match (module, script) {
        (Some(module), None) => ModuleDigest::parse(&module)
            .map(Program::Module)
            .map_err(|e| e.to_string()),
        (None, Some(script)) => RuntimeName::parse(&script.runtime)
            .map(|runtime| {
                Program::Script(Script {
                    runtime,
                    source: SourceCode::new(script.source.into_bytes()),
                })
            })
            .map_err(|e| e.to_string()),
        (Some(_), Some(_)) => Err("pide `module` o `script`, no ambos".to_owned()),
        (None, None) => {
            Err("falta `module` (digest de upload_module) o `script` {runtime, source}".to_owned())
        }
    }
}

impl From<LimitsInput> for LimitRequest {
    fn from(input: LimitsInput) -> Self {
        LimitRequest {
            memory_bytes: input.memory_mib.map(|v| v.saturating_mul(1 << 20)),
            fuel: input.fuel,
            wall_time: input.wall_ms.map(Duration::from_millis),
            output_bytes: input.output_kib.map(|v| v.saturating_mul(1 << 10)),
            disk_bytes: input.disk_mib.map(|v| v.saturating_mul(1 << 20)),
            tool_calls: input.tool_calls,
        }
    }
}

pub fn decode(content: String, encoding: Encoding) -> Result<Vec<u8>, String> {
    match encoding {
        Encoding::Utf8 => Ok(content.into_bytes()),
        Encoding::Base64 => BASE64
            .decode(content)
            .map_err(|e| format!("base64 inválido: {e}")),
    }
}

// ---------- Salida ----------

#[derive(Debug, Serialize, JsonSchema)]
pub struct UploadOutput {
    /// Identificador para `run` (`sha256:…`).
    pub module: String,
    pub bytes: usize,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct RunOutput {
    pub execution_id: String,
    /// `true` solo si terminó con código 0.
    pub succeeded: bool,
    pub termination: TerminationOutput,
    pub stdout: StreamOutput,
    pub stderr: StreamOutput,
    pub artifacts: Vec<FileOutput>,
    /// Hubo artefactos que no cupieron en el límite de salida.
    pub artifacts_truncated: bool,
    pub usage: UsageOutput,
    pub limits: LimitsOutput,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct StartRunOutput {
    /// Para `get_run` y `cancel_run`.
    pub execution_id: String,
    /// Siempre `running`: la ejecución ya está autorizada, auditada y en marcha.
    pub state: &'static str,
    pub limits: LimitsOutput,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct GetRunOutput {
    pub execution_id: String,
    /// `running` | `finished`.
    pub state: &'static str,
    /// Mientras corre: tiempo desde el inicio.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    pub cancel_requested: bool,
    /// Mientras corre: stdout nuevo desde `stdout_offset`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout: Option<ChunkOutput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr: Option<ChunkOutput>,
    /// Al terminar: el mismo resultado que devolvería `run` (salida completa incluida).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<RunOutput>,
}

/// Trozo de un flujo de salida a partir de un desplazamiento en bytes.
#[derive(Debug, Serialize, JsonSchema)]
pub struct ChunkOutput {
    pub content: String,
    pub encoding: Encoding,
    /// Desde dónde empieza `content`.
    pub offset: usize,
    /// Pásalo como `*_offset` en el siguiente `get_run`.
    pub next_offset: usize,
    /// Se alcanzó el límite de salida: lo que siga no se captura.
    pub truncated: bool,
}

impl ChunkOutput {
    /// Lo capturado desde `offset` (acotado a lo que hay).
    pub fn since(output: &CapturedOutput, offset: usize) -> Self {
        let offset = offset.min(output.bytes.len());
        let (content, encoding) = encode(output.bytes[offset..].to_vec());
        ChunkOutput {
            content,
            encoding,
            offset,
            next_offset: output.bytes.len(),
            truncated: output.truncated,
        }
    }
}

impl GetRunOutput {
    pub fn running(
        execution_id: String,
        elapsed: Duration,
        streams: (&CapturedOutput, &CapturedOutput),
        offsets: (usize, usize),
        cancel_requested: bool,
    ) -> Self {
        GetRunOutput {
            execution_id,
            state: "running",
            elapsed_ms: Some(u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)),
            cancel_requested,
            stdout: Some(ChunkOutput::since(streams.0, offsets.0)),
            stderr: Some(ChunkOutput::since(streams.1, offsets.1)),
            result: None,
        }
    }

    pub fn finished(report: ExecutionReport) -> Self {
        GetRunOutput {
            execution_id: report.id.to_string(),
            state: "finished",
            elapsed_ms: None,
            cancel_requested: report.outcome.termination == Termination::Cancelled,
            stdout: None,
            stderr: None,
            result: Some(RunOutput::new(
                report.id.to_string(),
                report.authorization.limits(),
                report.outcome,
            )),
        }
    }
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct CancelRunOutput {
    pub execution_id: String,
    /// `requested` | `already_requested` | `already_finished`.
    pub cancel: &'static str,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct TerminationOutput {
    /// `exited` | `limit_exceeded` | `trapped` | `cancelled`.
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<i32>,
    /// `memory` | `fuel` | `wall_time` | `output` | `disk`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trap: Option<String>,
    /// Explicación legible.
    pub message: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct StreamOutput {
    pub content: String,
    pub encoding: Encoding,
    pub truncated: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct FileOutput {
    pub path: String,
    pub content: String,
    pub encoding: Encoding,
    pub bytes: usize,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct UsageOutput {
    pub fuel_consumed: u64,
    /// Si se cortó por tiempo real, el combustible es solo una cota inferior.
    pub fuel_is_lower_bound: bool,
    pub peak_memory_bytes: u64,
    /// Incluye la espera de las herramientas.
    pub wall_ms: u64,
    pub tool_calls: u64,
}

#[derive(Debug, Clone, Copy, Serialize, JsonSchema)]
pub struct LimitsOutput {
    pub memory_mib: u64,
    pub fuel: u64,
    pub wall_ms: u64,
    pub output_kib: u64,
    pub disk_mib: u64,
    pub tool_calls: u64,
}

impl From<ResourceLimits> for LimitsOutput {
    fn from(limits: ResourceLimits) -> Self {
        LimitsOutput {
            memory_mib: limits.memory_bytes >> 20,
            fuel: limits.fuel,
            wall_ms: limits.get(LimitKind::WallTime),
            output_kib: limits.output_bytes >> 10,
            disk_mib: limits.disk_bytes >> 20,
            tool_calls: limits.tool_calls,
        }
    }
}

fn limit_name(kind: LimitKind) -> &'static str {
    match kind {
        LimitKind::Memory => "memory",
        LimitKind::Fuel => "fuel",
        LimitKind::WallTime => "wall_time",
        LimitKind::Output => "output",
        LimitKind::Disk => "disk",
        LimitKind::ToolCalls => "tool_calls",
    }
}

impl From<Termination> for TerminationOutput {
    fn from(termination: Termination) -> Self {
        let message = termination.to_string();
        match termination {
            Termination::Exited { code } => TerminationOutput {
                kind: "exited",
                code: Some(code),
                limit: None,
                trap: None,
                message,
            },
            Termination::LimitExceeded { kind } => TerminationOutput {
                kind: "limit_exceeded",
                code: None,
                limit: Some(limit_name(kind)),
                trap: None,
                message,
            },
            Termination::Trapped { trap } => TerminationOutput {
                kind: "trapped",
                code: None,
                limit: None,
                trap: Some(format!("{trap:?}").to_lowercase()),
                message,
            },
            Termination::Cancelled => TerminationOutput {
                kind: "cancelled",
                code: None,
                limit: None,
                trap: None,
                message,
            },
        }
    }
}

/// Texto si es UTF-8 válido; si no, base64.
fn encode(bytes: Vec<u8>) -> (String, Encoding) {
    match String::from_utf8(bytes) {
        Ok(text) => (text, Encoding::Utf8),
        Err(error) => (BASE64.encode(error.into_bytes()), Encoding::Base64),
    }
}

impl From<CapturedOutput> for StreamOutput {
    fn from(output: CapturedOutput) -> Self {
        let (content, encoding) = encode(output.bytes);
        StreamOutput {
            content,
            encoding,
            truncated: output.truncated,
        }
    }
}

impl RunOutput {
    pub fn new(execution_id: String, limits: ResourceLimits, outcome: ExecutionOutcome) -> Self {
        let succeeded = outcome.succeeded();
        let artifacts = outcome
            .artifacts
            .files
            .iter()
            .map(|(path, contents)| {
                let (content, encoding) = encode(contents.to_vec());
                FileOutput {
                    path: path.to_string(),
                    content,
                    encoding,
                    bytes: contents.len(),
                }
            })
            .collect();
        RunOutput {
            execution_id,
            succeeded,
            termination: outcome.termination.into(),
            stdout: outcome.stdout.into(),
            stderr: outcome.stderr.into(),
            artifacts,
            artifacts_truncated: outcome.artifacts.truncated,
            usage: UsageOutput {
                fuel_consumed: outcome.usage.fuel_consumed,
                // Cortada desde fuera del invitado: el contador puede no estar sincronizado.
                fuel_is_lower_bound: matches!(
                    outcome.termination,
                    Termination::LimitExceeded {
                        kind: LimitKind::WallTime
                    } | Termination::Cancelled
                ),
                peak_memory_bytes: outcome.usage.peak_memory_bytes,
                wall_ms: u64::try_from(outcome.usage.wall_time.as_millis()).unwrap_or(u64::MAX),
                tool_calls: outcome.usage.tool_calls,
            },
            limits: limits.into(),
        }
    }
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct PolicyOutput {
    pub tenant: String,
    pub limits_default: LimitsOutput,
    pub limits_max: LimitsOutput,
    /// Volúmenes montables y su acceso máximo (`ro`/`rw`).
    pub volumes: BTreeMap<String, AccessInput>,
    pub workspace: bool,
    pub env: Vec<String>,
    pub wall_clock: bool,
    pub random: bool,
    /// Herramientas del gateway que se pueden pedir en `capabilities.tools`.
    pub tools: Vec<String>,
    /// Runtimes de lenguaje para `run` con `script` (permitidos e instalados).
    pub runtimes: Vec<RuntimeOutput>,
    pub input: InputLimitsOutput,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct RuntimeOutput {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Serialize, JsonSchema)]
#[allow(clippy::struct_field_names)] // reflejan `InputLimits`
pub struct InputLimitsOutput {
    pub max_args: usize,
    pub max_arg_bytes: usize,
    pub max_stdin_bytes: usize,
    pub max_files: usize,
    pub max_files_bytes: usize,
    pub max_source_bytes: usize,
}

impl PolicyOutput {
    pub fn new(principal: &Principal, view: &PolicyView) -> Self {
        let policy: &SandboxPolicy = &view.policy;
        let input = policy.input_limits();
        PolicyOutput {
            tenant: principal.tenant.to_string(),
            limits_default: policy.limits().defaults().into(),
            limits_max: policy.limits().ceiling().into(),
            volumes: policy
                .volumes()
                .iter()
                .map(|(name, access)| {
                    let access = if *access == Access::ReadWrite {
                        AccessInput::Rw
                    } else {
                        AccessInput::Ro
                    };
                    (name.to_string(), access)
                })
                .collect(),
            workspace: policy.workspace_allowed(),
            env: policy.env_allowed().iter().map(ToString::to_string).collect(),
            wall_clock: policy.wall_clock_allowed(),
            random: policy.random_allowed(),
            tools: policy.tools_allowed().iter().map(ToString::to_string).collect(),
            runtimes: view
                .runtimes
                .iter()
                .map(|runtime| RuntimeOutput {
                    name: runtime.name.to_string(),
                    version: runtime.version.clone(),
                })
                .collect(),
            input: InputLimitsOutput {
                max_args: input.max_args,
                max_arg_bytes: input.max_arg_bytes,
                max_stdin_bytes: input.max_stdin_bytes,
                max_files: input.max_files,
                max_files_bytes: input.max_files_bytes,
                max_source_bytes: input.max_source_bytes,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use sandbox_domain::{Subject, TenantId};

    use super::*;

    fn principal() -> Principal {
        Principal {
            tenant: TenantId::parse("acme").unwrap(),
            subject: Subject::parse("agente").unwrap(),
        }
    }

    fn input(json: serde_json::Value) -> RunInput {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn a_complete_request_is_translated_to_the_domain() {
        let request = input(serde_json::json!({
            "module": format!("sha256:{}", "a".repeat(64)),
            "args": ["--top", "3"],
            "stdin": "aG9sYQ==", "stdin_encoding": "base64",
            "files": [{ "path": "src/in.txt", "content": "uno" }],
            "capabilities": { "workspace": "/work", "mounts": [{ "volume": "datasets", "path": "/data" }],
                              "env": { "LANG": "es_MX" }, "random": true },
            "limits": { "memory_mib": 32, "wall_ms": 1500 }
        }))
        .into_request(Caller {
            principal: principal(),
            correlation: None,
        })
        .unwrap();

        assert_eq!(request.args, ["module.wasm", "--top", "3"]);
        assert_eq!(request.stdin, b"hola");
        assert_eq!(request.files.len(), 1);
        assert_eq!(
            request.capabilities.mounts[0].access,
            Access::ReadOnly,
            "por defecto ro"
        );
        assert_eq!(request.limits.memory_bytes, Some(32 << 20));
        assert_eq!(request.limits.wall_time, Some(Duration::from_millis(1500)));
    }

    #[test]
    fn every_validation_error_is_reported_at_once() {
        let errors = input(serde_json::json!({
            "module": "no-es-un-digest",
            "files": [{ "path": "../fuera", "content": "x" }],
            "capabilities": { "workspace": "relativa", "env": { "1MAL": "x" } }
        }))
        .into_request(Caller {
            principal: principal(),
            correlation: None,
        })
        .unwrap_err();
        assert_eq!(errors.len(), 4, "{errors:#?}");
    }

    #[test]
    fn unknown_fields_are_rejected_not_ignored() {
        let parsed: Result<RunInput, _> =
            serde_json::from_value(serde_json::json!({ "module": "x", "capabilities": { "network": true } }));
        assert!(
            parsed.is_err(),
            "pedir `network` debe fallar, no ignorarse en silencio"
        );
    }

    #[test]
    fn chunks_start_at_the_offset_and_tell_where_to_continue() {
        let output = CapturedOutput {
            bytes: b"uno\ndos\n".to_vec(),
            truncated: false,
        };
        let first = ChunkOutput::since(&output, 0);
        assert_eq!((first.content.as_str(), first.next_offset), ("uno\ndos\n", 8));
        let rest = ChunkOutput::since(&output, 4);
        assert_eq!((rest.content.as_str(), rest.offset), ("dos\n", 4));
        let beyond = ChunkOutput::since(&output, 99);
        assert_eq!(
            (beyond.content.as_str(), beyond.offset, beyond.next_offset),
            ("", 8, 8)
        );
    }

    #[test]
    fn binary_output_is_returned_as_base64() {
        let stream: StreamOutput = CapturedOutput {
            bytes: vec![0xff, 0x00],
            truncated: false,
        }
        .into();
        assert_eq!(stream.encoding, Encoding::Base64);
        assert_eq!(stream.content, "/wA=");
    }
}
