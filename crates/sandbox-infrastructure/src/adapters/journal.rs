//! Bitácora de auditoría en JSON Lines (una línea por evento, solo anexar).
//!
//! Registra quién, qué módulo, con qué autorización, qué herramientas llamó y cómo terminó.
//! **Nunca** contenido: ni valores de variables de entorno, ni argumentos (del programa o de
//! las herramientas), ni stdin/stdout, ni archivos, ni respuestas de herramientas.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use sandbox_application::ports::{EngineError, ExecutionJournal, JournalEntry, PortError};
use sandbox_domain::{
    Authorization, CorrelationId, EnvName, ExecutionOutcome, GuestPath, LimitKind, Principal, Program,
    Termination, ToolName,
};

use super::modules::digest_of;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

#[derive(Debug)]
pub struct JsonlJournal {
    file: Mutex<tokio::fs::File>,
    /// `fsync` tras cada evento: más lento, pero ningún evento se pierde ante un corte de luz.
    durable: bool,
}

impl JsonlJournal {
    pub async fn open(path: &Path, durable: bool) -> std::io::Result<Self> {
        if let Some(dir) = path.parent() {
            tokio::fs::create_dir_all(dir).await?;
        }
        let file = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .await?;
        Ok(Self {
            file: Mutex::new(file),
            durable,
        })
    }
}

#[async_trait]
impl ExecutionJournal for JsonlJournal {
    async fn record(&self, entry: JournalEntry) -> Result<(), PortError> {
        let mut line = to_json(&entry).to_string();
        line.push('\n');
        let mut file = self.file.lock().await;
        let written = async {
            file.write_all(line.as_bytes()).await?;
            if self.durable {
                file.sync_data().await
            } else {
                file.flush().await
            }
        };
        written
            .await
            .map_err(|error| PortError(format!("bitácora: {error}")))
    }
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

fn who(principal: &Principal) -> Value {
    json!({ "tenant": principal.tenant.as_str(), "subject": principal.subject.as_str() })
}

/// Representación estable de un evento. Pública dentro del crate para los tests.
pub(crate) fn to_json(entry: &JournalEntry) -> Value {
    let correlation = match entry {
        JournalEntry::ModuleStored { correlation, .. }
        | JournalEntry::Denied { correlation, .. }
        | JournalEntry::Started { correlation, .. }
        | JournalEntry::Finished { correlation, .. }
        | JournalEntry::Throttled { correlation, .. }
        | JournalEntry::ToolRequested { correlation, .. }
        | JournalEntry::CancelRequested { correlation, .. }
        | JournalEntry::ToolCompleted { correlation, .. } => correlation.as_ref().map(CorrelationId::as_str),
    };
    let mut value = match entry {
        JournalEntry::ModuleStored {
            principal,
            digest,
            bytes,
            ..
        } => json!({
            "event": "module_stored", "who": who(principal), "module": digest.to_string(), "bytes": bytes,
        }),
        JournalEntry::Denied {
            principal,
            program,
            violations,
            ..
        } => json!({
            "event": "denied",
            "who": who(principal),
            "program": program_json(program),
            "violations": violations.iter().map(ToString::to_string).collect::<Vec<_>>(),
        }),
        JournalEntry::Started {
            id,
            principal,
            program,
            module,
            authorization,
            ..
        } => json!({
            "event": "started",
            "execution_id": id.as_str(),
            "who": who(principal),
            "program": program_json(program),
            "module": module.to_string(),
            "authorization": authorization_json(authorization),
        }),
        JournalEntry::Finished {
            id,
            principal,
            result,
            ..
        } => json!({
            "event": "finished",
            "execution_id": id.as_str(),
            "who": who(principal),
            "result": match result {
                Ok(outcome) => outcome_json(outcome),
                Err(error) => engine_error_json(error),
            },
        }),
        JournalEntry::Throttled { .. }
        | JournalEntry::ToolRequested { .. }
        | JournalEntry::CancelRequested { .. }
        | JournalEntry::ToolCompleted { .. } => operational_json(entry),
    };
    value["at_ms"] = json!(now_ms());
    value["correlation_id"] = json!(correlation);
    value
}

/// Admisión, herramientas y cancelación: eventos de una ejecución que no son su inicio ni su fin.
fn operational_json(entry: &JournalEntry) -> Value {
    match entry {
        JournalEntry::Throttled {
            principal,
            program,
            reason,
            ..
        } => json!({
            "event": "throttled",
            "who": who(principal),
            "program": program_json(program),
            "scope": reason.as_str(),
            "reason": reason.to_string(),
        }),
        JournalEntry::ToolRequested {
            id,
            principal,
            sequence,
            tool,
            granted,
            ..
        } => json!({
            "event": "tool_requested",
            "execution_id": id.as_str(),
            "who": who(principal),
            "sequence": sequence,
            "tool": tool.as_str(),
            "granted": granted,
        }),
        JournalEntry::CancelRequested {
            id,
            principal,
            reason,
            ..
        } => json!({
            "event": "cancel_requested",
            "execution_id": id.as_str(),
            "who": who(principal),
            "reason": reason.as_str(),
        }),
        JournalEntry::ToolCompleted {
            id,
            principal,
            sequence,
            tool,
            status,
            response_bytes,
            elapsed,
            detail,
            ..
        } => json!({
            "event": "tool_completed",
            "execution_id": id.as_str(),
            "who": who(principal),
            "sequence": sequence,
            "tool": tool.as_str(),
            "status": status.as_str(),
            "response_bytes": response_bytes,
            "elapsed_ms": u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            "detail": detail,
        }),
        _ => Value::Null,
    }
}

/// Qué se pidió ejecutar. De un script solo se registran el runtime, el tamaño y el SHA-256 del
/// código: identifica qué corrió sin guardar su contenido.
fn program_json(program: &Program) -> Value {
    match program {
        Program::Module(digest) => json!({ "kind": "module", "module": digest.to_string() }),
        Program::Script(script) => json!({
            "kind": "script",
            "runtime": script.runtime.as_str(),
            "source_bytes": script.source.len(),
            "source_sha256": digest_of(script.source.as_bytes()).to_string(),
        }),
    }
}

/// Capacidades concedidas por **nombre**: los valores de env no se registran.
pub(crate) fn authorization_json(authorization: &Authorization) -> Value {
    let limits = authorization.limits();
    let grant = authorization.grant();
    json!({
        "limits": {
            "memory_bytes": limits.memory_bytes,
            "fuel": limits.fuel,
            "wall_time_ms": limits.get(LimitKind::WallTime),
            "output_bytes": limits.output_bytes,
            "disk_bytes": limits.disk_bytes,
            "tool_calls": limits.tool_calls,
        },
        "mounts": grant.mounts().iter().map(|m| json!({
            "volume": m.volume.as_str(), "path": m.guest.as_str(), "access": m.access.to_string(),
        })).collect::<Vec<_>>(),
        "workspace": grant.workspace().map(GuestPath::as_str),
        "env": grant.env().keys().map(EnvName::as_str).collect::<Vec<_>>(),
        "wall_clock": grant.wall_clock(),
        "random": grant.random(),
        "tools": grant.tools().iter().map(ToolName::as_str).collect::<Vec<_>>(),
    })
}

fn outcome_json(outcome: &ExecutionOutcome) -> Value {
    json!({
        "termination": termination_json(outcome.termination),
        "stdout_bytes": outcome.stdout.bytes.len(),
        "stderr_bytes": outcome.stderr.bytes.len(),
        "output_truncated": outcome.stdout.truncated || outcome.stderr.truncated,
        "artifacts": outcome.artifacts.files.len(),
        "fuel_consumed": outcome.usage.fuel_consumed,
        "peak_memory_bytes": outcome.usage.peak_memory_bytes,
        "wall_time_ms": u64::try_from(outcome.usage.wall_time.as_millis()).unwrap_or(u64::MAX),
        "tool_calls": outcome.usage.tool_calls,
    })
}

fn termination_json(termination: Termination) -> Value {
    match termination {
        Termination::Exited { code } => json!({ "kind": "exited", "code": code }),
        Termination::LimitExceeded { kind } => {
            json!({ "kind": "limit_exceeded", "limit": format!("{kind:?}").to_lowercase() })
        }
        Termination::Trapped { trap } => json!({ "kind": "trapped", "trap": format!("{trap:?}") }),
        Termination::Cancelled => json!({ "kind": "cancelled" }),
    }
}

fn engine_error_json(error: &EngineError) -> Value {
    json!({ "error": error.to_string() })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use sandbox_domain::{
        CapabilityRequest, EnvName, EnvValue, ExecutionRequest, FileSet, LimitPolicy, LimitRequest,
        ModuleDigest, ResourceLimits, SandboxPolicy, Subject, TenantId,
    };

    use super::*;

    fn principal() -> Principal {
        Principal {
            tenant: TenantId::parse("acme").unwrap(),
            subject: Subject::parse("ana@acme.dev").unwrap(),
        }
    }

    #[tokio::test]
    async fn audit_lines_never_contain_secret_values() {
        let token = EnvName::parse("API_TOKEN").unwrap();
        let limits = ResourceLimits {
            memory_bytes: 1 << 20,
            fuel: 1,
            wall_time: Duration::from_secs(1),
            output_bytes: 1,
            disk_bytes: 1,
            tool_calls: 8,
        };
        let policy = SandboxPolicy::deny_all(LimitPolicy::new(limits, limits).unwrap())
            .allow_env(token.clone())
            .allow_runtime(sandbox_domain::RuntimeName::parse("python").unwrap());
        let request = ExecutionRequest {
            principal: principal(),
            correlation: None,
            program: Program::Script(sandbox_domain::Script {
                runtime: sandbox_domain::RuntimeName::parse("python").unwrap(),
                source: sandbox_domain::SourceCode::new(b"token = 'sk-en-el-script'".to_vec()),
            }),
            args: vec!["--password=hunter2".into()],
            stdin: b"secreto".to_vec(),
            files: FileSet::new(),
            capabilities: CapabilityRequest {
                env: [(
                    token.clone(),
                    EnvValue::parse(&token, "sk-super-secreto").unwrap(),
                )]
                .into(),
                ..CapabilityRequest::default()
            },
            limits: LimitRequest::default(),
        };
        let entry = JournalEntry::Started {
            correlation: Some(CorrelationId::parse("gw-req-1").unwrap()),
            id: sandbox_domain::ExecutionId::parse("e1").unwrap(),
            principal: principal(),
            program: request.program.clone(),
            module: ModuleDigest::parse(&"a".repeat(64)).unwrap(),
            authorization: policy.authorize(&request).unwrap(),
        };

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit/journal.jsonl");
        let journal = JsonlJournal::open(&path, true).await.unwrap();
        journal.record(entry).await.unwrap();

        let written = std::fs::read_to_string(&path).unwrap();
        assert!(written.contains("\"API_TOKEN\""), "el nombre sí se audita");
        for secret in ["sk-super-secreto", "hunter2", "secreto\"", "sk-en-el-script"] {
            assert!(
                !written.contains(secret),
                "{secret} se filtró a la bitácora: {written}"
            );
        }
        let event: Value = serde_json::from_str(written.trim()).unwrap();
        assert_eq!(event["event"], "started");
        assert_eq!(event["who"]["tenant"], "acme");
        assert_eq!(event["correlation_id"], "gw-req-1");
        assert_eq!(event["program"]["runtime"], "python");
        assert_eq!(event["program"]["source_bytes"], 25);
    }

    #[test]
    fn a_cancellation_is_audited_with_its_reason_and_correlation() {
        let event = to_json(&JournalEntry::CancelRequested {
            correlation: Some(CorrelationId::parse("gw-req-9").unwrap()),
            id: sandbox_domain::ExecutionId::parse("e9").unwrap(),
            principal: principal(),
            reason: sandbox_application::ports::CancelReason::Requested,
        });
        assert_eq!(event["event"], "cancel_requested");
        assert_eq!(event["execution_id"], "e9");
        assert_eq!(event["reason"], "requested");
        assert_eq!(event["correlation_id"], "gw-req-9");
        assert_eq!(
            termination_json(Termination::Cancelled),
            json!({ "kind": "cancelled" })
        );
    }
}
