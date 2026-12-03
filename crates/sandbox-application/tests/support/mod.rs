//! Dobles de prueba de los puertos. Deterministas, en memoria y sin Wasmtime.
#![allow(dead_code, unreachable_pub, clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use sandbox_application::ports::{
    AdmissionControl, AdmissionPermit, BackgroundTask, EngineError, ExecutionJournal, IdGenerator, Job,
    JournalEntry, ModuleBytes, ModuleRejected, ModuleRepository, Overloaded, PolicyRepository, PortError,
    ResolvedRuntime, RuntimeCatalog, RuntimeInfo, TaskSpawner, ToolGateway, ToolGatewayError, ToolInvocation,
    ToolReply, WasmEngine,
};
use sandbox_application::tools::ToolResponse;
use sandbox_application::{BackgroundRuns, BackgroundSettings, RunDependencies, RunInSandbox, UploadModule};
use sandbox_domain::{
    Artifacts, CapabilityRequest, CapturedOutput, ExecutionId, ExecutionOutcome, ExecutionRequest, FileSet,
    GuestPath, LimitPolicy, LimitRequest, ModuleDigest, Principal, Program, ResourceLimits, ResourceUsage,
    RuntimeName, SandboxPolicy, Subject, TenantId, Termination,
};

pub fn principal(tenant: &str) -> Principal {
    Principal {
        tenant: TenantId::parse(tenant).unwrap(),
        subject: Subject::parse("agent@acme.dev").unwrap(),
    }
}

pub fn limit_policy() -> LimitPolicy {
    let defaults = ResourceLimits {
        memory_bytes: 16 << 20,
        fuel: 1_000_000,
        wall_time: Duration::from_secs(1),
        output_bytes: 64 << 10,
        disk_bytes: 8 << 20,
        tool_calls: 8,
    };
    LimitPolicy::new(
        defaults,
        ResourceLimits {
            memory_bytes: 64 << 20,
            ..defaults
        },
    )
    .unwrap()
}

pub fn request(principal: Principal, module: ModuleDigest) -> ExecutionRequest {
    ExecutionRequest {
        principal,
        correlation: None,
        program: Program::Module(module),
        args: vec!["main.wasm".into()],
        stdin: b"entrada".to_vec(),
        files: FileSet::new(),
        capabilities: CapabilityRequest::default(),
        limits: LimitRequest::default(),
    }
}

pub fn ok_outcome(stdout: &str) -> ExecutionOutcome {
    ExecutionOutcome {
        termination: Termination::Exited { code: 0 },
        stdout: CapturedOutput {
            bytes: stdout.as_bytes().to_vec(),
            truncated: false,
        },
        stderr: CapturedOutput::default(),
        artifacts: Artifacts::default(),
        usage: ResourceUsage {
            fuel_consumed: 42,
            peak_memory_bytes: 65_536,
            wall_time: Duration::from_millis(3),
            tool_calls: 0,
        },
    }
}

/// Digest falso pero bien formado: el byte de relleno se deriva del largo del contenido.
fn fake_digest(bytes: &[u8]) -> ModuleDigest {
    let nibble = b"0123456789abcdef"[bytes.len() % 16] as char;
    ModuleDigest::parse(&nibble.to_string().repeat(64)).unwrap()
}

#[derive(Default)]
pub struct MemoryModules {
    pub stored: Mutex<HashMap<(TenantId, ModuleDigest), ModuleBytes>>,
}

#[async_trait]
impl ModuleRepository for MemoryModules {
    async fn store(&self, tenant: &TenantId, bytes: ModuleBytes) -> Result<ModuleDigest, PortError> {
        let digest = fake_digest(&bytes);
        self.stored
            .lock()
            .unwrap()
            .insert((tenant.clone(), digest.clone()), bytes);
        Ok(digest)
    }

    async fn load(&self, tenant: &TenantId, digest: &ModuleDigest) -> Result<Option<ModuleBytes>, PortError> {
        Ok(self
            .stored
            .lock()
            .unwrap()
            .get(&(tenant.clone(), digest.clone()))
            .cloned())
    }
}

#[derive(Default)]
pub struct MemoryPolicies {
    pub by_tenant: HashMap<TenantId, SandboxPolicy>,
}

impl MemoryPolicies {
    pub fn with(mut self, tenant: &str, policy: SandboxPolicy) -> Self {
        self.by_tenant.insert(TenantId::parse(tenant).unwrap(), policy);
        self
    }
}

#[async_trait]
impl PolicyRepository for MemoryPolicies {
    async fn policy_for(&self, tenant: &TenantId) -> Result<Option<SandboxPolicy>, PortError> {
        Ok(self.by_tenant.get(tenant).cloned())
    }
}

/// Motor guionizado: hace las llamadas a herramientas del guion (como lo haría un invitado),
/// devuelve la respuesta configurada y recuerda los trabajos recibidos.
pub struct ScriptedEngine {
    pub response: Mutex<Result<ExecutionOutcome, EngineError>>,
    pub jobs: Mutex<Vec<Job>>,
    /// `(herramienta, argumentos)` que el "invitado" pide, en orden.
    pub tool_script: Vec<(String, String)>,
    /// Lo que recibió el "invitado" en cada llamada.
    pub tool_responses: Mutex<Vec<ToolResponse>>,
    /// Si es `Some`, el "invitado" escribe esto en stdout y espera hasta que lo cancelen.
    pub until_cancelled: Option<String>,
}

impl ScriptedEngine {
    pub fn returning(response: Result<ExecutionOutcome, EngineError>) -> Self {
        Self {
            response: Mutex::new(response),
            jobs: Mutex::new(Vec::new()),
            tool_script: Vec::new(),
            tool_responses: Mutex::new(Vec::new()),
            until_cancelled: None,
        }
    }

    /// Invitado largo: escribe `stdout` y no termina hasta que se cancela la ejecución.
    pub fn until_cancelled(stdout: &str) -> Self {
        Self {
            until_cancelled: Some(stdout.into()),
            ..Self::returning(Ok(ok_outcome("")))
        }
    }

    pub fn calling(mut self, tool: &str, arguments: &str) -> Self {
        self.tool_script.push((tool.into(), arguments.into()));
        self
    }
}

#[async_trait]
impl WasmEngine for ScriptedEngine {
    /// Acepta solo binarios con la cabecera mágica de WebAssembly.
    fn validate(&self, bytes: &[u8]) -> Result<(), ModuleRejected> {
        if bytes.starts_with(b"\0asm") {
            Ok(())
        } else {
            Err(ModuleRejected("no es WebAssembly".into()))
        }
    }

    async fn execute(&self, job: Job) -> Result<ExecutionOutcome, EngineError> {
        if let Some(stdout) = &self.until_cancelled {
            job.control.stdout().write(stdout.as_bytes());
            while !job.control.is_cancelled() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            return Ok(ExecutionOutcome {
                termination: Termination::Cancelled,
                stdout: job.control.stdout().snapshot(),
                ..ok_outcome("")
            });
        }
        for (tool, arguments) in &self.tool_script {
            let response = job.tools.call(tool, arguments.as_bytes().to_vec()).await;
            self.tool_responses.lock().unwrap().push(response);
        }
        self.jobs.lock().unwrap().push(job);
        self.response.lock().unwrap().clone()
    }
}

/// Bitácora que puede fallar a partir de la N-ésima escritura.
#[derive(Default)]
pub struct RecordingJournal {
    pub entries: Mutex<Vec<JournalEntry>>,
    pub fail_from: Option<usize>,
}

#[async_trait]
impl ExecutionJournal for RecordingJournal {
    async fn record(&self, entry: JournalEntry) -> Result<(), PortError> {
        let mut entries = self.entries.lock().unwrap();
        if self.fail_from.is_some_and(|n| entries.len() >= n) {
            return Err(PortError("bitácora no disponible".into()));
        }
        entries.push(entry);
        Ok(())
    }
}

/// Gateway falso: responde según la herramienta y recuerda cada invocación.
///
/// - `*.fail` → `isError`; `*.down` → no disponible; el resto → éxito con eco del nombre.
#[derive(Default)]
pub struct FakeGateway {
    pub invocations: Mutex<Vec<ToolInvocation>>,
}

#[async_trait]
impl ToolGateway for FakeGateway {
    async fn call(&self, invocation: &ToolInvocation) -> Result<ToolReply, ToolGatewayError> {
        self.invocations.lock().unwrap().push(invocation.clone());
        let tool = invocation.tool.as_str();
        let action = tool.rsplit('.').next();
        if action == Some("down") {
            return Err(ToolGatewayError::Unavailable("conexión rechazada".into()));
        }
        Ok(ToolReply {
            is_error: action == Some("fail"),
            body: format!(r#"{{"tool":"{tool}"}}"#).into_bytes(),
        })
    }
}

/// Admisión con un cupo: cuenta las ejecuciones en curso y rechaza por encima de `max`.
pub struct CountingAdmission {
    pub max: usize,
    pub in_flight: Arc<AtomicUsize>,
    /// Máximo de ejecuciones simultáneas observado.
    pub peak: Arc<AtomicUsize>,
}

impl CountingAdmission {
    pub fn new(max: usize) -> Self {
        Self {
            max,
            in_flight: Arc::new(AtomicUsize::new(0)),
            peak: Arc::new(AtomicUsize::new(0)),
        }
    }
}

struct Release(Arc<AtomicUsize>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl AdmissionControl for CountingAdmission {
    async fn admit(&self, _tenant: &TenantId) -> Result<AdmissionPermit, Overloaded> {
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        if now > self.max {
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            return Err(Overloaded::Tenant { max: self.max });
        }
        self.peak.fetch_max(now, Ordering::SeqCst);
        Ok(AdmissionPermit::new(Release(self.in_flight.clone())))
    }
}

/// Bytes del intérprete falso de `python` (distintos de [`WASM`] para distinguir digests).
pub const PYTHON_WASM: &[u8] = b"\0asm\x01\0\0\0python";

/// Catálogo con un único runtime instalado: `python`.
pub struct FakeRuntimes;

impl FakeRuntimes {
    pub fn python() -> ResolvedRuntime {
        ResolvedRuntime {
            name: RuntimeName::parse("python").unwrap(),
            version: "3.15.2".into(),
            module: Arc::from(PYTHON_WASM),
            digest: fake_digest(PYTHON_WASM),
            argv: vec!["python".into(), "-I".into()],
            source_path: GuestPath::parse("/runtime/src/main.py").unwrap(),
        }
    }
}

#[async_trait]
impl RuntimeCatalog for FakeRuntimes {
    async fn resolve(&self, name: &RuntimeName) -> Result<Option<ResolvedRuntime>, PortError> {
        Ok((name.as_str() == "python").then(Self::python))
    }

    async fn installed(&self) -> Result<Vec<RuntimeInfo>, PortError> {
        let python = Self::python();
        Ok(vec![RuntimeInfo {
            name: python.name,
            version: python.version,
        }])
    }
}

/// Lanza los trabajos en el runtime de Tokio del test.
pub struct TokioTasks;

impl TaskSpawner for TokioTasks {
    fn spawn(&self, task: BackgroundTask) {
        tokio::spawn(task);
    }
}

#[derive(Default)]
pub struct SequentialIds(AtomicUsize);

impl IdGenerator for SequentialIds {
    fn execution_id(&self) -> ExecutionId {
        let n = self.0.fetch_add(1, Ordering::SeqCst) + 1;
        ExecutionId::parse(&format!("exec-{n}")).unwrap()
    }
}

/// Mundo de prueba con todos los dobles cableados.
pub struct World {
    pub policies: Arc<MemoryPolicies>,
    pub modules: Arc<MemoryModules>,
    pub engine: Arc<ScriptedEngine>,
    pub journal: Arc<RecordingJournal>,
    pub gateway: Arc<FakeGateway>,
    pub admission: Arc<CountingAdmission>,
}

impl World {
    pub fn new(policies: MemoryPolicies, engine: ScriptedEngine, journal: RecordingJournal) -> Self {
        Self {
            policies: Arc::new(policies),
            modules: Arc::new(MemoryModules::default()),
            engine: Arc::new(engine),
            journal: Arc::new(journal),
            gateway: Arc::new(FakeGateway::default()),
            admission: Arc::new(CountingAdmission::new(usize::MAX)),
        }
    }

    #[must_use]
    pub fn with_admission(mut self, admission: CountingAdmission) -> Self {
        self.admission = Arc::new(admission);
        self
    }

    pub fn runner(&self) -> RunInSandbox {
        RunInSandbox::new(RunDependencies {
            policies: self.policies.clone(),
            modules: self.modules.clone(),
            engine: self.engine.clone(),
            journal: self.journal.clone(),
            ids: Arc::new(SequentialIds::default()),
            tools: self.gateway.clone(),
            admission: self.admission.clone(),
            runtimes: Arc::new(FakeRuntimes),
        })
    }

    pub fn background(&self, settings: BackgroundSettings) -> BackgroundRuns {
        BackgroundRuns::new(
            self.runner(),
            self.journal.clone(),
            Arc::new(TokioTasks),
            settings,
        )
    }

    pub fn uploader(&self, max_module_bytes: usize) -> UploadModule {
        UploadModule::new(
            self.policies.clone(),
            self.modules.clone(),
            self.engine.clone(),
            self.journal.clone(),
            max_module_bytes,
        )
    }

    pub fn journal_kinds(&self) -> Vec<&'static str> {
        self.journal
            .entries
            .lock()
            .unwrap()
            .iter()
            .map(|entry| match entry {
                JournalEntry::ModuleStored { .. } => "stored",
                JournalEntry::Denied { .. } => "denied",
                JournalEntry::Started { .. } => "started",
                JournalEntry::Finished { .. } => "finished",
                JournalEntry::Throttled { .. } => "throttled",
                JournalEntry::ToolRequested { granted: true, .. } => "tool_requested",
                JournalEntry::ToolRequested { granted: false, .. } => "tool_denied",
                JournalEntry::ToolCompleted { .. } => "tool_completed",
                JournalEntry::CancelRequested { .. } => "cancel_requested",
            })
            .collect()
    }
}

pub const WASM: &[u8] = b"\0asm\x01\0\0\0";
