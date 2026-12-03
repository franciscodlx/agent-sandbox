//! Política de sandbox por tenant: deny-by-default (ADR 0003).
//!
//! `authorize` es la única forma de obtener una [`Authorization`], y con ella el motor
//! ejecuta. Así es imposible ejecutar algo que no pasó por la política.

use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::capability::{Access, EnvName, Grant, GuestPath, ToolName, VolumeName};
use crate::execution::ExecutionRequest;
use crate::limits::{LimitKind, LimitPolicy, ResourceLimits};
use crate::program::{Program, RUNTIME_ROOT, RuntimeName, overlaps_reserved};

/// Motivo concreto de rechazo. Se devuelven todos a la vez para que el agente corrija de una.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicyViolation {
    #[error("el límite de {kind} pedido ({requested} {unit}) supera el máximo de la política ({ceiling} {unit})", unit = .kind.unit())]
    LimitAboveCeiling {
        kind: LimitKind,
        requested: u64,
        ceiling: u64,
    },
    #[error("el límite de {kind} no puede ser 0")]
    LimitZero { kind: LimitKind },
    #[error("el volumen '{volume}' no está permitido")]
    VolumeNotAllowed { volume: VolumeName },
    #[error("el volumen '{volume}' se pidió como {requested} pero la política solo permite {allowed}")]
    VolumeAccessExceeded {
        volume: VolumeName,
        requested: Access,
        allowed: Access,
    },
    #[error("los montajes {first} y {second} se solapan")]
    OverlappingMounts { first: GuestPath, second: GuestPath },
    #[error("la variable de entorno {name} no está permitida")]
    EnvNotAllowed { name: EnvName },
    #[error("el reloj real no está permitido")]
    WallClockNotAllowed,
    #[error("la aleatoriedad real no está permitida")]
    RandomNotAllowed,
    #[error("la herramienta '{tool}' no está permitida")]
    ToolNotAllowed { tool: ToolName },
    #[error("demasiados argumentos: {count} (máximo {max})")]
    TooManyArgs { count: usize, max: usize },
    #[error("el argumento {index} es inválido: máximo {max} bytes y sin NUL")]
    InvalidArg { index: usize, max: usize },
    #[error("stdin de {bytes} bytes supera el máximo de {max}")]
    StdinTooLarge { bytes: usize, max: usize },
    #[error("el espacio de trabajo efímero no está permitido")]
    WorkspaceNotAllowed,
    #[error("se enviaron archivos de entrada sin pedir espacio de trabajo")]
    FilesWithoutWorkspace,
    #[error("el runtime '{runtime}' no está permitido")]
    RuntimeNotAllowed { runtime: RuntimeName },
    #[error("el script ocupa {bytes} bytes; el máximo es {max}")]
    SourceTooLarge { bytes: usize, max: usize },
    #[error("el script está vacío")]
    EmptySource,
    #[error("{path} está reservada para los runtimes ({root})", root = RUNTIME_ROOT)]
    ReservedPath { path: GuestPath },
    #[error("demasiados archivos de entrada: {count} (máximo {max})")]
    TooManyFiles { count: usize, max: usize },
    #[error("los archivos de entrada suman {bytes} bytes; el máximo es {max}")]
    FilesTooLarge { bytes: usize, max: usize },
}

/// Tamaños máximos de la entrada de una ejecución.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputLimits {
    pub max_args: usize,
    pub max_arg_bytes: usize,
    pub max_stdin_bytes: usize,
    pub max_files: usize,
    /// Suma máxima de los archivos de entrada.
    pub max_files_bytes: usize,
    /// Tamaño máximo del código fuente de un script.
    pub max_source_bytes: usize,
}

impl Default for InputLimits {
    fn default() -> Self {
        Self {
            max_args: 64,
            max_arg_bytes: 4096,
            max_stdin_bytes: 1024 * 1024,
            max_files: 64,
            max_files_bytes: 8 * 1024 * 1024,
            max_source_bytes: 256 * 1024,
        }
    }
}

/// Resultado de una política satisfecha: límites efectivos + capacidades concedidas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorization {
    limits: ResourceLimits,
    grant: Grant,
}

impl Authorization {
    pub fn limits(&self) -> ResourceLimits {
        self.limits
    }

    pub fn grant(&self) -> &Grant {
        &self.grant
    }
}

/// Qué puede pedir un tenant. Se construye denegándolo todo y abriendo explícitamente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPolicy {
    limits: LimitPolicy,
    input: InputLimits,
    volumes: BTreeMap<VolumeName, Access>,
    workspace: bool,
    env: BTreeSet<EnvName>,
    wall_clock: bool,
    random: bool,
    tools: BTreeSet<ToolName>,
    runtimes: BTreeSet<RuntimeName>,
}

impl SandboxPolicy {
    /// Solo cómputo puro dentro de los límites; ninguna capacidad.
    pub fn deny_all(limits: LimitPolicy) -> Self {
        Self {
            limits,
            input: InputLimits::default(),
            volumes: BTreeMap::new(),
            workspace: false,
            env: BTreeSet::new(),
            wall_clock: false,
            random: false,
            tools: BTreeSet::new(),
            runtimes: BTreeSet::new(),
        }
    }

    #[must_use]
    pub fn with_input_limits(mut self, input: InputLimits) -> Self {
        self.input = input;
        self
    }

    /// Permite montar `volume` con, como máximo, el acceso `max`.
    #[must_use]
    pub fn allow_volume(mut self, volume: VolumeName, max: Access) -> Self {
        self.volumes.insert(volume, max);
        self
    }

    /// Permite un espacio de trabajo efímero (siempre lectura-escritura, borrado al terminar).
    #[must_use]
    pub fn allow_workspace(mut self) -> Self {
        self.workspace = true;
        self
    }

    #[must_use]
    pub fn allow_env(mut self, name: EnvName) -> Self {
        self.env.insert(name);
        self
    }

    #[must_use]
    pub fn allow_wall_clock(mut self) -> Self {
        self.wall_clock = true;
        self
    }

    #[must_use]
    pub fn allow_random(mut self) -> Self {
        self.random = true;
        self
    }

    #[must_use]
    pub fn allow_tool(mut self, tool: ToolName) -> Self {
        self.tools.insert(tool);
        self
    }

    /// Permite ejecutar scripts con el runtime `runtime` (que el operador debe tener instalado).
    #[must_use]
    pub fn allow_runtime(mut self, runtime: RuntimeName) -> Self {
        self.runtimes.insert(runtime);
        self
    }

    pub fn runtimes_allowed(&self) -> &BTreeSet<RuntimeName> {
        &self.runtimes
    }

    pub fn limits(&self) -> &LimitPolicy {
        &self.limits
    }

    pub fn input_limits(&self) -> InputLimits {
        self.input
    }

    /// Volúmenes permitidos y su acceso máximo.
    pub fn volumes(&self) -> &BTreeMap<VolumeName, Access> {
        &self.volumes
    }

    pub fn workspace_allowed(&self) -> bool {
        self.workspace
    }

    pub fn env_allowed(&self) -> &BTreeSet<EnvName> {
        &self.env
    }

    pub fn wall_clock_allowed(&self) -> bool {
        self.wall_clock
    }

    pub fn random_allowed(&self) -> bool {
        self.random
    }

    pub fn tools_allowed(&self) -> &BTreeSet<ToolName> {
        &self.tools
    }

    /// Evalúa la petición completa. Concede exactamente lo pedido o nada.
    pub fn authorize(&self, request: &ExecutionRequest) -> Result<Authorization, Vec<PolicyViolation>> {
        let mut violations = Vec::new();

        let limits = self.limits.resolve(&request.limits).unwrap_or_else(|errors| {
            violations.extend(errors);
            self.limits.defaults()
        });
        self.check_input(request, &mut violations);
        self.check_capabilities(request, &mut violations);

        if violations.is_empty() {
            Ok(Authorization {
                limits,
                grant: Grant::from_authorized(&request.capabilities),
            })
        } else {
            Err(violations)
        }
    }

    fn check_input(&self, request: &ExecutionRequest, violations: &mut Vec<PolicyViolation>) {
        let max = self.input;
        if request.args.len() > max.max_args {
            violations.push(PolicyViolation::TooManyArgs {
                count: request.args.len(),
                max: max.max_args,
            });
        }
        for (index, arg) in request.args.iter().enumerate() {
            if arg.len() > max.max_arg_bytes || arg.contains('\0') {
                violations.push(PolicyViolation::InvalidArg {
                    index,
                    max: max.max_arg_bytes,
                });
            }
        }
        if request.stdin.len() > max.max_stdin_bytes {
            violations.push(PolicyViolation::StdinTooLarge {
                bytes: request.stdin.len(),
                max: max.max_stdin_bytes,
            });
        }
        if let Program::Script(script) = &request.program {
            if !self.runtimes.contains(&script.runtime) {
                violations.push(PolicyViolation::RuntimeNotAllowed {
                    runtime: script.runtime.clone(),
                });
            }
            if script.source.is_empty() {
                violations.push(PolicyViolation::EmptySource);
            } else if script.source.len() > max.max_source_bytes {
                violations.push(PolicyViolation::SourceTooLarge {
                    bytes: script.source.len(),
                    max: max.max_source_bytes,
                });
            }
        }
        if !request.files.is_empty() && request.capabilities.workspace.is_none() {
            violations.push(PolicyViolation::FilesWithoutWorkspace);
        }
        if request.files.len() > max.max_files {
            violations.push(PolicyViolation::TooManyFiles {
                count: request.files.len(),
                max: max.max_files,
            });
        }
        if request.files.total_bytes() > max.max_files_bytes {
            violations.push(PolicyViolation::FilesTooLarge {
                bytes: request.files.total_bytes(),
                max: max.max_files_bytes,
            });
        }
    }

    fn check_capabilities(&self, request: &ExecutionRequest, violations: &mut Vec<PolicyViolation>) {
        let caps = &request.capabilities;

        for mount in &caps.mounts {
            match self.volumes.get(&mount.volume) {
                None => violations.push(PolicyViolation::VolumeNotAllowed {
                    volume: mount.volume.clone(),
                }),
                Some(&allowed) if !allowed.covers(mount.access) => {
                    violations.push(PolicyViolation::VolumeAccessExceeded {
                        volume: mount.volume.clone(),
                        requested: mount.access,
                        allowed,
                    });
                }
                Some(_) => {}
            }
        }
        if caps.workspace.is_some() && !self.workspace {
            violations.push(PolicyViolation::WorkspaceNotAllowed);
        }
        // El espacio de trabajo es un montaje más a efectos de solapamiento.
        let guests: Vec<&GuestPath> = caps
            .workspace
            .iter()
            .chain(caps.mounts.iter().map(|mount| &mount.guest))
            .collect();
        violations.extend(guests.iter().filter(|path| overlaps_reserved(path)).map(|path| {
            PolicyViolation::ReservedPath {
                path: (*path).clone(),
            }
        }));
        for (i, first) in guests.iter().enumerate() {
            for second in &guests[i + 1..] {
                if first.overlaps(second) {
                    violations.push(PolicyViolation::OverlappingMounts {
                        first: (*first).clone(),
                        second: (*second).clone(),
                    });
                }
            }
        }

        violations.extend(
            caps.env
                .keys()
                .filter(|name| !self.env.contains(*name))
                .map(|name| PolicyViolation::EnvNotAllowed { name: name.clone() }),
        );
        if caps.wall_clock && !self.wall_clock {
            violations.push(PolicyViolation::WallClockNotAllowed);
        }
        if caps.random && !self.random {
            violations.push(PolicyViolation::RandomNotAllowed);
        }
        violations.extend(
            caps.tools
                .iter()
                .filter(|tool| !self.tools.contains(*tool))
                .map(|tool| PolicyViolation::ToolNotAllowed { tool: tool.clone() }),
        );
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::capability::RelativePath;
    use crate::capability::{CapabilityRequest, EnvValue, Mount};
    use crate::files::FileSet;
    use crate::identity::{Principal, Subject, TenantId};
    use crate::limits::LimitRequest;
    use crate::module::ModuleDigest;

    fn limits() -> LimitPolicy {
        let defaults = ResourceLimits {
            memory_bytes: 16 << 20,
            fuel: 1_000_000,
            wall_time: Duration::from_secs(1),
            output_bytes: 64 << 10,
            disk_bytes: 8 << 20,
            tool_calls: 8,
        };
        let ceiling = ResourceLimits {
            memory_bytes: 64 << 20,
            ..defaults
        };
        LimitPolicy::new(defaults, ceiling).unwrap()
    }

    fn request(capabilities: CapabilityRequest) -> ExecutionRequest {
        request_with_files(capabilities, FileSet::new())
    }

    fn request_with_files(capabilities: CapabilityRequest, files: FileSet) -> ExecutionRequest {
        ExecutionRequest {
            principal: Principal {
                tenant: TenantId::parse("acme").unwrap(),
                subject: Subject::parse("agent-1").unwrap(),
            },
            correlation: None,
            program: Program::Module(ModuleDigest::parse(&"a".repeat(64)).unwrap()),
            args: vec!["main".into()],
            stdin: Vec::new(),
            files,
            capabilities,
            limits: LimitRequest::default(),
        }
    }

    fn volume(name: &str) -> VolumeName {
        VolumeName::parse(name).unwrap()
    }

    fn mount(name: &str, guest: &str, access: Access) -> Mount {
        Mount {
            volume: volume(name),
            guest: GuestPath::parse(guest).unwrap(),
            access,
        }
    }

    #[test]
    fn pure_computation_is_allowed_by_a_deny_all_policy() {
        let auth = SandboxPolicy::deny_all(limits())
            .authorize(&request(CapabilityRequest::default()))
            .unwrap();
        assert_eq!(auth.grant(), &Grant::none());
        assert_eq!(auth.limits(), limits().defaults());
    }

    #[test]
    fn deny_all_rejects_every_capability_and_reports_all_of_them() {
        let env = EnvName::parse("LANG").unwrap();
        let caps = CapabilityRequest {
            mounts: vec![mount("scratch", "/tmp", Access::ReadWrite)],
            workspace: Some(GuestPath::parse("/work").unwrap()),
            env: [(env.clone(), EnvValue::parse(&env, "C").unwrap())].into(),
            wall_clock: true,
            random: true,
            tools: [ToolName::parse("github.search").unwrap()].into(),
        };
        let violations = SandboxPolicy::deny_all(limits())
            .authorize(&request(caps))
            .unwrap_err();
        assert_eq!(violations.len(), 6, "{violations:#?}");
    }

    #[test]
    fn volume_access_cannot_exceed_the_policy_maximum() {
        let policy = SandboxPolicy::deny_all(limits()).allow_volume(volume("datasets"), Access::ReadOnly);
        let ok = request(CapabilityRequest {
            mounts: vec![mount("datasets", "/data", Access::ReadOnly)],
            ..CapabilityRequest::default()
        });
        assert!(policy.authorize(&ok).is_ok());

        let escalated = request(CapabilityRequest {
            mounts: vec![mount("datasets", "/data", Access::ReadWrite)],
            ..CapabilityRequest::default()
        });
        assert_eq!(
            policy.authorize(&escalated).unwrap_err(),
            vec![PolicyViolation::VolumeAccessExceeded {
                volume: volume("datasets"),
                requested: Access::ReadWrite,
                allowed: Access::ReadOnly,
            }]
        );
    }

    #[test]
    fn overlapping_mounts_are_rejected_even_if_each_is_allowed() {
        let policy = SandboxPolicy::deny_all(limits())
            .allow_volume(volume("a"), Access::ReadWrite)
            .allow_volume(volume("b"), Access::ReadWrite);
        let caps = CapabilityRequest {
            mounts: vec![
                mount("a", "/work", Access::ReadOnly),
                mount("b", "/work/out", Access::ReadWrite),
            ],
            ..CapabilityRequest::default()
        };
        let violations = policy.authorize(&request(caps)).unwrap_err();
        assert!(matches!(
            violations.as_slice(),
            [PolicyViolation::OverlappingMounts { .. }]
        ));
    }

    #[test]
    fn granted_capabilities_are_exactly_the_requested_ones() {
        let lang = EnvName::parse("LANG").unwrap();
        let policy = SandboxPolicy::deny_all(limits())
            .allow_env(lang.clone())
            .allow_env(EnvName::parse("HOME").unwrap())
            .allow_wall_clock()
            .allow_random();
        let caps = CapabilityRequest {
            env: [(lang.clone(), EnvValue::parse(&lang, "es_MX").unwrap())].into(),
            random: true,
            ..CapabilityRequest::default()
        };
        let grant = policy.authorize(&request(caps)).unwrap().grant().clone();
        assert_eq!(grant.env().keys().collect::<Vec<_>>(), vec![&lang]);
        assert!(grant.random());
        assert!(
            !grant.wall_clock(),
            "permitido por la política pero no pedido: no se concede"
        );
    }

    #[test]
    fn input_size_is_bounded() {
        let policy = SandboxPolicy::deny_all(limits()).with_input_limits(InputLimits {
            max_args: 2,
            max_arg_bytes: 4,
            max_stdin_bytes: 3,
            ..InputLimits::default()
        });
        let mut req = request(CapabilityRequest::default());
        req.args = vec!["a".into(), "largo!".into(), "c\0".into()];
        req.stdin = b"1234".to_vec();
        assert_eq!(
            policy.authorize(&req).unwrap_err(),
            vec![
                PolicyViolation::TooManyArgs { count: 3, max: 2 },
                PolicyViolation::InvalidArg { index: 1, max: 4 },
                PolicyViolation::InvalidArg { index: 2, max: 4 },
                PolicyViolation::StdinTooLarge { bytes: 4, max: 3 },
            ]
        );
    }

    #[test]
    fn limit_violations_are_combined_with_capability_violations() {
        let mut req = request(CapabilityRequest {
            wall_clock: true,
            ..CapabilityRequest::default()
        });
        req.limits.memory_bytes = Some(1 << 30);
        let violations = SandboxPolicy::deny_all(limits()).authorize(&req).unwrap_err();
        assert_eq!(violations.len(), 2);
        assert!(
            violations[0].to_string().contains("1073741824 bytes"),
            "{}",
            violations[0]
        );
    }

    fn files(entries: &[(&str, usize)]) -> FileSet {
        entries
            .iter()
            .map(|(path, size)| (RelativePath::parse(path).unwrap(), vec![b'x'; *size]))
            .collect()
    }

    fn guest(raw: &str) -> GuestPath {
        GuestPath::parse(raw).unwrap()
    }

    #[test]
    fn workspace_is_denied_by_default() {
        let caps = CapabilityRequest {
            workspace: Some(guest("/work")),
            ..CapabilityRequest::default()
        };
        assert_eq!(
            SandboxPolicy::deny_all(limits())
                .authorize(&request(caps))
                .unwrap_err(),
            vec![PolicyViolation::WorkspaceNotAllowed]
        );
    }

    #[test]
    fn workspace_with_input_files_is_granted_when_allowed() {
        let caps = CapabilityRequest {
            workspace: Some(guest("/work")),
            ..CapabilityRequest::default()
        };
        let auth = SandboxPolicy::deny_all(limits())
            .allow_workspace()
            .authorize(&request_with_files(caps, files(&[("main.py", 10)])))
            .unwrap();
        assert_eq!(auth.grant().workspace(), Some(&guest("/work")));
    }

    #[test]
    fn input_files_need_a_workspace_and_are_bounded() {
        let policy = SandboxPolicy::deny_all(limits())
            .allow_workspace()
            .with_input_limits(InputLimits {
                max_files: 1,
                max_files_bytes: 8,
                ..InputLimits::default()
            });
        let violations = policy
            .authorize(&request_with_files(
                CapabilityRequest::default(),
                files(&[("a", 5), ("b", 5)]),
            ))
            .unwrap_err();
        assert_eq!(
            violations,
            vec![
                PolicyViolation::FilesWithoutWorkspace,
                PolicyViolation::TooManyFiles { count: 2, max: 1 },
                PolicyViolation::FilesTooLarge { bytes: 10, max: 8 },
            ]
        );
    }

    #[test]
    fn workspace_cannot_overlap_a_volume() {
        let policy = SandboxPolicy::deny_all(limits())
            .allow_workspace()
            .allow_volume(volume("datasets"), Access::ReadOnly);
        let caps = CapabilityRequest {
            workspace: Some(guest("/data/out")),
            mounts: vec![mount("datasets", "/data", Access::ReadOnly)],
            ..CapabilityRequest::default()
        };
        let violations = policy.authorize(&request(caps)).unwrap_err();
        assert!(
            matches!(violations.as_slice(), [PolicyViolation::OverlappingMounts { .. }]),
            "{violations:?}"
        );
    }

    #[test]
    fn disk_limit_is_bounded_by_the_ceiling_like_any_other() {
        let mut req = request(CapabilityRequest::default());
        req.limits.disk_bytes = Some(1 << 30);
        let violations = SandboxPolicy::deny_all(limits()).authorize(&req).unwrap_err();
        assert!(
            matches!(
                violations.as_slice(),
                [PolicyViolation::LimitAboveCeiling {
                    kind: LimitKind::Disk,
                    ..
                }]
            ),
            "{violations:?}"
        );
    }

    fn script(runtime: &str, source: &str) -> ExecutionRequest {
        ExecutionRequest {
            program: Program::Script(crate::program::Script {
                runtime: RuntimeName::parse(runtime).unwrap(),
                source: crate::program::SourceCode::new(source.as_bytes().to_vec()),
            }),
            args: Vec::new(),
            ..request(CapabilityRequest::default())
        }
    }

    #[test]
    fn runtimes_are_denied_by_default() {
        let policy = SandboxPolicy::deny_all(limits());
        assert_eq!(
            policy.authorize(&script("python", "print(1)")).unwrap_err(),
            vec![PolicyViolation::RuntimeNotAllowed {
                runtime: RuntimeName::parse("python").unwrap()
            }]
        );
        let allowed = policy.allow_runtime(RuntimeName::parse("python").unwrap());
        assert!(allowed.authorize(&script("python", "print(1)")).is_ok());
    }

    #[test]
    fn scripts_must_be_non_empty_and_bounded() {
        let policy = SandboxPolicy::deny_all(limits())
            .allow_runtime(RuntimeName::parse("python").unwrap())
            .with_input_limits(InputLimits {
                max_source_bytes: 4,
                ..InputLimits::default()
            });
        assert_eq!(
            policy.authorize(&script("python", "")).unwrap_err(),
            vec![PolicyViolation::EmptySource]
        );
        assert_eq!(
            policy.authorize(&script("python", "print(1)")).unwrap_err(),
            vec![PolicyViolation::SourceTooLarge { bytes: 8, max: 4 }]
        );
    }

    #[test]
    fn nothing_can_be_mounted_over_the_runtime_root() {
        let policy = SandboxPolicy::deny_all(limits()).allow_workspace();
        let caps = CapabilityRequest {
            workspace: Some(GuestPath::parse("/runtime/src").unwrap()),
            ..CapabilityRequest::default()
        };
        assert_eq!(
            policy.authorize(&request(caps)).unwrap_err(),
            vec![PolicyViolation::ReservedPath {
                path: GuestPath::parse("/runtime/src").unwrap()
            }]
        );
    }
}
