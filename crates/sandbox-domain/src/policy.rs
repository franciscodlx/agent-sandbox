//! Política de sandbox por tenant: deny-by-default (ADR 0003).
//!
//! `authorize` es la única forma de obtener una [`Authorization`], y con ella el motor
//! ejecuta. Así es imposible ejecutar algo que no pasó por la política.

use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::capability::{Access, EnvName, Grant, GuestPath, ToolName, VolumeName};
use crate::execution::ExecutionRequest;
use crate::limits::{LimitKind, LimitPolicy, ResourceLimits};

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
}

/// Tamaños máximos de la entrada de una ejecución.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputLimits {
    pub max_args: usize,
    pub max_arg_bytes: usize,
    pub max_stdin_bytes: usize,
}

impl Default for InputLimits {
    fn default() -> Self {
        Self {
            max_args: 64,
            max_arg_bytes: 4096,
            max_stdin_bytes: 1024 * 1024,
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
    env: BTreeSet<EnvName>,
    wall_clock: bool,
    random: bool,
    tools: BTreeSet<ToolName>,
}

impl SandboxPolicy {
    /// Solo cómputo puro dentro de los límites; ninguna capacidad.
    pub fn deny_all(limits: LimitPolicy) -> Self {
        Self {
            limits,
            input: InputLimits::default(),
            volumes: BTreeMap::new(),
            env: BTreeSet::new(),
            wall_clock: false,
            random: false,
            tools: BTreeSet::new(),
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

    pub fn limits(&self) -> &LimitPolicy {
        &self.limits
    }

    pub fn input_limits(&self) -> InputLimits {
        self.input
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
        for (i, first) in caps.mounts.iter().enumerate() {
            for second in &caps.mounts[i + 1..] {
                if first.guest.overlaps(&second.guest) {
                    violations.push(PolicyViolation::OverlappingMounts {
                        first: first.guest.clone(),
                        second: second.guest.clone(),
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
    use crate::capability::{CapabilityRequest, EnvValue, Mount};
    use crate::identity::{Principal, Subject, TenantId};
    use crate::limits::LimitRequest;
    use crate::module::ModuleDigest;

    fn limits() -> LimitPolicy {
        let defaults = ResourceLimits {
            memory_bytes: 16 << 20,
            fuel: 1_000_000,
            wall_time: Duration::from_secs(1),
            output_bytes: 64 << 10,
        };
        let ceiling = ResourceLimits {
            memory_bytes: 64 << 20,
            ..defaults
        };
        LimitPolicy::new(defaults, ceiling).unwrap()
    }

    fn request(capabilities: CapabilityRequest) -> ExecutionRequest {
        ExecutionRequest {
            principal: Principal {
                tenant: TenantId::parse("acme").unwrap(),
                subject: Subject::parse("agent-1").unwrap(),
            },
            module: ModuleDigest::parse(&"a".repeat(64)).unwrap(),
            args: vec!["main".into()],
            stdin: Vec::new(),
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
            env: [(env.clone(), EnvValue::parse(&env, "C").unwrap())].into(),
            wall_clock: true,
            random: true,
            tools: [ToolName::parse("github.search").unwrap()].into(),
        };
        let violations = SandboxPolicy::deny_all(limits())
            .authorize(&request(caps))
            .unwrap_err();
        assert_eq!(violations.len(), 5, "{violations:#?}");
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
}
