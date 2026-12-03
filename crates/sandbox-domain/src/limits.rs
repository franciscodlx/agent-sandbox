//! Límites de recursos por ejecución (ADR 0004).
//!
//! Dimensiones independientes, cada una con su mecanismo en el motor: memoria (limitador del
//! store), CPU determinista (combustible), CPU real (deadline por épocas), salida (búferes
//! acotados), disco (instrumentación, ADR 0006) y llamadas a herramientas (ADR 0009).

use std::fmt;
use std::time::Duration;

use thiserror::Error;

use crate::policy::PolicyViolation;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LimitKind {
    /// Bytes de memoria lineal + tablas que puede reservar el módulo.
    Memory,
    /// Unidades de combustible (≈ instrucciones WebAssembly ejecutadas). Determinista.
    Fuel,
    /// Tiempo real máximo; corta también bloqueos en llamadas al host.
    WallTime,
    /// Bytes máximos capturados por flujo (stdout y stderr por separado) y en artefactos.
    Output,
    /// Bytes **nuevos** que la ejecución puede dejar en sus volúmenes escribibles y su
    /// espacio de trabajo (crecimiento, no tamaño total).
    Disk,
    /// Llamadas a herramientas del MCP Gateway que puede hacer el invitado (ADR 0009).
    ToolCalls,
}

impl LimitKind {
    pub const ALL: [LimitKind; 6] = [
        LimitKind::Memory,
        LimitKind::Fuel,
        LimitKind::WallTime,
        LimitKind::Output,
        LimitKind::Disk,
        LimitKind::ToolCalls,
    ];

    pub fn unit(self) -> &'static str {
        match self {
            LimitKind::Memory | LimitKind::Output | LimitKind::Disk => "bytes",
            LimitKind::Fuel => "unidades",
            LimitKind::WallTime => "ms",
            LimitKind::ToolCalls => "llamadas",
        }
    }
}

impl fmt::Display for LimitKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LimitKind::Memory => "memoria",
            LimitKind::Fuel => "combustible",
            LimitKind::WallTime => "tiempo real",
            LimitKind::Output => "salida",
            LimitKind::Disk => "disco",
            LimitKind::ToolCalls => "llamadas a herramientas",
        })
    }
}

/// Límites efectivos de una ejecución. Todos son obligatorios y mayores que cero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimits {
    pub memory_bytes: u64,
    pub fuel: u64,
    pub wall_time: Duration,
    pub output_bytes: u64,
    pub disk_bytes: u64,
    /// Sin herramientas concedidas no se usa, pero como los demás debe ser mayor que 0.
    pub tool_calls: u64,
}

impl ResourceLimits {
    /// Valor de una dimensión en su unidad canónica (el tiempo, en milisegundos).
    pub fn get(&self, kind: LimitKind) -> u64 {
        match kind {
            LimitKind::Memory => self.memory_bytes,
            LimitKind::Fuel => self.fuel,
            LimitKind::WallTime => millis(self.wall_time),
            LimitKind::Output => self.output_bytes,
            LimitKind::Disk => self.disk_bytes,
            LimitKind::ToolCalls => self.tool_calls,
        }
    }
}

/// Máximos absolutos del sistema, por encima de cualquier política.
pub const ABSOLUTE_MAX: ResourceLimits = ResourceLimits {
    // wasm32 no puede direccionar más de 4 GiB.
    memory_bytes: 4 * 1024 * 1024 * 1024,
    fuel: u64::MAX,
    wall_time: Duration::from_mins(15),
    output_bytes: 16 * 1024 * 1024,
    disk_bytes: 4 * 1024 * 1024 * 1024,
    // Cada llamada sale a la red y al gateway: es la dimensión más cara.
    tool_calls: 1_000,
};

/// Límites que pide el agente; lo que omite toma el valor por defecto de la política.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LimitRequest {
    pub memory_bytes: Option<u64>,
    pub fuel: Option<u64>,
    pub wall_time: Option<Duration>,
    pub output_bytes: Option<u64>,
    pub disk_bytes: Option<u64>,
    pub tool_calls: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InvalidLimitPolicy {
    #[error("el valor por defecto de {0} no puede ser 0")]
    ZeroDefault(LimitKind),
    #[error("el valor por defecto de {0} supera el máximo de la política")]
    DefaultAboveCeiling(LimitKind),
    #[error("el máximo de {0} supera el máximo absoluto del sistema")]
    CeilingAboveAbsolute(LimitKind),
}

/// Valores por defecto y techo de un tenant. Invariante: `0 < defaults ≤ ceiling ≤ ABSOLUTE_MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitPolicy {
    defaults: ResourceLimits,
    ceiling: ResourceLimits,
}

impl LimitPolicy {
    pub fn new(defaults: ResourceLimits, ceiling: ResourceLimits) -> Result<Self, InvalidLimitPolicy> {
        for kind in LimitKind::ALL {
            if defaults.get(kind) == 0 {
                return Err(InvalidLimitPolicy::ZeroDefault(kind));
            }
            if defaults.get(kind) > ceiling.get(kind) {
                return Err(InvalidLimitPolicy::DefaultAboveCeiling(kind));
            }
            if ceiling.get(kind) > ABSOLUTE_MAX.get(kind) {
                return Err(InvalidLimitPolicy::CeilingAboveAbsolute(kind));
            }
        }
        Ok(Self { defaults, ceiling })
    }

    pub fn defaults(&self) -> ResourceLimits {
        self.defaults
    }

    pub fn ceiling(&self) -> ResourceLimits {
        self.ceiling
    }

    /// Completa lo omitido con los valores por defecto y rechaza lo que supere el techo.
    /// Nunca recorta en silencio: pedir más de lo permitido es un error explícito.
    pub fn resolve(&self, request: &LimitRequest) -> Result<ResourceLimits, Vec<PolicyViolation>> {
        let resolved = ResourceLimits {
            memory_bytes: request.memory_bytes.unwrap_or(self.defaults.memory_bytes),
            fuel: request.fuel.unwrap_or(self.defaults.fuel),
            wall_time: request.wall_time.unwrap_or(self.defaults.wall_time),
            output_bytes: request.output_bytes.unwrap_or(self.defaults.output_bytes),
            disk_bytes: request.disk_bytes.unwrap_or(self.defaults.disk_bytes),
            tool_calls: request.tool_calls.unwrap_or(self.defaults.tool_calls),
        };
        let violations: Vec<_> = LimitKind::ALL
            .into_iter()
            .filter_map(|kind| {
                let requested = resolved.get(kind);
                let ceiling = self.ceiling.get(kind);
                if requested == 0 {
                    Some(PolicyViolation::LimitZero { kind })
                } else if requested > ceiling {
                    Some(PolicyViolation::LimitAboveCeiling {
                        kind,
                        requested,
                        ceiling,
                    })
                } else {
                    None
                }
            })
            .collect();
        if violations.is_empty() {
            Ok(resolved)
        } else {
            Err(violations)
        }
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    fn limits(memory_mib: u64, fuel: u64, wall_ms: u64, output: u64) -> ResourceLimits {
        ResourceLimits {
            memory_bytes: memory_mib * MIB,
            fuel,
            wall_time: Duration::from_millis(wall_ms),
            output_bytes: output,
            disk_bytes: MIB,
            tool_calls: 4,
        }
    }

    fn policy() -> LimitPolicy {
        LimitPolicy::new(limits(16, 1_000, 500, 1024), limits(64, 10_000, 2_000, 4096)).unwrap()
    }

    #[test]
    fn omitted_limits_take_the_defaults() {
        assert_eq!(
            policy().resolve(&LimitRequest::default()).unwrap(),
            policy().defaults()
        );
    }

    #[test]
    fn requested_limits_up_to_the_ceiling_are_honored() {
        let request = LimitRequest {
            memory_bytes: Some(64 * MIB),
            fuel: Some(5),
            ..LimitRequest::default()
        };
        let resolved = policy().resolve(&request).unwrap();
        assert_eq!(resolved.memory_bytes, 64 * MIB);
        assert_eq!(resolved.fuel, 5);
        assert_eq!(resolved.wall_time, Duration::from_millis(500));
    }

    #[test]
    fn every_violation_is_reported_not_just_the_first() {
        let request = LimitRequest {
            memory_bytes: Some(65 * MIB),
            fuel: Some(0),
            wall_time: Some(Duration::from_secs(3)),
            output_bytes: None,
            disk_bytes: None,
            tool_calls: None,
        };
        let violations = policy().resolve(&request).unwrap_err();
        assert_eq!(
            violations,
            vec![
                PolicyViolation::LimitAboveCeiling {
                    kind: LimitKind::Memory,
                    requested: 65 * MIB,
                    ceiling: 64 * MIB
                },
                PolicyViolation::LimitZero {
                    kind: LimitKind::Fuel
                },
                PolicyViolation::LimitAboveCeiling {
                    kind: LimitKind::WallTime,
                    requested: 3_000,
                    ceiling: 2_000
                },
            ]
        );
    }

    #[test]
    fn policy_invariants_are_enforced_at_construction() {
        assert_eq!(
            LimitPolicy::new(limits(16, 0, 500, 1024), limits(64, 10, 2_000, 4096)),
            Err(InvalidLimitPolicy::ZeroDefault(LimitKind::Fuel))
        );
        assert_eq!(
            LimitPolicy::new(limits(128, 1, 500, 1024), limits(64, 10, 2_000, 4096)),
            Err(InvalidLimitPolicy::DefaultAboveCeiling(LimitKind::Memory))
        );
        assert_eq!(
            LimitPolicy::new(limits(16, 1, 500, 1024), limits(64, 10, 2_000, 32 * MIB)),
            Err(InvalidLimitPolicy::CeilingAboveAbsolute(LimitKind::Output))
        );
    }
}
