//! Invariantes de seguridad de la política, comprobables sobre **cualquier** entrada (ADR 0012).
//!
//! Los tests de ejemplo de `policy.rs` prueban casos elegidos; aquí se enuncian las propiedades
//! que deben cumplirse siempre, para que las ejerciten las pruebas de propiedades (proptest) y
//! el fuzzing (cargo-fuzz, `fuzz/`) con entradas generadas:
//!
//! - **Nunca concede de más**: lo concedido está permitido por la política y es exactamente lo
//!   pedido (sin recortes en silencio); los límites efectivos están entre 1 y el techo.
//! - **Nunca deniega sin motivo**: cada violación reportada es cierta para la petición.
//! - **Reporta todo**: cada capacidad no permitida aparece en las violaciones.
//! - **Rutas normalizadas**: una ruta aceptada no puede salir de su raíz ni pisar `/runtime`.
//!
//! [`Scenario::from_bytes`] construye política y petición a partir de bytes arbitrarios, con
//! alfabetos pequeños para que choquen nombres y rutas. Se compila solo en tests o con la
//! feature `invariants` (sin dependencias nuevas).

use std::collections::BTreeMap;
use std::time::Duration;

use crate::capability::{
    Access, CapabilityRequest, EnvName, EnvValue, GuestPath, Mount, RelativePath, ToolName, VolumeName,
};
use crate::execution::ExecutionRequest;
use crate::files::FileSet;
use crate::identity::{Principal, Subject, TenantId};
use crate::limits::{LimitKind, LimitPolicy, LimitRequest, ResourceLimits};
use crate::module::ModuleDigest;
use crate::policy::{Authorization, InputLimits, PolicyViolation, SandboxPolicy};
use crate::program::{Program, RUNTIME_ROOT, RuntimeName, Script, SourceCode, overlaps_reserved};

/// Resultado de [`SandboxPolicy::authorize`].
pub type Decision = Result<Authorization, Vec<PolicyViolation>>;

/// Comprueba todas las invariantes de una decisión. `Err` describe la primera que no se cumple.
pub fn check_decision(
    policy: &SandboxPolicy,
    request: &ExecutionRequest,
    decision: &Decision,
) -> Result<(), String> {
    match decision {
        Ok(authorization) => check_granted(policy, request, authorization),
        Err(violations) if violations.is_empty() => Err("rechazo sin violaciones".to_owned()),
        Err(violations) => {
            for violation in violations {
                justified(policy, request, violation)
                    .then_some(())
                    .ok_or_else(|| format!("violación sin motivo: {violation:?}"))?;
            }
            check_reported(policy, request, violations)
        }
    }
}

/// Límite pedido o, si se omite, el valor por defecto de la política.
fn resolved(policy: &SandboxPolicy, request: &ExecutionRequest, kind: LimitKind) -> u64 {
    let r = request.limits;
    let asked = match kind {
        LimitKind::Memory => r.memory_bytes,
        LimitKind::Fuel => r.fuel,
        LimitKind::WallTime => r
            .wall_time
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
        LimitKind::Output => r.output_bytes,
        LimitKind::Disk => r.disk_bytes,
        LimitKind::ToolCalls => r.tool_calls,
    };
    asked.unwrap_or_else(|| policy.limits().defaults().get(kind))
}

/// Rutas del invitado que ocupa la petición: espacio de trabajo y montajes.
fn guests(request: &ExecutionRequest) -> Vec<&GuestPath> {
    let caps = &request.capabilities;
    caps.workspace
        .iter()
        .chain(caps.mounts.iter().map(|mount| &mount.guest))
        .collect()
}

fn ensure(condition: bool, what: &str) -> Result<(), String> {
    if condition { Ok(()) } else { Err(what.to_owned()) }
}

fn check_granted(
    policy: &SandboxPolicy,
    request: &ExecutionRequest,
    authorization: &Authorization,
) -> Result<(), String> {
    let limits = authorization.limits();
    let ceiling = policy.limits().ceiling();
    for kind in LimitKind::ALL {
        let value = limits.get(kind);
        ensure(value > 0, &format!("límite {kind} en 0"))?;
        ensure(
            value <= ceiling.get(kind),
            &format!("límite {kind} sobre el techo"),
        )?;
        ensure(
            value == resolved(policy, request, kind),
            &format!("límite {kind} distinto al pedido"),
        )?;
    }

    // Exactamente lo pedido: ni más ni menos.
    let grant = authorization.grant();
    let caps = &request.capabilities;
    ensure(
        grant.mounts() == caps.mounts.as_slice(),
        "montajes concedidos ≠ pedidos",
    )?;
    ensure(
        grant.workspace() == caps.workspace.as_ref(),
        "espacio de trabajo concedido ≠ pedido",
    )?;
    ensure(grant.env() == &caps.env, "entorno concedido ≠ pedido")?;
    ensure(grant.tools() == &caps.tools, "herramientas concedidas ≠ pedidas")?;
    ensure(grant.wall_clock() == caps.wall_clock, "reloj concedido ≠ pedido")?;
    ensure(grant.random() == caps.random, "azar concedido ≠ pedido")?;

    // Y todo lo concedido lo permite la política.
    for mount in grant.mounts() {
        let allowed = policy.volumes().get(&mount.volume).copied();
        ensure(
            allowed.is_some_and(|allowed| allowed.covers(mount.access)),
            "volumen concedido sin permiso",
        )?;
    }
    ensure(
        grant.workspace().is_none() || policy.workspace_allowed(),
        "espacio de trabajo sin permiso",
    )?;
    ensure(
        grant.env().keys().all(|n| policy.env_allowed().contains(n)),
        "variable sin permiso",
    )?;
    ensure(
        grant.tools().iter().all(|t| policy.tools_allowed().contains(t)),
        "herramienta sin permiso",
    )?;
    ensure(
        !grant.wall_clock() || policy.wall_clock_allowed(),
        "reloj sin permiso",
    )?;
    ensure(!grant.random() || policy.random_allowed(), "azar sin permiso")?;

    let paths = guests(request);
    ensure(
        !paths.iter().any(|p| overlaps_reserved(p)),
        "montaje concedido en /runtime",
    )?;
    for (i, first) in paths.iter().enumerate() {
        ensure(
            !paths[i + 1..].iter().any(|second| first.overlaps(second)),
            "montajes solapados concedidos",
        )?;
    }
    check_input_granted(policy, request)
}

/// La entrada de una petición concedida respeta los tamaños y los runtimes de la política.
fn check_input_granted(policy: &SandboxPolicy, request: &ExecutionRequest) -> Result<(), String> {
    let caps = &request.capabilities;
    let input = policy.input_limits();
    ensure(
        request.args.len() <= input.max_args,
        "demasiados argumentos concedidos",
    )?;
    ensure(
        request
            .args
            .iter()
            .all(|a| a.len() <= input.max_arg_bytes && !a.contains('\0')),
        "argumento inválido concedido",
    )?;
    ensure(
        request.stdin.len() <= input.max_stdin_bytes,
        "stdin excesivo concedido",
    )?;
    ensure(
        request.files.len() <= input.max_files,
        "demasiados archivos concedidos",
    )?;
    ensure(
        request.files.total_bytes() <= input.max_files_bytes,
        "archivos excesivos concedidos",
    )?;
    ensure(
        request.files.is_empty() || caps.workspace.is_some(),
        "archivos sin espacio de trabajo",
    )?;
    if let Program::Script(script) = &request.program {
        ensure(
            policy.runtimes_allowed().contains(&script.runtime),
            "runtime sin permiso",
        )?;
        ensure(
            !script.source.is_empty() && script.source.len() <= input.max_source_bytes,
            "script vacío o excesivo concedido",
        )?;
    }
    Ok(())
}

/// `true` si la violación describe algo cierto de la petición frente a la política.
fn justified(policy: &SandboxPolicy, request: &ExecutionRequest, violation: &PolicyViolation) -> bool {
    let caps = &request.capabilities;
    let input = policy.input_limits();
    match violation {
        PolicyViolation::LimitAboveCeiling {
            kind,
            requested,
            ceiling,
        } => {
            *ceiling == policy.limits().ceiling().get(*kind)
                && *requested == resolved(policy, request, *kind)
                && requested > ceiling
        }
        PolicyViolation::LimitZero { kind } => resolved(policy, request, *kind) == 0,
        PolicyViolation::VolumeNotAllowed { volume } => {
            caps.mounts.iter().any(|m| &m.volume == volume) && !policy.volumes().contains_key(volume)
        }
        PolicyViolation::VolumeAccessExceeded {
            volume,
            requested,
            allowed,
        } => {
            caps.mounts
                .iter()
                .any(|m| &m.volume == volume && m.access == *requested)
                && policy.volumes().get(volume) == Some(allowed)
                && !allowed.covers(*requested)
        }
        PolicyViolation::OverlappingMounts { first, second } => {
            let paths = guests(request);
            paths.contains(&first) && paths.contains(&second) && first.overlaps(second)
        }
        PolicyViolation::EnvNotAllowed { name } => {
            caps.env.contains_key(name) && !policy.env_allowed().contains(name)
        }
        PolicyViolation::WallClockNotAllowed => caps.wall_clock && !policy.wall_clock_allowed(),
        PolicyViolation::RandomNotAllowed => caps.random && !policy.random_allowed(),
        PolicyViolation::ToolNotAllowed { tool } => {
            caps.tools.contains(tool) && !policy.tools_allowed().contains(tool)
        }
        PolicyViolation::TooManyArgs { count, max } => {
            *count == request.args.len() && *max == input.max_args && count > max
        }
        PolicyViolation::InvalidArg { index, max } => {
            *max == input.max_arg_bytes
                && request
                    .args
                    .get(*index)
                    .is_some_and(|a| a.len() > *max || a.contains('\0'))
        }
        PolicyViolation::StdinTooLarge { bytes, max } => {
            *bytes == request.stdin.len() && *max == input.max_stdin_bytes && bytes > max
        }
        PolicyViolation::WorkspaceNotAllowed => caps.workspace.is_some() && !policy.workspace_allowed(),
        PolicyViolation::FilesWithoutWorkspace => !request.files.is_empty() && caps.workspace.is_none(),
        PolicyViolation::RuntimeNotAllowed { runtime } => {
            matches!(&request.program, Program::Script(s) if &s.runtime == runtime)
                && !policy.runtimes_allowed().contains(runtime)
        }
        PolicyViolation::SourceTooLarge { bytes, max } => {
            matches!(&request.program, Program::Script(s) if s.source.len() == *bytes)
                && *max == input.max_source_bytes
                && bytes > max
        }
        PolicyViolation::EmptySource => {
            matches!(&request.program, Program::Script(s) if s.source.is_empty())
        }
        PolicyViolation::ReservedPath { path } => guests(request).contains(&path) && overlaps_reserved(path),
        PolicyViolation::TooManyFiles { count, max } => {
            *count == request.files.len() && *max == input.max_files && count > max
        }
        PolicyViolation::FilesTooLarge { bytes, max } => {
            *bytes == request.files.total_bytes() && *max == input.max_files_bytes && bytes > max
        }
    }
}

/// Toda capacidad no permitida debe aparecer: el agente corrige todo de una vez.
fn check_reported(
    policy: &SandboxPolicy,
    request: &ExecutionRequest,
    violations: &[PolicyViolation],
) -> Result<(), String> {
    let caps = &request.capabilities;
    let has = |expected: &PolicyViolation| violations.contains(expected);
    for name in caps.env.keys().filter(|n| !policy.env_allowed().contains(*n)) {
        ensure(
            has(&PolicyViolation::EnvNotAllowed { name: name.clone() }),
            "variable no reportada",
        )?;
    }
    for tool in caps.tools.iter().filter(|t| !policy.tools_allowed().contains(*t)) {
        ensure(
            has(&PolicyViolation::ToolNotAllowed { tool: tool.clone() }),
            "herramienta no reportada",
        )?;
    }
    for mount in &caps.mounts {
        let reported = match policy.volumes().get(&mount.volume) {
            None => has(&PolicyViolation::VolumeNotAllowed {
                volume: mount.volume.clone(),
            }),
            Some(&allowed) if !allowed.covers(mount.access) => has(&PolicyViolation::VolumeAccessExceeded {
                volume: mount.volume.clone(),
                requested: mount.access,
                allowed,
            }),
            Some(_) => true,
        };
        ensure(reported, "volumen no reportado")?;
    }
    for path in guests(request).into_iter().filter(|p| overlaps_reserved(p)) {
        ensure(
            has(&PolicyViolation::ReservedPath { path: path.clone() }),
            "ruta reservada no reportada",
        )?;
    }
    let flags = [
        (
            caps.workspace.is_some() && !policy.workspace_allowed(),
            PolicyViolation::WorkspaceNotAllowed,
        ),
        (
            caps.wall_clock && !policy.wall_clock_allowed(),
            PolicyViolation::WallClockNotAllowed,
        ),
        (
            caps.random && !policy.random_allowed(),
            PolicyViolation::RandomNotAllowed,
        ),
    ];
    for (denied, expected) in flags {
        ensure(!denied || has(&expected), &format!("{expected:?} no reportado"))?;
    }
    if let Program::Script(script) = &request.program {
        let runtime = script.runtime.clone();
        ensure(
            policy.runtimes_allowed().contains(&runtime)
                || has(&PolicyViolation::RuntimeNotAllowed { runtime }),
            "runtime no reportado",
        )?;
    }
    Ok(())
}

/// Invariantes de una ruta del invitado aceptada por [`GuestPath::parse`].
pub fn check_guest_path(raw: &str) -> Result<(), String> {
    let Ok(path) = GuestPath::parse(raw) else {
        return Ok(());
    };
    let text = path.as_str();
    ensure(text == raw, "la ruta aceptada cambió al normalizar")?;
    ensure(
        text.starts_with('/') && text.len() > 1 && text.len() <= 255,
        "ruta no absoluta o de tamaño inválido",
    )?;
    ensure(
        !text.contains('\0') && !text.contains('\\'),
        "ruta con NUL o '\\'",
    )?;
    ensure(
        text[1..].split('/').all(|s| !matches!(s, "" | "." | "..")),
        "ruta con segmentos vacíos, '.' o '..'",
    )?;
    ensure(path.overlaps(&path), "una ruta no se solapa consigo misma")?;
    let reserved = text == RUNTIME_ROOT || text.starts_with(&format!("{RUNTIME_ROOT}/"));
    let contains_root = format!("{RUNTIME_ROOT}/").starts_with(&format!("{text}/"));
    ensure(
        overlaps_reserved(&path) == (reserved || contains_root),
        "overlaps_reserved no coincide con la comparación por segmentos",
    )?;
    if let Ok(root) = GuestPath::parse(RUNTIME_ROOT) {
        ensure(
            path.overlaps(&root) == overlaps_reserved(&path),
            "solapamiento con /runtime incoherente",
        )?;
    }
    Ok(())
}

/// Invariantes de una ruta relativa aceptada por [`RelativePath::parse`]: no sale de su raíz.
pub fn check_relative_path(raw: &str) -> Result<(), String> {
    let Ok(path) = RelativePath::parse(raw) else {
        return Ok(());
    };
    ensure(path.as_str() == raw, "la ruta aceptada cambió al normalizar")?;
    ensure(
        !raw.starts_with('/') && !raw.is_empty() && raw.len() <= 255,
        "ruta absoluta o de tamaño inválido",
    )?;
    ensure(!raw.contains('\0') && !raw.contains('\\'), "ruta con NUL o '\\'")?;
    let segments: Vec<&str> = path.segments().collect();
    ensure(segments.len() <= 16, "más de 16 niveles")?;
    ensure(
        segments.iter().all(|s| !matches!(*s, "" | "." | "..")),
        "segmento que escapa",
    )?;
    Ok(())
}

// ---------- Generación a partir de bytes ----------

/// Lector de bytes que nunca falla: agotado, devuelve ceros (como `arbitrary::Unstructured`).
///
/// Las elecciones que violan la política son **raras** (1 de 16): con muchas fuentes de rechazo
/// independientes, elegirlas al azar haría que casi ningún escenario se concediera y la mitad
/// "nunca concede de más" de las invariantes no se ejercitaría.
struct Bytes<'a> {
    data: &'a [u8],
}

impl Bytes<'_> {
    fn byte(&mut self) -> u8 {
        match self.data.split_first() {
            Some((first, rest)) => {
                self.data = rest;
                *first
            }
            None => 0,
        }
    }

    fn flag(&mut self) -> bool {
        self.byte() & 1 == 1
    }

    /// Verdadero 1 de cada 16 veces; con los bytes agotados (ceros), falso.
    fn rare(&mut self) -> bool {
        self.byte() % 16 == 15
    }

    /// Permitido 7 de cada 8 veces (con bytes agotados, permitido).
    fn likely(&mut self) -> bool {
        self.byte() % 8 != 7
    }

    /// Entero en `0..n` (`n > 0`).
    fn below(&mut self, n: usize) -> usize {
        usize::from(self.byte()) % n
    }

    fn pick<'s>(&mut self, items: &[&'s str]) -> &'s str {
        items[self.below(items.len())]
    }

    /// Texto de hasta `max` bytes; si `rare`, demasiado largo o con NUL.
    fn text(&mut self, max: usize) -> String {
        let len = self.below(max + 1);
        let mut text = String::new();
        // Mezcla caracteres de 1 y 2 bytes sin pasar de `len` bytes.
        for c in ['x', 'ñ'].into_iter().cycle() {
            if text.len() + c.len_utf8() > len {
                break;
            }
            text.push(c);
        }
        if self.rare() {
            text.push_str(if self.flag() { "\0" } else { "xxxxxxxxxxxxxxxx" });
        }
        text
    }

    /// Cantidad en `0..=normal`; si `rare`, por encima.
    fn count(&mut self, normal: usize) -> usize {
        let n = self.below(normal + 1);
        if self.rare() { n + normal + 1 } else { n }
    }
}

const VOLUMES: [&str; 3] = ["data", "logs", "cache"];
const ENV: [&str; 3] = ["LANG", "TZ", "HOME"];
const TOOLS: [&str; 3] = ["finance.get_invoice", "github.create_issue", "crm.search"];
const RUNTIMES: [&str; 3] = ["python", "javascript", "ruby"];
/// Rutas que chocan entre sí y con `/runtime` (las tres últimas, solo con `rare`).
const GUESTS: [&str; 8] = [
    "/data",
    "/work",
    "/out",
    "/data/in",
    "/runtimes",
    "/runtime",
    "/runtime/lib",
    "/work/tmp",
];
const FILES: [&str; 3] = ["a.txt", "dir/b.txt", "c"];

/// Política y petición generadas. Mismos bytes ⇒ mismo escenario (reproducible).
#[derive(Debug, Clone)]
pub struct Scenario {
    pub policy: SandboxPolicy,
    pub request: ExecutionRequest,
}

impl Scenario {
    pub fn from_bytes(data: &[u8]) -> Self {
        let mut bytes = Bytes { data };
        let policy = policy(&mut bytes);
        let request = request(&mut bytes);
        Self { policy, request }
    }

    pub fn decide(&self) -> Decision {
        self.policy.authorize(&self.request)
    }
}

fn base_limits() -> (ResourceLimits, ResourceLimits) {
    let defaults = ResourceLimits {
        memory_bytes: 16 << 20,
        fuel: 1_000_000,
        wall_time: Duration::from_secs(1),
        output_bytes: 64 << 10,
        disk_bytes: 1 << 20,
        tool_calls: 4,
    };
    let ceiling = ResourceLimits {
        memory_bytes: 64 << 20,
        fuel: 10_000_000,
        wall_time: Duration::from_secs(5),
        output_bytes: 1 << 20,
        disk_bytes: 8 << 20,
        tool_calls: 16,
    };
    (defaults, ceiling)
}

fn policy(bytes: &mut Bytes<'_>) -> SandboxPolicy {
    let (defaults, ceiling) = base_limits();
    let limits = LimitPolicy::new(defaults, ceiling).unwrap_or_else(|_| unreachable!("límites base válidos"));
    let mut policy = SandboxPolicy::deny_all(limits).with_input_limits(InputLimits {
        max_args: 4,
        max_arg_bytes: 8,
        max_stdin_bytes: 16,
        max_files: 2,
        max_files_bytes: 24,
        max_source_bytes: 16,
    });
    for name in VOLUMES {
        if bytes.likely() {
            let access = if bytes.flag() {
                Access::ReadWrite
            } else {
                Access::ReadOnly
            };
            policy = policy.allow_volume(volume(name), access);
        }
    }
    if bytes.likely() {
        policy = policy.allow_workspace();
    }
    for name in ENV {
        if bytes.likely() {
            policy = policy.allow_env(env(name));
        }
    }
    if bytes.likely() {
        policy = policy.allow_wall_clock();
    }
    if bytes.likely() {
        policy = policy.allow_random();
    }
    for name in TOOLS {
        if bytes.likely() {
            policy = policy.allow_tool(tool(name));
        }
    }
    for name in RUNTIMES {
        if bytes.likely() {
            policy = policy.allow_runtime(runtime(name));
        }
    }
    policy
}

fn request(bytes: &mut Bytes<'_>) -> ExecutionRequest {
    let program = if bytes.flag() {
        let runtime = runtime(bytes.pick(&RUNTIMES));
        let source = if bytes.rare() {
            String::new()
        } else {
            bytes.text(15) + "x"
        };
        Program::Script(Script {
            runtime,
            source: SourceCode::new(source.into_bytes()),
        })
    } else {
        Program::Module(
            ModuleDigest::parse(&"a".repeat(64)).unwrap_or_else(|_| unreachable!("digest válido")),
        )
    };
    let args = (0..bytes.count(4)).map(|_| bytes.text(8)).collect();
    let stdin = vec![b'x'; bytes.count(16)];
    let files: FileSet = (0..bytes.count(1))
        .map(|_| (relative(bytes.pick(&FILES)), vec![b'x'; bytes.count(12)]))
        .collect();
    ExecutionRequest {
        principal: Principal {
            tenant: TenantId::parse("acme").unwrap_or_else(|_| unreachable!("tenant válido")),
            subject: Subject::parse("agent").unwrap_or_else(|_| unreachable!("sujeto válido")),
        },
        correlation: None,
        program,
        args,
        stdin,
        files,
        capabilities: capabilities(bytes),
        limits: limit_request(bytes),
    }
}

/// Ruta del invitado: casi siempre de las cinco primeras; con `rare`, también las reservadas.
fn guest_choice(bytes: &mut Bytes<'_>) -> GuestPath {
    let span = if bytes.rare() { GUESTS.len() } else { 5 };
    guest(GUESTS[bytes.below(span)])
}

fn capabilities(bytes: &mut Bytes<'_>) -> CapabilityRequest {
    let mounts = (0..bytes.count(1))
        .map(|_| Mount {
            volume: volume(bytes.pick(&VOLUMES)),
            guest: guest_choice(bytes),
            access: if bytes.flag() {
                Access::ReadWrite
            } else {
                Access::ReadOnly
            },
        })
        .collect();
    let workspace = bytes.flag().then(|| guest_choice(bytes));
    let mut env_vars = BTreeMap::new();
    for _ in 0..bytes.count(1) {
        let name = env(bytes.pick(&ENV));
        let value = EnvValue::parse(&name, "v").unwrap_or_else(|_| unreachable!("valor válido"));
        env_vars.insert(name, value);
    }
    CapabilityRequest {
        mounts,
        workspace,
        env: env_vars,
        wall_clock: bytes.flag(),
        random: bytes.flag(),
        tools: (0..bytes.count(1)).map(|_| tool(bytes.pick(&TOOLS))).collect(),
    }
}

fn limit_request(bytes: &mut Bytes<'_>) -> LimitRequest {
    let (defaults, ceiling) = base_limits();
    let mut pick = |kind: LimitKind| {
        if bytes.rare() {
            match bytes.below(3) {
                0 => Some(0),
                1 => Some(ceiling.get(kind) + 1),
                _ => Some(u64::MAX),
            }
        } else {
            match bytes.below(3) {
                0 => Some(defaults.get(kind)),
                1 => Some(ceiling.get(kind)),
                _ => None,
            }
        }
    };
    LimitRequest {
        memory_bytes: pick(LimitKind::Memory),
        fuel: pick(LimitKind::Fuel),
        wall_time: pick(LimitKind::WallTime).map(Duration::from_millis),
        output_bytes: pick(LimitKind::Output),
        disk_bytes: pick(LimitKind::Disk),
        tool_calls: pick(LimitKind::ToolCalls),
    }
}

fn volume(raw: &str) -> VolumeName {
    VolumeName::parse(raw).unwrap_or_else(|_| unreachable!("volumen del alfabeto válido"))
}

fn env(raw: &str) -> EnvName {
    EnvName::parse(raw).unwrap_or_else(|_| unreachable!("variable del alfabeto válida"))
}

fn tool(raw: &str) -> ToolName {
    ToolName::parse(raw).unwrap_or_else(|_| unreachable!("herramienta del alfabeto válida"))
}

fn runtime(raw: &str) -> RuntimeName {
    RuntimeName::parse(raw).unwrap_or_else(|_| unreachable!("runtime del alfabeto válido"))
}

fn guest(raw: &str) -> GuestPath {
    GuestPath::parse(raw).unwrap_or_else(|_| unreachable!("ruta del alfabeto válida"))
}

fn relative(raw: &str) -> RelativePath {
    RelativePath::parse(raw).unwrap_or_else(|_| unreachable!("ruta del alfabeto válida"))
}

#[cfg(test)]
mod properties {
    use proptest::prelude::*;

    use super::*;

    /// Misma política de límites y entrada, pero con todo el alfabeto permitido.
    fn widened(policy: &SandboxPolicy) -> SandboxPolicy {
        let mut wide = SandboxPolicy::deny_all(*policy.limits())
            .with_input_limits(policy.input_limits())
            .allow_workspace()
            .allow_wall_clock()
            .allow_random();
        for name in VOLUMES {
            wide = wide.allow_volume(volume(name), Access::ReadWrite);
        }
        for name in ENV {
            wide = wide.allow_env(env(name));
        }
        for name in TOOLS {
            wide = wide.allow_tool(tool(name));
        }
        for name in RUNTIMES {
            wide = wide.allow_runtime(runtime(name));
        }
        wide
    }

    fn asks_for_capabilities(request: &ExecutionRequest) -> bool {
        let caps = &request.capabilities;
        !caps.mounts.is_empty()
            || caps.workspace.is_some()
            || !caps.env.is_empty()
            || caps.wall_clock
            || caps.random
            || !caps.tools.is_empty()
            || matches!(request.program, Program::Script(_))
    }

    /// Cadenas con las piezas que suelen romper un normalizador de rutas.
    fn tricky_path() -> impl Strategy<Value = String> {
        prop::collection::vec(
            prop::sample::select(vec![
                "/", "//", ".", "..", "runtime", "runtimes", "a", "ñ", "\\", "\0", " ", "%2e",
            ]),
            0..12,
        )
        .prop_map(|parts| parts.concat())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]

        #[test]
        fn every_decision_satisfies_the_invariants(data in prop::collection::vec(any::<u8>(), 0..96)) {
            let scenario = Scenario::from_bytes(&data);
            let decision = scenario.decide();
            prop_assert_eq!(check_decision(&scenario.policy, &scenario.request, &decision), Ok(()));
        }

        #[test]
        fn the_decision_is_deterministic(data in prop::collection::vec(any::<u8>(), 0..96)) {
            let scenario = Scenario::from_bytes(&data);
            prop_assert_eq!(scenario.decide(), scenario.decide());
        }

        #[test]
        fn widening_the_policy_never_revokes(data in prop::collection::vec(any::<u8>(), 0..96)) {
            let scenario = Scenario::from_bytes(&data);
            if let Ok(narrow) = scenario.decide() {
                let wide = widened(&scenario.policy).authorize(&scenario.request);
                prop_assert_eq!(wide, Ok(narrow));
            }
        }

        #[test]
        fn deny_all_grants_no_capability(data in prop::collection::vec(any::<u8>(), 0..96)) {
            let scenario = Scenario::from_bytes(&data);
            let deny_all = SandboxPolicy::deny_all(*scenario.policy.limits());
            if asks_for_capabilities(&scenario.request) {
                prop_assert!(deny_all.authorize(&scenario.request).is_err());
            }
        }

        #[test]
        fn accepted_guest_paths_are_normalized(raw in tricky_path()) {
            prop_assert_eq!(check_guest_path(&raw), Ok(()));
        }

        #[test]
        fn accepted_relative_paths_cannot_escape(raw in tricky_path()) {
            prop_assert_eq!(check_relative_path(&raw), Ok(()));
        }

        #[test]
        fn arbitrary_strings_never_break_path_parsing(raw in any::<String>()) {
            prop_assert_eq!(check_guest_path(&raw), Ok(()));
            prop_assert_eq!(check_relative_path(&raw), Ok(()));
        }
    }

    /// Si casi nada se concediera, "nunca concede de más" no se estaría probando.
    #[test]
    fn the_generator_exercises_grants_and_denials() {
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state.to_be_bytes()[0]
        };
        let granted = (0..2_000)
            .filter(|_| {
                let data: Vec<u8> = (0..96).map(|_| next()).collect();
                Scenario::from_bytes(&data).decide().is_ok()
            })
            .count();
        assert!((100..1_900).contains(&granted), "concedidos {granted} de 2000");
    }
}
