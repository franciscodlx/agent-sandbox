//! Capacidades: lo único que un módulo puede tocar fuera de su memoria lineal (ADR 0003).
//!
//! Un módulo WebAssembly no tiene autoridad ambiental: sin una capacidad concedida no ve
//! archivos, variables de entorno, reloj real, aleatoriedad real ni herramientas. Aquí se
//! modela lo que se **pide**; [`crate::policy`] decide lo que se **concede**.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InvalidCapability {
    #[error("ruta de invitado inválida {path:?}: {reason}")]
    GuestPath { path: String, reason: &'static str },
    #[error("nombre de volumen inválido {0:?}: [a-z0-9][a-z0-9_-]{{0,62}}")]
    Volume(String),
    #[error("nombre de variable de entorno inválido {0:?}: [A-Za-z_][A-Za-z0-9_]{{0,127}}")]
    EnvName(String),
    #[error("valor de {0} inválido: no admite NUL y tiene máximo 4096 bytes")]
    EnvValue(String),
    #[error("nombre de herramienta inválido {0:?}: [A-Za-z0-9_.-]{{1,128}}")]
    Tool(String),
    #[error("ruta relativa inválida {path:?}: {reason}")]
    RelativePath { path: String, reason: &'static str },
}

/// Ruta absoluta **dentro** del sandbox donde se monta un volumen (p. ej. `/workspace`).
///
/// Normalizada por construcción: sin `.`, `..`, segmentos vacíos ni NUL. Así dos rutas
/// iguales se escriben igual y el solapamiento se puede decidir comparando segmentos.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GuestPath(String);

impl GuestPath {
    const MAX_LEN: usize = 255;

    pub fn parse(raw: &str) -> Result<Self, InvalidCapability> {
        let invalid = |reason| InvalidCapability::GuestPath {
            path: raw.to_owned(),
            reason,
        };
        let Some(rest) = raw.strip_prefix('/') else {
            return Err(invalid("debe ser absoluta"));
        };
        if raw.len() > Self::MAX_LEN {
            return Err(invalid("máximo 255 bytes"));
        }
        if rest.is_empty() {
            return Err(invalid("montar en '/' ocultaría el resto de montajes"));
        }
        if raw.contains('\0') || raw.contains('\\') {
            return Err(invalid("no admite NUL ni '\\'"));
        }
        if rest.split('/').any(|segment| matches!(segment, "" | "." | "..")) {
            return Err(invalid("no admite segmentos vacíos, '.' ni '..'"));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn segments(&self) -> impl Iterator<Item = &str> {
        self.0[1..].split('/')
    }

    /// `true` si una ruta contiene a la otra (o son iguales): montajes ambiguos.
    pub fn overlaps(&self, other: &GuestPath) -> bool {
        self.segments().zip(other.segments()).all(|(a, b)| a == b)
    }
}

impl fmt::Display for GuestPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Ruta **relativa** de un archivo dentro del espacio de trabajo (p. ej. `src/main.py`).
///
/// Normalizada como [`GuestPath`]: sin `..`, `.`, segmentos vacíos, NUL ni `\`. Unida a la
/// raíz del espacio de trabajo nunca puede salir de él.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RelativePath(String);

impl RelativePath {
    const MAX_LEN: usize = 255;
    const MAX_DEPTH: usize = 16;

    pub fn parse(raw: &str) -> Result<Self, InvalidCapability> {
        let invalid = |reason| InvalidCapability::RelativePath {
            path: raw.to_owned(),
            reason,
        };
        if raw.is_empty() || raw.len() > Self::MAX_LEN {
            return Err(invalid("debe tener entre 1 y 255 bytes"));
        }
        if raw.starts_with('/') {
            return Err(invalid("debe ser relativa"));
        }
        if raw.contains('\0') || raw.contains('\\') {
            return Err(invalid("no admite NUL ni '\\'"));
        }
        if raw.split('/').any(|segment| matches!(segment, "" | "." | "..")) {
            return Err(invalid("no admite segmentos vacíos, '.' ni '..'"));
        }
        if raw.split('/').count() > Self::MAX_DEPTH {
            return Err(invalid("máximo 16 niveles"));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Segmentos de la ruta, para unirla a un directorio del host componente a componente.
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }
}

impl fmt::Display for RelativePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Volumen con nombre que la política conoce. El host decide a qué directorio real
/// corresponde; el agente nunca envía rutas del host.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VolumeName(String);

impl VolumeName {
    pub fn parse(raw: &str) -> Result<Self, InvalidCapability> {
        let bytes = raw.as_bytes();
        let valid = !bytes.is_empty()
            && bytes.len() <= 63
            && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
            && bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-');
        if valid {
            Ok(Self(raw.to_owned()))
        } else {
            Err(InvalidCapability::Volume(raw.to_owned()))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for VolumeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Nivel de acceso a un volumen. El orden importa: `ReadOnly < ReadWrite`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Access {
    ReadOnly,
    ReadWrite,
}

impl Access {
    /// `true` si este nivel máximo cubre el nivel pedido.
    pub fn covers(self, requested: Access) -> bool {
        requested <= self
    }
}

impl fmt::Display for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Access::ReadOnly => "ro",
            Access::ReadWrite => "rw",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub volume: VolumeName,
    pub guest: GuestPath,
    pub access: Access,
}

/// Nombre de variable de entorno.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EnvName(String);

impl EnvName {
    pub fn parse(raw: &str) -> Result<Self, InvalidCapability> {
        let bytes = raw.as_bytes();
        let valid = !bytes.is_empty()
            && bytes.len() <= 128
            && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
            && bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_');
        if valid {
            Ok(Self(raw.to_owned()))
        } else {
            Err(InvalidCapability::EnvName(raw.to_owned()))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EnvName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Valor de variable de entorno ya validado.
#[derive(Clone, PartialEq, Eq)]
pub struct EnvValue(String);

impl EnvValue {
    const MAX_LEN: usize = 4096;

    pub fn parse(name: &EnvName, raw: &str) -> Result<Self, InvalidCapability> {
        if raw.len() > Self::MAX_LEN || raw.contains('\0') {
            return Err(InvalidCapability::EnvValue(name.to_string()));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// El valor puede venir del agente y no se audita: `Debug` no lo muestra.
impl fmt::Debug for EnvValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EnvValue(<{} bytes>)", self.0.len())
    }
}

/// Herramienta del MCP Gateway que el módulo podría invocar (calificada, p. ej. `github.create_issue`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ToolName(String);

impl ToolName {
    pub fn parse(raw: &str) -> Result<Self, InvalidCapability> {
        let valid = !raw.is_empty()
            && raw.len() <= 128
            && raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
        if valid {
            Ok(Self(raw.to_owned()))
        } else {
            Err(InvalidCapability::Tool(raw.to_owned()))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ToolName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Capacidades que pide una ejecución. Lo que no se pide no se concede.
///
/// No existe capacidad de red: WASI preview 1 no tiene sockets y el sandbox no los añade.
/// La salida al mundo es solo vía herramientas del gateway, auditadas allí (ADR 0003).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapabilityRequest {
    /// Volúmenes persistentes del tenant, mapeados por el operador.
    pub mounts: Vec<Mount>,
    /// Espacio de trabajo efímero (lectura-escritura, vacío salvo los archivos de entrada,
    /// borrado al terminar) montado en esta ruta.
    pub workspace: Option<GuestPath>,
    pub env: BTreeMap<EnvName, EnvValue>,
    /// Reloj real. Sin él, el reloj del invitado es fijo (ejecución reproducible).
    pub wall_clock: bool,
    /// Aleatoriedad real. Sin ella, el generador es determinista con semilla fija.
    pub random: bool,
    pub tools: BTreeSet<ToolName>,
}

/// Capacidades concedidas tras evaluar la política. Solo la política lo construye.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    mounts: Vec<Mount>,
    workspace: Option<GuestPath>,
    env: BTreeMap<EnvName, EnvValue>,
    wall_clock: bool,
    random: bool,
    tools: BTreeSet<ToolName>,
}

impl Grant {
    pub(crate) fn from_authorized(request: &CapabilityRequest) -> Self {
        Self {
            mounts: request.mounts.clone(),
            workspace: request.workspace.clone(),
            env: request.env.clone(),
            wall_clock: request.wall_clock,
            random: request.random,
            tools: request.tools.clone(),
        }
    }

    /// Sin ninguna capacidad: lo mínimo para ejecutar cómputo puro.
    pub fn none() -> Self {
        Self::from_authorized(&CapabilityRequest::default())
    }

    pub fn mounts(&self) -> &[Mount] {
        &self.mounts
    }

    pub fn workspace(&self) -> Option<&GuestPath> {
        self.workspace.as_ref()
    }

    pub fn env(&self) -> &BTreeMap<EnvName, EnvValue> {
        &self.env
    }

    pub fn wall_clock(&self) -> bool {
        self.wall_clock
    }

    pub fn random(&self) -> bool {
        self.random
    }

    pub fn tools(&self) -> &BTreeSet<ToolName> {
        &self.tools
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(raw: &str) -> GuestPath {
        GuestPath::parse(raw).unwrap()
    }

    #[test]
    fn guest_path_rejects_traversal_and_ambiguity() {
        for raw in [
            "workspace",
            "/",
            "/a/../etc",
            "/a/./b",
            "/a//b",
            "/a/",
            "/a\\b",
            "/a\0b",
        ] {
            assert!(GuestPath::parse(raw).is_err(), "{raw:?} debería rechazarse");
        }
        assert!(GuestPath::parse("/workspace/input").is_ok());
    }

    #[test]
    fn relative_path_cannot_escape_its_root() {
        for raw in [
            "",
            "/etc/passwd",
            "../x",
            "a/../../x",
            "a//b",
            "./a",
            "a/",
            "a\\b",
            "a\0b",
        ] {
            assert!(RelativePath::parse(raw).is_err(), "{raw:?} debería rechazarse");
        }
        assert!(RelativePath::parse(&["a"; 16].join("/")).is_ok());
        assert!(
            RelativePath::parse(&["a"; 17].join("/")).is_err(),
            "demasiado profunda"
        );
        let path = RelativePath::parse("src/main.py").unwrap();
        assert_eq!(path.segments().collect::<Vec<_>>(), ["src", "main.py"]);
    }

    #[test]
    fn overlap_is_decided_per_segment_not_per_prefix() {
        assert!(path("/data").overlaps(&path("/data")));
        assert!(path("/data").overlaps(&path("/data/raw")));
        assert!(path("/data/raw").overlaps(&path("/data")));
        assert!(!path("/data").overlaps(&path("/database")));
        assert!(!path("/a/b").overlaps(&path("/a/c")));
    }

    #[test]
    fn access_levels_are_ordered() {
        assert!(Access::ReadWrite.covers(Access::ReadOnly));
        assert!(Access::ReadOnly.covers(Access::ReadOnly));
        assert!(!Access::ReadOnly.covers(Access::ReadWrite));
    }

    #[test]
    fn names_are_validated() {
        assert!(VolumeName::parse("scratch-1").is_ok());
        assert!(VolumeName::parse("Scratch").is_err());
        assert!(VolumeName::parse("-x").is_err());
        assert!(EnvName::parse("LANG").is_ok());
        assert!(EnvName::parse("1ABC").is_err());
        assert!(EnvName::parse("A=B").is_err());
        assert!(ToolName::parse("github.create_issue").is_ok());
        assert!(ToolName::parse("rm -rf").is_err());
    }

    #[test]
    fn env_value_debug_does_not_leak_content() {
        let name = EnvName::parse("TOKEN").unwrap();
        let value = EnvValue::parse(&name, "secreto").unwrap();
        assert_eq!(format!("{value:?}"), "EnvValue(<7 bytes>)");
        assert!(EnvValue::parse(&name, "a\0b").is_err());
    }
}
