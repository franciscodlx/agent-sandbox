//! Qué se ejecuta: un módulo Wasm subido o un **script** para un runtime de lenguaje (ADR 0011).
//!
//! Un runtime (Python, JavaScript…) es un intérprete compilado a WASI que instala el operador.
//! El agente envía solo código fuente: el intérprete, su biblioteca estándar y la ruta donde
//! aparece el script los decide el operador, bajo [`RUNTIME_ROOT`], una ruta del invitado que
//! ningún montaje del agente puede ocupar.

use std::fmt;
use std::sync::Arc;

use thiserror::Error;

use crate::capability::GuestPath;
use crate::module::ModuleDigest;

/// Raíz reservada a los runtimes dentro del invitado (fuente, biblioteca estándar).
pub const RUNTIME_ROOT: &str = "/runtime";

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("nombre de runtime inválido {0:?}: [a-z][a-z0-9-]{{0,31}}")]
pub struct InvalidRuntime(pub String);

/// Nombre de un runtime instalado por el operador (p. ej. `python`, `javascript`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuntimeName(String);

impl RuntimeName {
    pub fn parse(raw: &str) -> Result<Self, InvalidRuntime> {
        let bytes = raw.as_bytes();
        let valid = !bytes.is_empty()
            && bytes.len() <= 32
            && bytes[0].is_ascii_lowercase()
            && bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
        if valid {
            Ok(Self(raw.to_owned()))
        } else {
            Err(InvalidRuntime(raw.to_owned()))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RuntimeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Código fuente de un script. Puede contener datos o secretos: `Debug` solo muestra el tamaño.
/// Compartido sin copiar entre la petición, la bitácora y el motor.
#[derive(Clone, PartialEq, Eq)]
pub struct SourceCode(Arc<[u8]>);

impl SourceCode {
    pub fn new(bytes: impl Into<Arc<[u8]>>) -> Self {
        Self(bytes.into())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SourceCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SourceCode(<{} bytes>)", self.0.len())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    pub runtime: RuntimeName,
    pub source: SourceCode,
}

/// Lo que pide ejecutar el agente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Program {
    /// Un módulo WASI subido antes (`upload_module`).
    Module(ModuleDigest),
    /// Código fuente para un runtime del operador.
    Script(Script),
}

/// `true` si `path` es la raíz de runtimes o está debajo de ella.
pub fn is_reserved(path: &GuestPath) -> bool {
    path.as_str() == RUNTIME_ROOT
        || path
            .as_str()
            .strip_prefix(RUNTIME_ROOT)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// `true` si `path` choca con la raíz reservada (la contiene o está dentro de ella).
pub fn overlaps_reserved(path: &GuestPath) -> bool {
    is_reserved(path) || RUNTIME_ROOT.starts_with(&format!("{}/", path.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(raw: &str) -> GuestPath {
        GuestPath::parse(raw).unwrap()
    }

    #[test]
    fn runtime_names_are_validated() {
        assert!(RuntimeName::parse("python").is_ok());
        assert!(RuntimeName::parse("node-22").is_ok());
        for raw in ["", "Python", "1py", "py thon", &"a".repeat(33)] {
            assert!(RuntimeName::parse(raw).is_err(), "{raw:?}");
        }
    }

    #[test]
    fn the_runtime_root_cannot_be_shadowed_or_entered() {
        assert!(overlaps_reserved(&path("/runtime")));
        assert!(overlaps_reserved(&path("/runtime/src")));
        assert!(!overlaps_reserved(&path("/runtimes")), "se compara por segmentos");
        assert!(!overlaps_reserved(&path("/work")));
        assert!(is_reserved(&path("/runtime/lib")));
        assert!(!is_reserved(&path("/runtime-x")));
    }

    #[test]
    fn source_code_debug_does_not_leak() {
        let source = SourceCode::new(b"API_KEY='sk-123'".to_vec());
        assert_eq!(format!("{source:?}"), "SourceCode(<16 bytes>)");
    }
}
