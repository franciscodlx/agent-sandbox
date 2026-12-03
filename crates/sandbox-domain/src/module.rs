//! Módulos WebAssembly direccionados por contenido.

use std::fmt;

use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error(
    "digest inválido: se espera sha256 en hexadecimal minúsculo (64 caracteres), opcionalmente con prefijo 'sha256:'"
)]
pub struct InvalidDigest;

/// Digest SHA-256 del binario del módulo. Es su identidad: mismo contenido, mismo digest.
///
/// El dominio no calcula hashes (eso es IO de infraestructura); solo valida la forma.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ModuleDigest(String);

impl ModuleDigest {
    const PREFIX: &'static str = "sha256:";

    pub fn parse(raw: &str) -> Result<Self, InvalidDigest> {
        let hex = raw.strip_prefix(Self::PREFIX).unwrap_or(raw);
        let well_formed = hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if well_formed {
            Ok(Self(hex.to_owned()))
        } else {
            Err(InvalidDigest)
        }
    }

    /// Hexadecimal sin prefijo (útil como nombre de archivo).
    pub fn hex(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ModuleDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", Self::PREFIX, self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    #[test]
    fn accepts_with_and_without_prefix_and_normalizes() {
        let plain = ModuleDigest::parse(HEX).unwrap();
        let prefixed = ModuleDigest::parse(&format!("sha256:{HEX}")).unwrap();
        assert_eq!(plain, prefixed);
        assert_eq!(plain.to_string(), format!("sha256:{HEX}"));
        assert_eq!(plain.hex(), HEX);
    }

    #[test]
    fn rejects_uppercase_short_and_path_like_values() {
        for raw in [
            &HEX.to_uppercase(),
            &HEX[..63],
            "../../etc/passwd",
            "sha512:abc",
            "",
        ] {
            assert!(ModuleDigest::parse(raw).is_err(), "{raw:?} debería rechazarse");
        }
    }
}
