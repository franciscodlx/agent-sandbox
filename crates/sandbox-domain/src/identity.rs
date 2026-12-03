//! Identidad de quien pide la ejecución. Llega del MCP Gateway (ADR 0005, iteración futura):
//! el sandbox nunca la deduce del cuerpo de la petición.

use std::fmt;

use thiserror::Error;

/// Error al interpretar un identificador recibido del exterior.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{kind} inválido: {reason}")]
pub struct InvalidIdentifier {
    pub kind: &'static str,
    pub reason: &'static str,
}

/// Tenant dueño de módulos, políticas y ejecuciones. Todo dato se particiona por tenant.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TenantId(String);

impl TenantId {
    const MAX_LEN: usize = 64;

    pub fn parse(raw: &str) -> Result<Self, InvalidIdentifier> {
        let invalid = |reason| InvalidIdentifier {
            kind: "tenant",
            reason,
        };
        if raw.is_empty() || raw.len() > Self::MAX_LEN {
            return Err(invalid("debe tener entre 1 y 64 caracteres"));
        }
        if !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(invalid("solo admite letras ASCII, dígitos, '-' y '_'"));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TenantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Sujeto (usuario o agente) dentro de un tenant. Solo se usa para auditoría.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Subject(String);

impl Subject {
    const MAX_LEN: usize = 256;

    pub fn parse(raw: &str) -> Result<Self, InvalidIdentifier> {
        let invalid = |reason| InvalidIdentifier {
            kind: "sujeto",
            reason,
        };
        if raw.trim().is_empty() || raw.len() > Self::MAX_LEN {
            return Err(invalid("debe tener entre 1 y 256 bytes y no ser solo espacios"));
        }
        if raw.chars().any(char::is_control) {
            return Err(invalid("no admite caracteres de control"));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Quién pide la ejecución, ya autenticado aguas arriba.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub tenant: TenantId,
    pub subject: Subject,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_accepts_slugs_and_uuids() {
        assert!(TenantId::parse("acme").is_ok());
        assert!(TenantId::parse("0b7c6a2e-4f1d-4c55-9a43-2b0e8f1d9c11").is_ok());
    }

    #[test]
    fn tenant_rejects_separators_that_could_escape_a_partition() {
        for raw in ["", "acme/other", "../acme", "acme tenant", &"a".repeat(65)] {
            assert!(TenantId::parse(raw).is_err(), "{raw:?} debería rechazarse");
        }
    }

    #[test]
    fn subject_rejects_control_characters() {
        assert!(Subject::parse("ana@acme.dev").is_ok());
        assert!(Subject::parse("ana\nfalso: log").is_err());
        assert!(Subject::parse("   ").is_err());
    }
}
