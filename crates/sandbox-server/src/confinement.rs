//! Confinamiento del proceso (ADR 0012): `agent-sandbox self-check`.
//!
//! La frontera de aislamiento es Wasm (ADR 0002); el contenedor es la segunda línea. Esta
//! comprobación dice si esa segunda línea está puesta **en el proceso que corre**, no en lo que
//! declara el compose: usuario sin privilegios, ninguna capacidad, `no_new_privs`, filtro
//! seccomp, sistema de archivos raíz de solo lectura y ninguna shell en la imagen. Como la imagen
//! no tiene shell, se ejecuta con `docker exec <contenedor> agent-sandbox self-check`: el proceso
//! nuevo hereda el confinamiento del contenedor.

use std::io::ErrorKind;
use std::path::Path;

/// Lo que `/proc/self/status` dice del proceso.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessStatus {
    /// uid efectivo.
    pub uid: Option<u32>,
    /// Capacidades efectivas (máscara).
    pub cap_eff: Option<u64>,
    pub no_new_privs: Option<bool>,
    /// 0 sin filtro, 1 estricto, 2 filtro BPF.
    pub seccomp: Option<u8>,
}

impl ProcessStatus {
    pub fn parse(status: &str) -> Self {
        let mut parsed = Self::default();
        for line in status.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            match key {
                "Uid" => parsed.uid = value.split_whitespace().nth(1).and_then(|v| v.parse().ok()),
                "CapEff" => parsed.cap_eff = u64::from_str_radix(value, 16).ok(),
                "NoNewPrivs" => parsed.no_new_privs = Some(value == "1"),
                "Seccomp" => parsed.seccomp = value.parse().ok(),
                _ => {}
            }
        }
        parsed
    }
}

/// Una comprobación con su resultado legible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub name: &'static str,
    pub passed: bool,
    pub detail: String,
}

fn check(name: &'static str, passed: bool, detail: String) -> Check {
    Check { name, passed, detail }
}

/// Evalúa el estado del proceso. `rootfs_read_only` y `shell_present` vienen del entorno real.
pub fn evaluate(status: &ProcessStatus, rootfs_read_only: Option<bool>, shell_present: bool) -> Vec<Check> {
    let unknown = || "desconocido".to_owned();
    vec![
        check(
            "usuario sin privilegios",
            status.uid.is_some_and(|uid| uid != 0),
            status.uid.map_or_else(unknown, |uid| format!("uid {uid}")),
        ),
        check(
            "sin capacidades",
            status.cap_eff == Some(0),
            status
                .cap_eff
                .map_or_else(unknown, |caps| format!("CapEff {caps:#018x}")),
        ),
        check(
            "no_new_privs",
            status.no_new_privs == Some(true),
            status
                .no_new_privs
                .map_or_else(unknown, |on| if on { "activo" } else { "inactivo" }.to_owned()),
        ),
        check(
            "filtro seccomp",
            status.seccomp == Some(2),
            match status.seccomp {
                Some(0) => "sin filtro".to_owned(),
                Some(1) => "modo estricto".to_owned(),
                Some(2) => "filtro BPF".to_owned(),
                Some(other) => format!("modo {other}"),
                None => unknown(),
            },
        ),
        check(
            "raíz de solo lectura",
            rootfs_read_only == Some(true),
            match rootfs_read_only {
                Some(true) => "EROFS al escribir".to_owned(),
                Some(false) => "escribible o solo protegida por permisos".to_owned(),
                None => unknown(),
            },
        ),
        check(
            "sin shell en la imagen",
            !shell_present,
            if shell_present {
                "existe /bin/sh"
            } else {
                "no hay /bin/sh"
            }
            .to_owned(),
        ),
    ]
}

/// Confinamiento del proceso actual (solo Linux: lee `/proc/self/status`).
pub fn current() -> Result<Vec<Check>, String> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|e| format!("no puedo leer /proc/self/status (¿no es Linux?): {e}"))?;
    Ok(evaluate(
        &ProcessStatus::parse(&status),
        rootfs_read_only(),
        Path::new("/bin/sh").exists(),
    ))
}

/// Intenta crear un archivo junto al binario: `EROFS` prueba que la raíz es de solo lectura
/// (un `EACCES` solo diría que el usuario no tiene permiso, no que el montaje lo impida).
fn rootfs_read_only() -> Option<bool> {
    let probe = Path::new("/usr/local/bin/.agent-sandbox-self-check");
    match std::fs::File::create(probe) {
        Ok(_) => {
            let _ = std::fs::remove_file(probe);
            Some(false)
        }
        Err(error) if error.kind() == ErrorKind::ReadOnlyFilesystem => Some(true),
        Err(error) if error.kind() == ErrorKind::PermissionDenied => Some(false),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFINED: &str = "Name:\tagent-sandbox\nUid:\t10001\t10001\t10001\t10001\n\
        CapEff:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n";

    #[test]
    fn a_confined_process_passes_every_check() {
        let status = ProcessStatus::parse(CONFINED);
        assert_eq!(
            status,
            ProcessStatus {
                uid: Some(10001),
                cap_eff: Some(0),
                no_new_privs: Some(true),
                seccomp: Some(2),
            }
        );
        assert!(evaluate(&status, Some(true), false).iter().all(|c| c.passed));
    }

    #[test]
    fn each_missing_layer_is_reported() {
        let status = ProcessStatus::parse(
            "Uid:\t1000\t0\t0\t0\nCapEff:\t00000000a80425fb\nNoNewPrivs:\t0\nSeccomp:\t0\n",
        );
        let failed: Vec<_> = evaluate(&status, Some(false), true)
            .into_iter()
            .filter(|c| !c.passed)
            .map(|c| c.name)
            .collect();
        assert_eq!(
            failed,
            [
                "usuario sin privilegios",
                "sin capacidades",
                "no_new_privs",
                "filtro seccomp",
                "raíz de solo lectura",
                "sin shell en la imagen"
            ]
        );
    }

    #[test]
    fn missing_fields_never_pass() {
        let checks = evaluate(&ProcessStatus::parse("Name:\tx\n"), None, false);
        assert!(
            checks
                .iter()
                .filter(|c| c.name != "sin shell en la imagen")
                .all(|c| !c.passed)
        );
    }
}
