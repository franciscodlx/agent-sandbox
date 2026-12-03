//! Convenciones de rutas en el host compartidas por los adaptadores.

use std::fmt::Write as _;

use sandbox_domain::TenantId;

/// Nombre del directorio de un tenant: `tenant-<hex del id>`. El hex evita que dos tenants que
/// solo difieren en mayúsculas compartan directorio en sistemas de archivos que no las distinguen.
pub(crate) fn tenant_dir_name(tenant: &TenantId) -> String {
    tenant
        .as_str()
        .bytes()
        .fold(String::from("tenant-"), |mut name, byte| {
            let _ = write!(name, "{byte:02x}"); // escribir en un String no falla
            name
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_dirs_are_case_safe() {
        let lower = tenant_dir_name(&TenantId::parse("acme").unwrap());
        let upper = tenant_dir_name(&TenantId::parse("ACME").unwrap());
        assert_eq!(lower, "tenant-61636d65");
        assert_ne!(lower.to_lowercase(), upper.to_lowercase());
    }
}
