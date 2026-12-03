//! Identificadores de ejecución aleatorios (UUID v4).

use sandbox_application::ports::IdGenerator;
use sandbox_domain::ExecutionId;

#[derive(Debug, Clone, Copy, Default)]
pub struct UuidIds;

impl IdGenerator for UuidIds {
    fn execution_id(&self) -> ExecutionId {
        let id = uuid::Uuid::new_v4().to_string();
        // Un UUID con guiones cumple [A-Za-z0-9-]{36}.
        ExecutionId::parse(&id).unwrap_or_else(|_| unreachable!("un UUID es un id válido"))
    }
}
