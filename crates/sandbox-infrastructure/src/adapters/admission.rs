//! Control de admisión con semáforos (ADR 0010).
//!
//! Dos cupos, en este orden: el del **tenant** y el **global**. Pedir primero el del tenant
//! evita que un tenant que ya está al máximo ocupe además cupos globales mientras espera.
//! La espera total está acotada (`queue_timeout`): pasado ese tiempo se rechaza con
//! [`Overloaded`] y el agente puede reintentar. Una cola sin límite convertiría la sobrecarga en
//! latencia para todos.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use metrics::gauge;
use sandbox_application::ports::{AdmissionControl, AdmissionPermit, Overloaded};
use sandbox_domain::TenantId;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

/// Ajustes de admisión.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionSettings {
    /// Ejecuciones simultáneas en todo el proceso.
    pub max_concurrent: usize,
    /// Cuánto puede esperar una ejecución un cupo antes de rechazarse (0 = no espera).
    pub queue_timeout: Duration,
    /// Máximo por tenant si no tiene uno propio.
    pub default_per_tenant: usize,
    pub per_tenant: BTreeMap<TenantId, usize>,
}

impl Default for AdmissionSettings {
    fn default() -> Self {
        Self {
            max_concurrent: 16,
            queue_timeout: Duration::from_secs(2),
            default_per_tenant: 8,
            per_tenant: BTreeMap::new(),
        }
    }
}

#[derive(Debug)]
pub struct SemaphoreAdmission {
    settings: AdmissionSettings,
    global: Arc<Semaphore>,
    tenants: Mutex<HashMap<TenantId, Arc<Semaphore>>>,
}

impl SemaphoreAdmission {
    pub fn new(settings: AdmissionSettings) -> Self {
        Self {
            global: Arc::new(Semaphore::new(settings.max_concurrent)),
            tenants: Mutex::new(HashMap::new()),
            settings,
        }
    }

    fn tenant_limit(&self, tenant: &TenantId) -> usize {
        self.settings
            .per_tenant
            .get(tenant)
            .copied()
            .unwrap_or(self.settings.default_per_tenant)
    }

    fn tenant_semaphore(&self, tenant: &TenantId) -> Arc<Semaphore> {
        let limit = self.tenant_limit(tenant);
        let mut tenants = self
            .tenants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tenants
            .entry(tenant.clone())
            .or_insert_with(|| Arc::new(Semaphore::new(limit)))
            .clone()
    }
}

/// Espera un permiso hasta `deadline`. `None` si no llegó a tiempo.
async fn acquire(semaphore: Arc<Semaphore>, deadline: Instant) -> Option<OwnedSemaphorePermit> {
    if let Ok(permit) = semaphore.clone().try_acquire_owned() {
        return Some(permit);
    }
    tokio::time::timeout_at(deadline, semaphore.acquire_owned())
        .await
        .ok()?
        .ok()
}

/// Lo que mantiene ocupados los cupos; al soltarse, los libera y actualiza el indicador.
struct Slot {
    _tenant: OwnedSemaphorePermit,
    _global: OwnedSemaphorePermit,
    tenant: String,
}

impl Slot {
    fn new(tenant: OwnedSemaphorePermit, global: OwnedSemaphorePermit, id: &TenantId) -> Self {
        let tenant_label = id.to_string();
        gauge!("sandbox_executions_in_flight", "tenant" => tenant_label.clone()).increment(1.0);
        Self {
            _tenant: tenant,
            _global: global,
            tenant: tenant_label,
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        gauge!("sandbox_executions_in_flight", "tenant" => self.tenant.clone()).decrement(1.0);
    }
}

#[async_trait]
impl AdmissionControl for SemaphoreAdmission {
    async fn admit(&self, tenant: &TenantId) -> Result<AdmissionPermit, Overloaded> {
        let deadline = Instant::now() + self.settings.queue_timeout;
        let tenant_permit =
            acquire(self.tenant_semaphore(tenant), deadline)
                .await
                .ok_or(Overloaded::Tenant {
                    max: self.tenant_limit(tenant),
                })?;
        let global_permit = acquire(self.global.clone(), deadline)
            .await
            .ok_or(Overloaded::Global {
                max: self.settings.max_concurrent,
            })?;
        Ok(AdmissionPermit::new(Slot::new(
            tenant_permit,
            global_permit,
            tenant,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tenant(id: &str) -> TenantId {
        TenantId::parse(id).unwrap()
    }

    fn admission(global: usize, per_tenant: usize, wait_ms: u64) -> SemaphoreAdmission {
        SemaphoreAdmission::new(AdmissionSettings {
            max_concurrent: global,
            queue_timeout: Duration::from_millis(wait_ms),
            default_per_tenant: per_tenant,
            per_tenant: BTreeMap::from([(tenant("vip"), 3)]),
        })
    }

    #[tokio::test]
    async fn a_tenant_at_its_limit_does_not_block_others() {
        let admission = admission(4, 1, 0);
        let _busy = admission.admit(&tenant("acme")).await.unwrap();

        assert_eq!(
            admission.admit(&tenant("acme")).await.unwrap_err(),
            Overloaded::Tenant { max: 1 }
        );
        assert!(admission.admit(&tenant("globex")).await.is_ok());
    }

    #[tokio::test]
    async fn the_global_limit_caps_the_sum_of_tenants() {
        let admission = admission(2, 2, 0);
        let _a = admission.admit(&tenant("acme")).await.unwrap();
        let _b = admission.admit(&tenant("globex")).await.unwrap();

        assert_eq!(
            admission.admit(&tenant("initech")).await.unwrap_err(),
            Overloaded::Global { max: 2 }
        );
    }

    #[tokio::test]
    async fn per_tenant_overrides_apply() {
        let admission = admission(10, 1, 0);
        let _permits: Vec<_> = admit_n(&admission, "vip", 3).await;
        assert!(admission.admit(&tenant("vip")).await.is_err());
    }

    #[tokio::test]
    async fn a_released_slot_admits_a_waiting_execution() {
        let admission = Arc::new(admission(1, 1, 500));
        let first = admission.admit(&tenant("acme")).await.unwrap();
        let waiting = {
            let admission = admission.clone();
            tokio::spawn(async move { admission.admit(&tenant("acme")).await.is_ok() })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(first);
        assert!(waiting.await.unwrap(), "entró al liberarse el cupo");
    }

    async fn admit_n(admission: &SemaphoreAdmission, id: &str, n: usize) -> Vec<AdmissionPermit> {
        let mut permits = Vec::new();
        for _ in 0..n {
            permits.push(admission.admit(&tenant(id)).await.unwrap());
        }
        permits
    }
}
