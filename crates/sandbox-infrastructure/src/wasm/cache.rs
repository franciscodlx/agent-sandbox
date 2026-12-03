//! Caché de módulos compilados (ADR 0010).
//!
//! Compilar con Cranelift (más analizar e instrumentar) cuesta milisegundos a segundos; ejecutar
//! un módulo ya compilado, microsegundos. Como los módulos se direccionan por contenido, el
//! digest SHA-256 es una clave perfecta: mismo digest ⇒ mismos bytes ⇒ mismo código compilado.
//!
//! - LRU acotado por número de entradas (0 = sin caché).
//! - Solo se guardan módulos válidos: un rechazo se recalcula (y vuelve a rechazarse).
//! - Los intérpretes de los runtimes se **fijan** (`pin`): no ocupan cupo ni se desalojan
//!   (compilar Python lleva segundos).
//! - Compartida entre tenants: un `Module` es código inmutable, sin estado de ninguna ejecución.
//!   Quien obtiene un acierto ya tenía los mismos bytes.

use std::collections::HashMap;
use std::sync::Mutex;

use metrics::{counter, gauge};
use sandbox_domain::ModuleDigest;
use wasmtime::Module;

#[derive(Debug)]
pub(crate) struct ModuleCache {
    capacity: usize,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    /// Módulo y "reloj" del último uso.
    entries: HashMap<ModuleDigest, (Module, u64)>,
    /// Fuera del LRU: nunca se desalojan.
    pinned: HashMap<ModuleDigest, Module>,
    clock: u64,
}

impl ModuleCache {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            state: Mutex::new(State::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Módulo compilado de `digest`, si está. Cuenta el acierto o el fallo.
    pub(crate) fn get(&self, digest: &ModuleDigest) -> Option<Module> {
        let mut state = self.lock();
        if let Some(module) = state.pinned.get(digest) {
            counter!("sandbox_module_cache_total", "result" => "hit").increment(1);
            return Some(module.clone());
        }
        if self.capacity == 0 {
            return None;
        }
        state.clock += 1;
        let now = state.clock;
        let found = state.entries.get_mut(digest).map(|(module, used)| {
            *used = now;
            module.clone()
        });
        counter!("sandbox_module_cache_total", "result" => if found.is_some() { "hit" } else { "miss" })
            .increment(1);
        found
    }

    /// Guarda `module`; si no hay lugar, descarta el usado hace más tiempo.
    pub(crate) fn insert(&self, digest: ModuleDigest, module: Module) {
        if self.capacity == 0 {
            return;
        }
        let mut state = self.lock();
        state.clock += 1;
        let now = state.clock;
        if !state.entries.contains_key(&digest) && state.entries.len() >= self.capacity {
            let oldest = state
                .entries
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(digest, _)| digest.clone());
            if let Some(oldest) = oldest {
                state.entries.remove(&oldest);
                counter!("sandbox_module_cache_evictions_total").increment(1);
            }
        }
        state.entries.insert(digest, (module, now));
        #[allow(clippy::cast_precision_loss)] // un conteo pequeño: exacto en f64
        gauge!("sandbox_module_cache_entries").set(state.entries.len() as f64);
    }

    /// Guarda `module` fuera del LRU (siempre, aunque la caché esté desactivada).
    pub(crate) fn pin(&self, digest: ModuleDigest, module: Module) {
        let mut state = self.lock();
        state.entries.remove(&digest);
        state.pinned.insert(digest, module);
    }

    #[cfg(test)]
    fn contains(&self, digest: &ModuleDigest) -> bool {
        self.lock().entries.contains_key(digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(c: char) -> ModuleDigest {
        ModuleDigest::parse(&c.to_string().repeat(64)).unwrap()
    }

    fn module() -> Module {
        let engine = wasmtime::Engine::default();
        // Módulo vacío en binario (cabecera + versión): sin el crate `wat` en producción.
        Module::new(&engine, b"\0asm\x01\0\0\0").unwrap()
    }

    #[test]
    fn the_least_recently_used_entry_is_evicted() {
        let cache = ModuleCache::new(2);
        cache.insert(digest('a'), module());
        cache.insert(digest('b'), module());
        assert!(cache.get(&digest('a')).is_some(), "a pasa a ser la más reciente");

        cache.insert(digest('c'), module());

        assert!(cache.contains(&digest('a')));
        assert!(!cache.contains(&digest('b')), "b era la menos usada");
        assert!(cache.contains(&digest('c')));
    }

    #[test]
    fn pinned_modules_survive_eviction_and_a_disabled_cache() {
        let cache = ModuleCache::new(1);
        cache.pin(digest('e'), module());
        cache.insert(digest('a'), module());
        cache.insert(digest('b'), module());
        assert!(cache.get(&digest('e')).is_some());

        let disabled = ModuleCache::new(0);
        disabled.pin(digest('e'), module());
        assert!(disabled.get(&digest('e')).is_some());
    }

    #[test]
    fn capacity_zero_disables_the_cache() {
        let cache = ModuleCache::new(0);
        cache.insert(digest('a'), module());
        assert!(cache.get(&digest('a')).is_none());
    }
}
