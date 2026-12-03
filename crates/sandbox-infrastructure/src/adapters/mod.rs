//! Adaptadores de persistencia y utilidades de los puertos.

mod ids;
mod journal;
mod modules;

pub use ids::UuidIds;
pub use journal::JsonlJournal;
pub use modules::{FsModuleRepository, digest_of};
