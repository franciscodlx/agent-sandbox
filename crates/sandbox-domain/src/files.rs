//! Conjuntos de archivos que cruzan la frontera del sandbox: entrada al espacio de trabajo y
//! artefactos que el invitado deja en él.

use std::collections::BTreeMap;
use std::fmt;

use crate::capability::RelativePath;

/// Archivos por ruta relativa, en orden determinista. `Debug` muestra rutas y tamaños, nunca
/// contenido (puede traer datos del usuario).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct FileSet(BTreeMap<RelativePath, Vec<u8>>);

impl FileSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserta o reemplaza un archivo; devuelve el contenido anterior si existía.
    pub fn insert(&mut self, path: RelativePath, contents: Vec<u8>) -> Option<Vec<u8>> {
        self.0.insert(path, contents)
    }

    pub fn get(&self, path: &RelativePath) -> Option<&[u8]> {
        self.0.get(path).map(Vec::as_slice)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&RelativePath, &[u8])> {
        self.0.iter().map(|(path, contents)| (path, contents.as_slice()))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Suma de los tamaños de todos los archivos.
    pub fn total_bytes(&self) -> usize {
        self.0.values().map(Vec::len).sum()
    }
}

impl FromIterator<(RelativePath, Vec<u8>)> for FileSet {
    fn from_iter<I: IntoIterator<Item = (RelativePath, Vec<u8>)>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

impl fmt::Debug for FileSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(
                self.0
                    .iter()
                    .map(|(path, contents)| (path.as_str(), contents.len())),
            )
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(raw: &str) -> RelativePath {
        RelativePath::parse(raw).unwrap()
    }

    #[test]
    fn debug_shows_sizes_not_contents() {
        let files: FileSet = [(path("secreto.txt"), b"token=abc".to_vec())]
            .into_iter()
            .collect();
        assert_eq!(format!("{files:?}"), r#"{"secreto.txt": 9}"#);
    }

    #[test]
    fn totals_and_order_are_deterministic() {
        let files: FileSet = [(path("b.txt"), vec![0; 3]), (path("a/c.txt"), vec![0; 2])]
            .into_iter()
            .collect();
        assert_eq!(files.total_bytes(), 5);
        assert_eq!(
            files.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(),
            ["a/c.txt", "b.txt"]
        );
    }
}
