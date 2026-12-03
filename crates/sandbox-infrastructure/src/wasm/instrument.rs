//! Instrumentación del módulo para la cuota de disco (ADR 0006).
//!
//! WASI no ofrece un gancho antes de escribir, y una función del host no puede delegar en la
//! implementación WASI original (esta necesita que la llame la instancia del invitado para ver
//! su memoria). Así que se reescribe el módulo al compilarlo:
//!
//! ```text
//! antes:   invitado ──call fd_write──▶ WASI
//! después: invitado ──call $shim──▶ agent_sandbox::admit_write(fd, iovs, n)   (puede interrumpir)
//!                               └─▶ WASI fd_write   (la importación original, intacta)
//! ```
//!
//! Los shims viven dentro del módulo, así que WASI sigue recibiendo la llamada desde la
//! instancia del invitado. Es la misma idea con la que Wasmtime instrumenta el combustible.
//!
//! Reescritura: se añaden las importaciones de [`HostFn`] al final (los índices de las funciones
//! definidas se corren), sus tipos al final y un shim por cada importación instrumentada; toda
//! referencia a la importación original pasa al shim. Las secciones personalizadas (nombres,
//! productores) se descartan: sus índices quedarían desfasados.

use std::collections::HashMap;

use wasm_encoder::reencode::{self, Reencode};
use wasm_encoder::{
    CodeSection, EntityType, Function, FunctionSection, ImportSection, Instruction, TypeSection, ValType,
};
use wasmparser::{CompositeInnerType, Parser, Payload, TypeRef};

/// Módulo de importación con las funciones de contabilidad del sandbox.
pub(crate) const HOST_MODULE: &str = "agent_sandbox";

const WASI: &str = "wasi_snapshot_preview1";

/// Funciones del host que llaman los shims. Se importan en este orden, tras las originales.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostFn {
    /// `(fd, iovs, iovs_len) -> ()`: admite los bytes de un `fd_write`/`fd_pwrite` o interrumpe.
    AdmitWrite,
    /// `() -> ()`: mide tras una operación que puede agrandar archivos y, si se pasó, interrumpe.
    VerifyDisk,
    /// `(fd) -> ()`: el descriptor `fd` va a cerrarse o a ser reemplazado.
    FdReplaced,
}

impl HostFn {
    pub(crate) const ALL: [HostFn; 3] = [HostFn::AdmitWrite, HostFn::VerifyDisk, HostFn::FdReplaced];

    pub(crate) fn name(self) -> &'static str {
        match self {
            HostFn::AdmitWrite => "admit_write",
            HostFn::VerifyDisk => "verify_disk",
            HostFn::FdReplaced => "fd_replaced",
        }
    }

    fn params(self) -> &'static [ValType] {
        match self {
            HostFn::AdmitWrite => &[ValType::I32, ValType::I32, ValType::I32],
            HostFn::VerifyDisk => &[],
            HostFn::FdReplaced => &[ValType::I32],
        }
    }

    /// Posición entre las importaciones añadidas.
    fn offset(self) -> u32 {
        match self {
            HostFn::AdmitWrite => 0,
            HostFn::VerifyDisk => 1,
            HostFn::FdReplaced => 2,
        }
    }
}

/// Cuántas importaciones de función añade la instrumentación.
const ADDED: u32 = 3;

/// Qué hace el shim alrededor de la importación original.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hook {
    /// Antes de delegar, llamar a `host` con estos parámetros del shim.
    Before { host: HostFn, args: &'static [u32] },
    /// Después de delegar, llamar a `host` (sin parámetros).
    After { host: HostFn },
}

/// Funciones WASI instrumentadas y su número de parámetros esperado (todas devuelven errno).
const TARGETS: [(&str, Hook, usize); 6] = [
    (
        "fd_write",
        Hook::Before {
            host: HostFn::AdmitWrite,
            args: &[0, 1, 2],
        },
        4,
    ),
    (
        "fd_pwrite",
        Hook::Before {
            host: HostFn::AdmitWrite,
            args: &[0, 1, 2],
        },
        5,
    ),
    (
        "fd_allocate",
        Hook::After {
            host: HostFn::VerifyDisk,
        },
        3,
    ),
    (
        "fd_filestat_set_size",
        Hook::After {
            host: HostFn::VerifyDisk,
        },
        2,
    ),
    // Cerrar o reemplazar stdout/stderr podría colar un archivo en el fd 1/2, exento de cuota.
    (
        "fd_close",
        Hook::Before {
            host: HostFn::FdReplaced,
            args: &[0],
        },
        1,
    ),
    (
        "fd_renumber",
        Hook::Before {
            host: HostFn::FdReplaced,
            args: &[1],
        },
        2,
    ),
];

/// Importación instrumentada.
#[derive(Debug, Clone, Copy)]
struct Target {
    func_index: u32,
    type_index: u32,
    params: u32,
    hook: Hook,
}

/// Lo que se sabe del módulo antes de reescribirlo.
#[derive(Debug, Default)]
pub(crate) struct Analysis {
    /// `(módulo, nombre)` de todas las importaciones originales (de cualquier tipo).
    pub(crate) imports: Vec<(String, String)>,
    imported_funcs: u32,
    types: u32,
    defined_funcs: u32,
    targets: Vec<Target>,
}

/// Recorre el módulo una vez (validando el formato binario) sin reescribirlo.
pub(crate) fn analyze(bytes: &[u8]) -> Result<Analysis, wasmparser::BinaryReaderError> {
    let mut analysis = Analysis::default();
    // Firma (parámetros, resultados) de cada índice de tipo; `None` si no es función.
    let mut signatures: Vec<Option<(usize, usize)>> = Vec::new();
    for payload in Parser::new(0).parse_all(bytes) {
        match payload? {
            Payload::TypeSection(section) => {
                for group in section {
                    for sub in group?.into_types() {
                        signatures.push(match &sub.composite_type.inner {
                            CompositeInnerType::Func(f) => Some((f.params().len(), f.results().len())),
                            _ => None,
                        });
                    }
                }
            }
            Payload::ImportSection(section) => {
                for import in section.into_imports() {
                    let import = import?;
                    analysis
                        .imports
                        .push((import.module.to_owned(), import.name.to_owned()));
                    let TypeRef::Func(type_index) = import.ty else {
                        continue;
                    };
                    let target = TARGETS
                        .iter()
                        .find(|(name, ..)| import.module == WASI && import.name == *name);
                    if let Some(&(_, hook, params)) = target {
                        // Firma inesperada: no se instrumenta y el enlace con WASI la rechazará.
                        let signature = usize::try_from(type_index)
                            .ok()
                            .and_then(|i| signatures.get(i).copied().flatten());
                        if signature == Some((params, 1)) {
                            analysis.targets.push(Target {
                                func_index: analysis.imported_funcs,
                                type_index,
                                params: u32::try_from(params).unwrap_or(u32::MAX),
                                hook,
                            });
                        }
                    }
                    analysis.imported_funcs += 1;
                }
            }
            Payload::FunctionSection(section) => analysis.defined_funcs = section.count(),
            _ => {}
        }
    }
    analysis.types = u32::try_from(signatures.len()).unwrap_or(u32::MAX);
    Ok(analysis)
}

/// Reescribe el módulo según `analysis`. Sin importaciones a instrumentar, lo devuelve igual.
pub(crate) fn rewrite(bytes: &[u8], analysis: &Analysis) -> Result<Vec<u8>, String> {
    if analysis.targets.is_empty() {
        return Ok(bytes.to_vec());
    }
    let first_shim = analysis.imported_funcs + ADDED + analysis.defined_funcs;
    let shim_of = analysis
        .targets
        .iter()
        .zip(first_shim..)
        .map(|(target, shim)| (target.func_index, shim))
        .collect();
    let mut rewriter = Rewriter { analysis, shim_of };
    let mut module = wasm_encoder::Module::new();
    rewriter
        .parse_core_module(&mut module, Parser::new(0), bytes)
        .map_err(|error| error.to_string())?;
    Ok(module.finish())
}

struct Rewriter<'a> {
    analysis: &'a Analysis,
    /// Índice de importación instrumentada → índice de su shim.
    shim_of: HashMap<u32, u32>,
}

impl Rewriter<'_> {
    fn host_index(&self, host: HostFn) -> u32 {
        self.analysis.imported_funcs + host.offset()
    }

    fn shim(&self, target: &Target) -> Function {
        let mut body = Function::new([]);
        let pass_args = |body: &mut Function| {
            for param in 0..target.params {
                body.instruction(&Instruction::LocalGet(param));
            }
        };
        match target.hook {
            Hook::Before { host, args } => {
                for &arg in args {
                    body.instruction(&Instruction::LocalGet(arg));
                }
                body.instruction(&Instruction::Call(self.host_index(host)));
                pass_args(&mut body);
                body.instruction(&Instruction::Call(target.func_index));
            }
            Hook::After { host } => {
                pass_args(&mut body);
                body.instruction(&Instruction::Call(target.func_index));
                body.instruction(&Instruction::Call(self.host_index(host)));
            }
        }
        body.instruction(&Instruction::End);
        body
    }
}

impl Reencode for Rewriter<'_> {
    type Error = std::convert::Infallible;

    fn function_index(&mut self, func: u32) -> Result<u32, reencode::Error<Self::Error>> {
        Ok(match self.shim_of.get(&func) {
            Some(&shim) => shim,
            None if func >= self.analysis.imported_funcs => func + ADDED,
            None => func,
        })
    }

    fn parse_type_section(
        &mut self,
        types: &mut TypeSection,
        section: wasmparser::TypeSectionReader<'_>,
    ) -> Result<(), reencode::Error<Self::Error>> {
        reencode::utils::parse_type_section(self, types, section)?;
        for host in HostFn::ALL {
            types.ty().function(host.params().iter().copied(), []); // índice `types + offset`
        }
        Ok(())
    }

    fn parse_import_section(
        &mut self,
        imports: &mut ImportSection,
        section: wasmparser::ImportSectionReader<'_>,
    ) -> Result<(), reencode::Error<Self::Error>> {
        reencode::utils::parse_import_section(self, imports, section)?;
        for host in HostFn::ALL {
            imports.import(
                HOST_MODULE,
                host.name(),
                EntityType::Function(self.analysis.types + host.offset()),
            );
        }
        Ok(())
    }

    fn parse_function_section(
        &mut self,
        functions: &mut FunctionSection,
        section: wasmparser::FunctionSectionReader<'_>,
    ) -> Result<(), reencode::Error<Self::Error>> {
        reencode::utils::parse_function_section(self, functions, section)?;
        for target in &self.analysis.targets {
            functions.function(target.type_index);
        }
        Ok(())
    }

    fn parse_code_section(
        &mut self,
        code: &mut CodeSection,
        section: wasmparser::CodeSectionReader<'_>,
    ) -> Result<(), reencode::Error<Self::Error>> {
        reencode::utils::parse_code_section(self, code, section)?;
        for target in &self.analysis.targets {
            code.function(&self.shim(target));
        }
        Ok(())
    }

    fn parse_custom_section(
        &mut self,
        _module: &mut wasm_encoder::Module,
        _section: wasmparser::CustomSectionReader<'_>,
    ) -> Result<(), reencode::Error<Self::Error>> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wat(text: &str) -> Vec<u8> {
        wat::parse_str(text).unwrap()
    }

    const WRITER: &str = r#"(module
      (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (memory (export "memory") 1)
      (table 1 funcref)
      (elem (i32.const 0) $helper)
      (func $helper (result i32) (call $fd_write (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 8)))
      (func (export "_start") (drop (call $helper)) (call $exit (i32.const 0))))"#;

    #[test]
    fn writes_are_routed_through_a_shim_and_the_result_is_valid() {
        let original = wat(WRITER);
        let analysis = analyze(&original).unwrap();
        assert_eq!(analysis.targets.len(), 1);

        let rewritten = rewrite(&original, &analysis).unwrap();
        wasmparser::Validator::new().validate_all(&rewritten).unwrap();
        let after = analyze(&rewritten).unwrap();
        for host in HostFn::ALL {
            assert!(after.imports.contains(&(HOST_MODULE.into(), host.name().into())));
        }
        assert_eq!(
            after.defined_funcs,
            analysis.defined_funcs + 1,
            "un shim por importación instrumentada"
        );
    }

    #[test]
    fn host_function_offsets_match_their_import_order() {
        for (position, host) in HostFn::ALL.into_iter().enumerate() {
            assert_eq!(host.offset() as usize, position);
        }
        assert_eq!(ADDED as usize, HostFn::ALL.len());
    }

    #[test]
    fn modules_without_file_writes_are_left_untouched() {
        let original = wat(r#"(module (memory (export "memory") 1) (func (export "_start")))"#);
        let analysis = analyze(&original).unwrap();
        assert_eq!(rewrite(&original, &analysis).unwrap(), original);
    }

    #[test]
    fn unexpected_signatures_are_not_instrumented() {
        let original = wat(
            r#"(module (import "wasi_snapshot_preview1" "fd_write" (func (param i32) (result i32)))
                       (memory (export "memory") 1) (func (export "_start")))"#,
        );
        assert!(analyze(&original).unwrap().targets.is_empty());
    }

    #[test]
    fn text_and_garbage_are_rejected() {
        assert!(analyze(b"(module)").is_err());
        assert!(analyze(b"\0asm\x01\0\0\0\xff").is_err());
    }
}
