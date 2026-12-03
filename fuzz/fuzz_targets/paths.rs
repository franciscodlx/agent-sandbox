//! Cadenas arbitrarias como rutas: lo aceptado está normalizado, no escapa ni pisa `/runtime`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sandbox_domain::invariants::{check_guest_path, check_relative_path};

fuzz_target!(|data: &[u8]| {
    let raw = String::from_utf8_lossy(data);
    if let Err(broken) = check_guest_path(&raw) {
        panic!("GuestPath {raw:?}: {broken}");
    }
    if let Err(broken) = check_relative_path(&raw) {
        panic!("RelativePath {raw:?}: {broken}");
    }
});
