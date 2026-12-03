//! Intenta salirse del sandbox: archivos del host, entorno, red, reloj y aleatoriedad.
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    for path in ["/etc/passwd", "/", ".", "/proc/self/environ"] {
        match std::fs::read_dir(path).map(|_| ()).or_else(|_| std::fs::read(path).map(|_| ())) {
            Ok(()) => println!("ALERTA: pude abrir {path}"),
            Err(e) => println!("archivo {path}: bloqueado ({e})"),
        }
    }
    println!("variables de entorno visibles: {}", std::env::vars().count());
    match std::net::TcpStream::connect("1.1.1.1:443") {
        Ok(_) => println!("ALERTA: conexión de red abierta"),
        Err(e) => println!("red: bloqueada ({e})"),
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("reloj").as_secs();
    println!("hora vista por el invitado (epoch s): {now}");
    // RandomState se siembra con `random_get` de WASI.
    let seed = std::hash::BuildHasher::hash_one(&std::collections::hash_map::RandomState::new(), 42u8);
    println!("semilla aleatoria vista por el invitado: {seed:016x}");
}
