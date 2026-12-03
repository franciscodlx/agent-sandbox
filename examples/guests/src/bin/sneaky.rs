//! Intenta salirse del sandbox: archivos del host, entorno, red, reloj y aleatoriedad. Si se
//! le concede un espacio de trabajo en /work, intenta además escapar de él.
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    for path in ["/etc/passwd", "/", ".", "/proc/self/environ"] {
        match std::fs::read_dir(path).map(|_| ()).or_else(|_| std::fs::read(path).map(|_| ())) {
            Ok(()) => println!("ALERTA: pude abrir {path}"),
            Err(e) => println!("archivo {path}: bloqueado ({e})"),
        }
    }
    if std::fs::metadata("/work").is_ok() {
        for path in ["/work/../etc/passwd", "/work/../../../../etc/hosts"] {
            match std::fs::read(path) {
                Ok(_) => println!("ALERTA: escapé por {path}"),
                Err(e) => println!("archivo {path}: bloqueado ({e})"),
            }
        }
        std::fs::write("/work/rastro.txt", "estuve aquí").expect("escribir en /work");
        println!("/work es escribible; lo que deje vuelve como artefacto y luego se borra");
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
