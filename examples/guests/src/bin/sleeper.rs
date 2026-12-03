//! Espera N ms (por defecto 800) sin gastar CPU: simula trabajo que bloquea en el host (E/S,
//! herramientas). Útil para ver el control de admisión y el límite de tiempo real.
fn main() {
    let ms = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(800);
    std::thread::sleep(std::time::Duration::from_millis(ms));
    println!("dormí {ms} ms");
}
