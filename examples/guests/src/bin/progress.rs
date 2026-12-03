//! Trabajo largo que informa su avance: imprime `paso i/N` cada `ms` milisegundos.
//! Uso: `progress [pasos=5] [ms=1000]`. Para `start_run` + `get_run` + `cancel_run` (ADR 0013).
fn main() {
    let mut args = std::env::args().skip(1);
    let steps: u32 = args.next().and_then(|a| a.parse().ok()).unwrap_or(5);
    let ms: u64 = args.next().and_then(|a| a.parse().ok()).unwrap_or(1000);
    for step in 1..=steps {
        std::thread::sleep(std::time::Duration::from_millis(ms));
        println!("paso {step}/{steps}");
    }
    println!("listo");
}
