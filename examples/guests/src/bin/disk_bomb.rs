//! Llena el disco escribiendo sin parar en el espacio de trabajo: lo corta la cuota de disco.
use std::io::Write;

fn main() {
    let mut file = std::fs::File::create("/work/bomba.bin").expect("crear archivo");
    let block = vec![0u8; 1024 * 1024];
    for mib in 1.. {
        file.write_all(&block).expect("escribir");
        println!("escritos {mib} MiB");
    }
}
