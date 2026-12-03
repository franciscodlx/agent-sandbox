//! Reserva memoria sin parar: lo corta el límite de memoria.
fn main() {
    let mut blocks: Vec<Vec<u8>> = Vec::new();
    loop {
        blocks.push(vec![1u8; 1024 * 1024]);
        println!("reservados {} MiB", blocks.len());
    }
}
