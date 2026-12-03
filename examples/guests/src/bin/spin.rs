//! Bucle infinito: lo corta el combustible o el tiempo real.
fn main() {
    println!("girando para siempre…");
    let mut x: u64 = 0;
    loop {
        x = std::hint::black_box(x.wrapping_add(1));
    }
}
