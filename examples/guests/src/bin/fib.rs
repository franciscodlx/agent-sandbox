//! Cómputo puro: fibonacci ingenuo. Sirve para ver el consumo de combustible.
fn fib(n: u64) -> u64 {
    if n < 2 { n } else { fib(n - 1) + fib(n - 2) }
}

fn main() {
    let n = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(25);
    println!("fib({n}) = {}", fib(n));
}
