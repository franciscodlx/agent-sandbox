//! Lee stdin, argumentos y entorno, y responde. Caso feliz.
use std::io::Read;

fn main() {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).expect("stdin");
    let args: Vec<String> = std::env::args().collect();
    let env: Vec<String> = std::env::vars().map(|(k, v)| format!("{k}={v}")).collect();

    println!("hola desde WebAssembly");
    println!("args:  {args:?}");
    println!("env:   {env:?}");
    println!("stdin: {:?}", input.trim().to_uppercase());
}
