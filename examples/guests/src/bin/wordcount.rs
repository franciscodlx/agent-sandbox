//! Agente "analista": lee los textos de /data (volumen de solo lectura), usa la configuración
//! que recibió en su espacio de trabajo y deja un informe en /work como artefacto.
use std::collections::BTreeMap;
use std::fs;

fn main() {
    let top: usize = fs::read_to_string("/work/config.txt")
        .ok()
        .and_then(|c| c.trim().strip_prefix("top=").and_then(|n| n.parse().ok()))
        .unwrap_or(5);

    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut files = 0;
    for entry in fs::read_dir("/data").expect("/data montado") {
        let path = entry.expect("entrada").path();
        let text = fs::read_to_string(&path).expect("texto");
        files += 1;
        for word in text.split(|c: char| !c.is_alphanumeric()).filter(|w| w.len() > 3) {
            *counts.entry(word.to_lowercase()).or_default() += 1;
        }
    }
    let mut ranking: Vec<_> = counts.into_iter().collect();
    ranking.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));

    let mut report = format!("# Palabras más frecuentes ({files} archivos)\n\n");
    for (word, count) in ranking.iter().take(top) {
        report.push_str(&format!("- {word}: {count}\n"));
    }
    fs::create_dir_all("/work/out").expect("crear /work/out");
    fs::write("/work/out/report.md", &report).expect("escribir informe");
    println!("informe listo: {} palabras distintas", ranking.len());

    match fs::write("/data/pirata.txt", "intento") {
        Ok(()) => println!("ALERTA: pude escribir en /data"),
        Err(e) => println!("escribir en /data: bloqueado ({e})"),
    }
}
