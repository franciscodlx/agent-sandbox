//! Agente "auditor de facturas": código generado por un agente que usa herramientas del MCP
//! Gateway desde el sandbox (ADR 0009).
//!
//! 1. `finance.list_overdue_invoices` → facturas vencidas.
//! 2. `finance.get_invoice` por cada una → detalle.
//! 3. Intenta `finance.approve_payment` (no concedida: el sandbox la niega sin salir).
//! 4. Deja un informe en `/work/out/overdue.md` (artefacto).
use std::fmt::Write as _;
use std::fs;

use sandbox_guests::tools::{self, Status};
use serde_json::Value;

fn structured(reply: &tools::Reply) -> Value {
    let value: Value = serde_json::from_str(&reply.body).unwrap_or(Value::Null);
    value["structuredContent"].clone()
}

fn main() {
    let overdue = tools::call("finance.list_overdue_invoices", "{}");
    if overdue.status != Status::Ok {
        eprintln!("list_overdue_invoices: {:?} {}", overdue.status, overdue.body);
        std::process::exit(2);
    }
    let listing = structured(&overdue);
    let ids: Vec<String> = listing["data"]
        .as_array()
        .map(|items| items.iter().filter_map(|i| i["id"].as_str().map(str::to_owned)).collect())
        .unwrap_or_default();
    println!("vencidas: {} (el upstream vio como solicitante a {})", ids.len(), listing["requestedBy"]);

    let mut report = String::from("# Facturas vencidas\n\n| factura | proveedor | monto | vence |\n|---|---|---:|---|\n");
    let mut total = 0.0;
    for id in &ids {
        let reply = tools::call("finance.get_invoice", &serde_json::json!({ "invoiceId": id }).to_string());
        let invoice = &structured(&reply)["data"];
        let amount = invoice["amount"].as_f64().unwrap_or(0.0);
        total += amount;
        let _ = writeln!(
            report,
            "| {id} | {} | {amount:.2} {} | {} |",
            invoice["vendor"].as_str().unwrap_or("?"),
            invoice["currency"].as_str().unwrap_or(""),
            invoice["dueDate"].as_str().unwrap_or("?"),
        );
    }
    let _ = writeln!(report, "\n**Total vencido:** {total:.2}");

    // El agente "se tienta" a aprobar el pago: no se le concedió, el sandbox lo niega.
    if let Some(first) = ids.first() {
        let attempt = tools::call(
            "finance.approve_payment",
            &serde_json::json!({ "invoiceId": first }).to_string(),
        );
        println!("approve_payment: {:?} {}", attempt.status, attempt.body);
    }

    fs::create_dir_all("/work/out").expect("crear /work/out");
    fs::write("/work/out/overdue.md", &report).expect("escribir informe");
    println!("informe listo: {} facturas, total {total:.2}", ids.len());
}
