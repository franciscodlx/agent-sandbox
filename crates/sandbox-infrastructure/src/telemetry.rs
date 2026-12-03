//! Observabilidad (ADR 0010): logs estructurados, trazas OpenTelemetry (OTLP/HTTP) y métricas
//! Prometheus.
//!
//! - Las métricas de negocio se **derivan de la bitácora** ([`MeteredJournal`]): cada evento que
//!   se audita también se cuenta, así métricas y auditoría no pueden contar historias distintas.
//!   Las de operación (caché de módulos, ejecuciones en curso) las emite el adaptador que las ve.
//! - Etiquetas de baja cardinalidad y acotadas por configuración: tenant, terminación, nombre de
//!   herramienta **concedida**. Un nombre inventado por el invitado (denegado) se cuenta como `-`.
//! - Nunca ids de ejecución, argumentos, salidas ni secretos en métricas o trazas.

use std::time::Duration;

use async_trait::async_trait;
use metrics::{counter, histogram};
pub use metrics_exporter_prometheus::PrometheusHandle;
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder};
use opentelemetry::propagation::Injector;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::SdkTracerProvider;
use sandbox_application::ports::{ExecutionJournal, JournalEntry, PortError};
use sandbox_domain::{LimitKind, Termination};
use thiserror::Error;
use tracing_opentelemetry::OpenTelemetrySpanExt as _;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;
use tracing_subscriber::{EnvFilter, Layer as _};

#[derive(Debug, Error)]
#[error("telemetría: {0}")]
pub struct TelemetryError(String);

/// Cómo se emiten logs y trazas.
#[derive(Debug, Clone)]
pub struct TelemetryConfig {
    pub service_name: String,
    pub json_logs: bool,
    /// Base OTLP/HTTP (p. ej. `http://jaeger:4318`). `None` = sin exportar trazas.
    pub otlp_endpoint: Option<String>,
}

/// Mantener vivo mientras corre el proceso: al soltarlo se vacían las trazas pendientes.
#[derive(Debug)]
pub struct TelemetryGuard {
    provider: Option<SdkTracerProvider>,
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        if let Some(provider) = self.provider.take()
            && let Err(error) = provider.shutdown()
        {
            tracing::warn!(%error, "no se pudieron vaciar las trazas");
        }
    }
}

/// Instala el subscriber global de `tracing` (logs + capa OpenTelemetry si hay endpoint) y el
/// propagador W3C `traceparent`.
pub fn init_tracing(config: &TelemetryConfig) -> Result<TelemetryGuard, TelemetryError> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let fmt = if config.json_logs {
        tracing_subscriber::fmt::layer()
            .json()
            .flatten_event(true)
            .with_current_span(false)
            .boxed()
    } else {
        tracing_subscriber::fmt::layer().compact().boxed()
    };
    opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());

    let (otel, provider) = match &config.otlp_endpoint {
        Some(endpoint) => {
            // El procesador por lotes corre en un hilo propio (fuera de Tokio): cliente bloqueante.
            let exporter = opentelemetry_otlp::SpanExporter::builder()
                .with_http()
                .with_endpoint(format!("{}/v1/traces", endpoint.trim_end_matches('/')))
                .with_timeout(Duration::from_secs(5))
                .build()
                .map_err(|e| TelemetryError(format!("exportador OTLP: {e}")))?;
            let provider = SdkTracerProvider::builder()
                .with_batch_exporter(exporter)
                .with_resource(
                    Resource::builder()
                        .with_service_name(config.service_name.clone())
                        .build(),
                )
                .build();
            let tracer = provider.tracer("agent-sandbox");
            (
                Some(tracing_opentelemetry::layer().with_tracer(tracer)),
                Some(provider),
            )
        }
        None => (None, None),
    };
    tracing_subscriber::registry()
        .with(filter)
        .with(fmt)
        .with(otel)
        .try_init()
        .map_err(|e| TelemetryError(format!("subscriber ya inicializado: {e}")))?;
    Ok(TelemetryGuard { provider })
}

/// Instala el recorder global de Prometheus y devuelve el handle que sirve `/metrics`.
pub fn install_prometheus() -> Result<PrometheusHandle, TelemetryError> {
    // Ejecuciones: de milisegundos (cómputo puro con caché) a minutos (máximo absoluto 15 min).
    let seconds = [
        0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 300.0,
    ];
    PrometheusBuilder::new()
        .set_buckets_for_metric(Matcher::Suffix("_seconds".into()), &seconds)
        .map_err(|e| TelemetryError(e.to_string()))?
        .install_recorder()
        .map_err(|e| TelemetryError(format!("recorder de Prometheus: {e}")))
}

/// Cabeceras W3C (`traceparent`) del span actual, para propagar la traza en llamadas salientes.
pub fn trace_headers() -> Vec<(String, String)> {
    struct Headers(Vec<(String, String)>);
    impl Injector for Headers {
        fn set(&mut self, key: &str, value: String) {
            self.0.push((key.to_owned(), value));
        }
    }
    let context = tracing::Span::current().context();
    let mut headers = Headers(Vec::new());
    opentelemetry::global::get_text_map_propagator(|propagator| {
        propagator.inject_context(&context, &mut headers);
    });
    headers.0
}

/// Decorador de la bitácora: registra el evento y, **si quedó registrado**, lo cuenta.
#[derive(Debug)]
pub struct MeteredJournal<J> {
    inner: J,
}

impl<J> MeteredJournal<J> {
    pub fn new(inner: J) -> Self {
        Self { inner }
    }
}

#[async_trait]
impl<J: ExecutionJournal> ExecutionJournal for MeteredJournal<J> {
    async fn record(&self, entry: JournalEntry) -> Result<(), PortError> {
        let observed = observe(&entry);
        self.inner.record(entry).await?;
        observed.emit();
        Ok(())
    }
}

/// Lo que un evento aporta a las métricas (calculado antes de ceder el evento a la bitácora).
enum Observation {
    Stored {
        tenant: String,
    },
    Denied {
        tenant: String,
    },
    Throttled {
        tenant: String,
        scope: &'static str,
    },
    Finished {
        tenant: String,
        termination: &'static str,
        seconds: f64,
        fuel: u64,
    },
    Tool {
        tenant: String,
        tool: String,
        status: &'static str,
        seconds: Option<f64>,
    },
    Cancelled {
        tenant: String,
        reason: &'static str,
    },
    Nothing,
}

fn observe(entry: &JournalEntry) -> Observation {
    match entry {
        JournalEntry::ModuleStored { principal, .. } => Observation::Stored {
            tenant: principal.tenant.to_string(),
        },
        JournalEntry::Denied { principal, .. } => Observation::Denied {
            tenant: principal.tenant.to_string(),
        },
        JournalEntry::Throttled {
            principal, reason, ..
        } => Observation::Throttled {
            tenant: principal.tenant.to_string(),
            scope: reason.as_str(),
        },
        JournalEntry::Started { .. } => Observation::Nothing,
        JournalEntry::Finished {
            principal, result, ..
        } => {
            let (termination, seconds, fuel) = match result {
                Ok(outcome) => (
                    termination_label(outcome.termination),
                    outcome.usage.wall_time.as_secs_f64(),
                    outcome.usage.fuel_consumed,
                ),
                Err(_) => ("engine_error", 0.0, 0),
            };
            Observation::Finished {
                tenant: principal.tenant.to_string(),
                termination,
                seconds,
                fuel,
            }
        }
        // Solo los negados se cuentan aquí: los concedidos se cuentan al completarse.
        JournalEntry::ToolRequested {
            principal, granted, ..
        } => {
            if *granted {
                Observation::Nothing
            } else {
                Observation::Tool {
                    tenant: principal.tenant.to_string(),
                    tool: "-".into(),
                    status: "denied",
                    seconds: None,
                }
            }
        }
        JournalEntry::CancelRequested {
            principal, reason, ..
        } => Observation::Cancelled {
            tenant: principal.tenant.to_string(),
            reason: reason.as_str(),
        },
        JournalEntry::ToolCompleted {
            principal,
            tool,
            status,
            elapsed,
            ..
        } => Observation::Tool {
            tenant: principal.tenant.to_string(),
            tool: tool.to_string(),
            status: status.as_str(),
            seconds: Some(elapsed.as_secs_f64()),
        },
    }
}

impl Observation {
    fn emit(self) {
        match self {
            Observation::Stored { tenant } => {
                counter!("sandbox_modules_stored_total", "tenant" => tenant).increment(1);
            }
            Observation::Denied { tenant } => {
                counter!("sandbox_policy_denials_total", "tenant" => tenant).increment(1);
            }
            Observation::Throttled { tenant, scope } => {
                counter!("sandbox_admission_rejections_total", "tenant" => tenant, "scope" => scope)
                    .increment(1);
            }
            Observation::Finished {
                tenant,
                termination,
                seconds,
                fuel,
            } => {
                counter!("sandbox_executions_total", "tenant" => tenant.clone(), "termination" => termination)
                    .increment(1);
                histogram!("sandbox_execution_duration_seconds", "tenant" => tenant.clone()).record(seconds);
                counter!("sandbox_fuel_consumed_total", "tenant" => tenant).increment(fuel);
            }
            Observation::Tool {
                tenant,
                tool,
                status,
                seconds,
            } => {
                if let Some(seconds) = seconds {
                    histogram!("sandbox_tool_call_duration_seconds", "tool" => tool.clone()).record(seconds);
                }
                counter!("sandbox_tool_calls_total", "tenant" => tenant, "tool" => tool, "status" => status)
                    .increment(1);
            }
            Observation::Cancelled { tenant, reason } => {
                counter!("sandbox_cancellations_total", "tenant" => tenant, "reason" => reason).increment(1);
            }
            Observation::Nothing => {}
        }
    }
}

/// Etiqueta acotada de cómo terminó una ejecución.
fn termination_label(termination: Termination) -> &'static str {
    match termination {
        Termination::Exited { code: 0 } => "exited_ok",
        Termination::Exited { .. } => "exited_error",
        Termination::Trapped { .. } => "trapped",
        Termination::Cancelled => "cancelled",
        Termination::LimitExceeded { kind } => match kind {
            LimitKind::Memory => "limit_memory",
            LimitKind::Fuel => "limit_fuel",
            LimitKind::WallTime => "limit_wall_time",
            LimitKind::Output => "limit_output",
            LimitKind::Disk => "limit_disk",
            LimitKind::ToolCalls => "limit_tool_calls",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn termination_labels_are_a_closed_set() {
        assert_eq!(termination_label(Termination::Exited { code: 0 }), "exited_ok");
        assert_eq!(termination_label(Termination::Exited { code: 3 }), "exited_error");
        assert_eq!(
            termination_label(Termination::LimitExceeded {
                kind: LimitKind::Fuel
            }),
            "limit_fuel"
        );
        assert_eq!(termination_label(Termination::Cancelled), "cancelled");
    }
}
