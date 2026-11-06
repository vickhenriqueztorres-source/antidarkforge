//! Telemetria e logs estruturados JSON correlacionados por `profile_id`, `run_id` e `build_id` (T-005).

use std::collections::BTreeMap;
use std::fmt;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

/// Contexto obrigatório de correlação de telemetria (T-005).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelationIds {
    pub profile_id: String,
    pub run_id: String,
    pub build_id: String,
}

/// Linha de log estruturado em JSON com os três campos obrigatórios de correlação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredLogRecord {
    pub timestamp: String,
    pub level: String,
    pub target: String,
    pub message: String,
    pub profile_id: String,
    pub run_id: String,
    pub build_id: String,
    #[serde(flatten)]
    pub fields: BTreeMap<String, String>,
}

#[derive(Default)]
struct FieldVisitor {
    fields: BTreeMap<String, String>,
}

impl Visit for FieldVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let formatted = format!("{value:?}");
        let cleaned = formatted.trim_matches('"').to_string();
        self.fields.insert(field.name().to_string(), cleaned);
    }
}

/// Subscriber `tracing` que emite JSON estruturado por linha garantindo `profile_id`, `run_id` e `build_id`.
pub struct CorrelatedJsonSubscriber<W> {
    next_id: AtomicU64,
    spans: Mutex<BTreeMap<u64, BTreeMap<String, String>>>,
    active_span_stack: Mutex<Vec<u64>>,
    defaults: CorrelationIds,
    writer: Arc<Mutex<W>>,
}

impl<W: Write + Send + 'static> CorrelatedJsonSubscriber<W> {
    pub fn new(defaults: CorrelationIds, writer: Arc<Mutex<W>>) -> Self {
        Self {
            next_id: AtomicU64::new(1),
            spans: Mutex::new(BTreeMap::new()),
            active_span_stack: Mutex::new(Vec::new()),
            defaults,
            writer,
        }
    }
}

impl<W: Write + Send + 'static> Subscriber for CorrelatedJsonSubscriber<W> {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, attrs: &Attributes<'_>) -> Id {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut visitor = FieldVisitor::default();
        attrs.record(&mut visitor);
        if let Ok(mut spans) = self.spans.lock() {
            spans.insert(id, visitor.fields);
        }
        Id::from_u64(id)
    }

    fn record(&self, span: &Id, values: &Record<'_>) {
        let mut visitor = FieldVisitor::default();
        values.record(&mut visitor);
        if let Ok(mut spans) = self.spans.lock() {
            if let Some(entry) = spans.get_mut(&span.into_u64()) {
                for (k, v) in visitor.fields {
                    entry.insert(k, v);
                }
            }
        }
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut merged = BTreeMap::new();

        if let (Ok(stack), Ok(spans)) = (self.active_span_stack.lock(), self.spans.lock()) {
            for span_id in stack.iter() {
                if let Some(span_fields) = spans.get(span_id) {
                    for (k, v) in span_fields {
                        merged.insert(k.clone(), v.clone());
                    }
                }
            }
        }

        let mut visitor = FieldVisitor::default();
        event.record(&mut visitor);
        for (k, v) in visitor.fields {
            merged.insert(k, v);
        }

        let profile_id = merged
            .remove("profile_id")
            .unwrap_or_else(|| self.defaults.profile_id.clone());
        let run_id = merged
            .remove("run_id")
            .unwrap_or_else(|| self.defaults.run_id.clone());
        let build_id = merged
            .remove("build_id")
            .unwrap_or_else(|| self.defaults.build_id.clone());
        let message = merged.remove("message").unwrap_or_default();

        let record = StructuredLogRecord {
            timestamp: Utc::now().to_rfc3339(),
            level: event.metadata().level().as_str().to_string(),
            target: event.metadata().target().to_string(),
            message,
            profile_id,
            run_id,
            build_id,
            fields: merged,
        };

        if let Ok(json_line) = serde_json::to_string(&record) {
            if let Ok(mut out) = self.writer.lock() {
                let _ = writeln!(out, "{json_line}");
            }
        }
    }

    fn enter(&self, span: &Id) {
        if let Ok(mut stack) = self.active_span_stack.lock() {
            stack.push(span.into_u64());
        }
    }

    fn exit(&self, span: &Id) {
        if let Ok(mut stack) = self.active_span_stack.lock() {
            if let Some(pos) = stack.iter().rposition(|id| *id == span.into_u64()) {
                stack.remove(pos);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_every_log_line_has_three_correlation_fields() {
        let buffer: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let subscriber = CorrelatedJsonSubscriber::new(
            CorrelationIds {
                profile_id: "prof-default".to_string(),
                run_id: "run-default".to_string(),
                build_id: "build-default".to_string(),
            },
            buffer.clone(),
        );

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("evento inicial com defaults");

            let span = tracing::info_span!(
                "execucao_perfil",
                profile_id = "prof-0001",
                run_id = "run-9999",
                build_id = "build-stable-n"
            );
            let _enter = span.enter();
            tracing::info!(step = "open", "perfil aberto");
            tracing::warn!("alerta dentro do span");
        });

        let raw_bytes = buffer.lock().unwrap().clone();
        let output = String::from_utf8(raw_bytes).unwrap();
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 3);

        for (idx, line) in lines.iter().enumerate() {
            let parsed: serde_json::Value = serde_json::from_str(line).unwrap();
            assert!(
                parsed.get("profile_id").and_then(|v| v.as_str()).is_some(),
                "Linha {idx} sem profile_id"
            );
            assert!(
                parsed.get("run_id").and_then(|v| v.as_str()).is_some(),
                "Linha {idx} sem run_id"
            );
            assert!(
                parsed.get("build_id").and_then(|v| v.as_str()).is_some(),
                "Linha {idx} sem build_id"
            );
        }

        let second_line: StructuredLogRecord = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(second_line.profile_id, "prof-0001");
        assert_eq!(second_line.run_id, "run-9999");
        assert_eq!(second_line.build_id, "build-stable-n");
        assert_eq!(second_line.message, "perfil aberto");
    }
}
