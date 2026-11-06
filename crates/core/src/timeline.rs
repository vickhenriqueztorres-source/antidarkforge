//! Registro de eventos da sessão com timestamp estritamente monotônico baseado em `Instant` (`SP-10`, `R-BEH-02`).
//!
//! Nunca utiliza `SystemTime` para ordenação monotônica.

use std::time::Instant;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Abstração de relógio monotônico para permitir uso de `std::time::Instant` em produção e mock determinístico em testes (`R-BEH-02`).
pub trait MonotonicClock {
    /// Retorna o deslocamento monotônico em nanossegundos desde a origem do relógio.
    fn elapsed_nanos(&mut self) -> u128;
}

/// Relógio monotônico de produção apoiado exclusivamente em `std::time::Instant` (`SP-10`).
pub struct StdInstantClock {
    origin: Instant,
}

impl StdInstantClock {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for StdInstantClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicClock for StdInstantClock {
    fn elapsed_nanos(&mut self) -> u128 {
        self.origin.elapsed().as_nanos()
    }
}

/// Evento registrado na timeline de uma execução (`R-BEH-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub sequence: u64,
    pub run_id: Uuid,
    pub profile_id: Uuid,
    pub monotonic_nanos: u128,
    pub kind: String,
    pub detail: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TimelineError {
    #[error("R-BEH-02: timestamp monotônico nunca pode retroceder (anterior={previous_nanos} ns, recebido={candidate_nanos} ns)")]
    NonMonotonicTimestamp {
        previous_nanos: u128,
        candidate_nanos: u128,
    },
}

/// Timeline de eventos de sessão associada a um `run_id` com garantia de monotonicidade (`R-BEH-02`).
pub struct SessionTimeline<C: MonotonicClock> {
    run_id: Uuid,
    profile_id: Uuid,
    clock: C,
    last_monotonic_nanos: Option<u128>,
    events: Vec<TimelineEvent>,
}

impl<C: MonotonicClock> SessionTimeline<C> {
    pub fn new(run_id: Uuid, profile_id: Uuid, clock: C) -> Self {
        Self {
            run_id,
            profile_id,
            clock,
            last_monotonic_nanos: None,
            events: Vec::new(),
        }
    }

    pub fn events(&self) -> &[TimelineEvent] {
        &self.events
    }

    /// Registra um evento na timeline garantindo `run_id` preenchido e timestamp monotônico não-decrescente (`R-BEH-02`).
    pub fn record_event(
        &mut self,
        kind: impl Into<String>,
        detail: impl Into<String>,
    ) -> Result<TimelineEvent, TimelineError> {
        let now_nanos = self.clock.elapsed_nanos();
        if let Some(prev) = self.last_monotonic_nanos {
            if now_nanos < prev {
                return Err(TimelineError::NonMonotonicTimestamp {
                    previous_nanos: prev,
                    candidate_nanos: now_nanos,
                });
            }
        }
        self.last_monotonic_nanos = Some(now_nanos);
        let ev = TimelineEvent {
            sequence: (self.events.len() as u64) + 1,
            run_id: self.run_id,
            profile_id: self.profile_id,
            monotonic_nanos: now_nanos,
            kind: kind.into(),
            detail: detail.into(),
        };
        self.events.push(ev.clone());
        Ok(ev)
    }
}
