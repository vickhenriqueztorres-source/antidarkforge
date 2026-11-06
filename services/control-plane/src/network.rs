//! Ingestão de `network_events`, reconstrução de `traffic_daily` e persistência de sondas `egress_probe` (`SP-09` e `SP-09-R2` / `ALT-002`).
//!
//! Nunca registra `network_events.domain` em logs de aplicação (`R-SEC-16`).

use std::fmt;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

/// Payload de ingestão de evento de rede oriundo da sessão ETW do agente.
/// Redige `resolved_domain` em `Debug` para preservar `R-SEC-16`.
#[derive(Clone, Serialize, Deserialize)]
pub struct IngestNetworkEventPayload {
    pub observed_at: DateTime<Utc>,
    pub run_id: Option<Uuid>,
    pub profile_id: Uuid,
    pub pid: i32,
    pub resolved_domain: String,
    pub remote_ip: IpAddr,
    pub port: i32,
    pub protocol: String,
    pub bytes_up: i64,
    pub bytes_down: i64,
    pub decision: String,
}

impl fmt::Debug for IngestNetworkEventPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IngestNetworkEventPayload")
            .field("observed_at", &self.observed_at)
            .field("run_id", &self.run_id)
            .field("profile_id", &self.profile_id)
            .field("pid", &self.pid)
            .field("resolved_domain", &"[REDACTED_R_SEC_16]")
            .field("remote_ip", &self.remote_ip)
            .field("port", &self.port)
            .field("protocol", &self.protocol)
            .field("bytes_up", &self.bytes_up)
            .field("bytes_down", &self.bytes_down)
            .field("decision", &self.decision)
            .finish()
    }
}

/// Persiste um lote de `network_events` e atualiza a tabela derivada `traffic_daily` (`R-SEC-05`, `R-RN-20..22`).
/// Se um evento for de bypass (`run_id IS NULL`), coloca o perfil em quarentena (`R-RN-35`).
pub async fn ingest_network_events_and_refresh_traffic_daily(
    pool: &PgPool,
    events: &[IngestNetworkEventPayload],
) -> Result<u64, String> {
    for ev in events {
        if ev.resolved_domain.trim().is_empty() {
            return Err("R-RN-22: resolved_domain não pode ser vazio na ingestão".to_string());
        }
        sqlx::query(
            "INSERT INTO network_events (
                at, run_id, profile_id, pid, domain, remote_ip, port, protocol, bytes_up, bytes_down, decision
             )
             VALUES ($1, $2, $3, $4, $5, $6::inet, $7, $8, $9, $10, $11)",
        )
        .bind(ev.observed_at)
        .bind(ev.run_id)
        .bind(ev.profile_id)
        .bind(ev.pid)
        .bind(&ev.resolved_domain)
        .bind(ev.remote_ip.to_string())
        .bind(ev.port)
        .bind(&ev.protocol)
        .bind(ev.bytes_up)
        .bind(ev.bytes_down)
        .bind(&ev.decision)
        .execute(pool)
        .await
        .map_err(|e| e.to_string())?;

        // R-RN-35: Se run_id for NULL (bypass confirmado), coloca o perfil em quarentena
        if ev.run_id.is_none() {
            sqlx::query(
                "UPDATE profiles SET status = 'quarantined', updated_at = now() WHERE id = $1",
            )
            .bind(ev.profile_id)
            .execute(pool)
            .await
            .map_err(|e| e.to_string())?;
        }
    }

    antidetect_core::db::rebuild_traffic_daily(pool)
        .await
        .map_err(|e| e.to_string())
}
