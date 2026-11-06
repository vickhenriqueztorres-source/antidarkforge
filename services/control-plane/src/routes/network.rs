use std::fmt;

use axum::extract::{Extension, Query, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use crate::audit::{verify_audit_with_external_anchor, AuditVerificationReport};
use crate::auth::Claims;
use crate::rbac::verify_profile_access;
use crate::routes::ApiError;
use crate::AppState;

#[derive(Debug, Clone, Deserialize)]
pub struct NetworkQuery {
    pub profile_id: Uuid,
}

/// DTO de evento de auditoria de rede.
/// Implementa `Debug` customizado que redige `domain` para garantir R-SEC-16 em qualquer log.
#[derive(Clone, Serialize, Deserialize, FromRow)]
pub struct NetworkEventDto {
    pub id: i64,
    pub at: DateTime<Utc>,
    pub run_id: Option<Uuid>,
    pub profile_id: Option<Uuid>,
    pub pid: Option<i32>,
    pub domain: Option<String>,
    pub remote_ip: Option<String>,
    pub port: Option<i32>,
    pub protocol: Option<String>,
    pub bytes_up: i64,
    pub bytes_down: i64,
    pub duration_ms: Option<i32>,
    pub decision: String,
    pub rule_id: Option<String>,
}

impl fmt::Debug for NetworkEventDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkEventDto")
            .field("id", &self.id)
            .field("at", &self.at)
            .field("run_id", &self.run_id)
            .field("profile_id", &self.profile_id)
            .field("pid", &self.pid)
            .field("domain", &"[REDACTED_R_SEC_16]")
            .field("remote_ip", &self.remote_ip)
            .field("port", &self.port)
            .field("protocol", &self.protocol)
            .field("bytes_up", &self.bytes_up)
            .field("bytes_down", &self.bytes_down)
            .field("duration_ms", &self.duration_ms)
            .field("decision", &self.decision)
            .field("rule_id", &self.rule_id)
            .finish()
    }
}

/// `GET /network/events?profile_id=...` — Consulta eventos de rede verificando acesso e omitindo `domain` de logs (R-SEC-16).
pub async fn list_network_events(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Query(query): Query<NetworkQuery>,
) -> Result<Json<Vec<NetworkEventDto>>, ApiError> {
    verify_profile_access(&claims, query.profile_id)?;

    let items: Vec<NetworkEventDto> = sqlx::query_as(
        "SELECT id, at, run_id, profile_id, pid, domain, host(remote_ip) AS remote_ip, port, protocol, bytes_up, bytes_down, duration_ms, decision, rule_id
         FROM network_events
         WHERE profile_id = $1
         ORDER BY at DESC
         LIMIT 200",
    )
    .bind(query.profile_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    // R-SEC-16: Registra consulta sem jamais emitir `network_events.domain` em log de aplicação.
    tracing::info!(
        actor = %claims.sub,
        profile_id = %query.profile_id,
        events_count = items.len(),
        "consulta de auditoria de rede concluída (domínios omitidos conforme R-SEC-16)"
    );

    Ok(Json(items))
}

/// `GET /network/bypass?profile_id=...` — Consulta eventos de bypass (`v_network_bypass`) para o perfil autorizado.
pub async fn list_network_bypass(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Query(query): Query<NetworkQuery>,
) -> Result<Json<Vec<NetworkEventDto>>, ApiError> {
    verify_profile_access(&claims, query.profile_id)?;

    let items: Vec<NetworkEventDto> = sqlx::query_as(
        "SELECT id, at, run_id, profile_id, pid, domain, host(remote_ip) AS remote_ip, port, protocol, bytes_up, bytes_down, duration_ms, decision, rule_id
         FROM v_network_bypass
         WHERE profile_id = $1
         ORDER BY at DESC
         LIMIT 200",
    )
    .bind(query.profile_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    tracing::info!(
        actor = %claims.sub,
        profile_id = %query.profile_id,
        bypass_count = items.len(),
        "consulta de bypass de rede concluída (domínios omitidos conforme R-SEC-16)"
    );

    Ok(Json(items))
}

/// `GET /audit/verify` — Verifica a cadeia interna de auditoria e compara com a âncora externa (R-SEC-12).
pub async fn verify_audit_endpoint(
    State(state): State<AppState>,
    Extension(_claims): Extension<Claims>,
) -> Result<Json<AuditVerificationReport>, ApiError> {
    let report = verify_audit_with_external_anchor(
        &state.pool,
        state.audit_anchor.as_ref(),
        state.jwt_secret.as_bytes(),
    )
    .await?;

    Ok(Json(report))
}
