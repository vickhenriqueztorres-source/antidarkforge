use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use crate::audit::record_write_audit;
use crate::auth::{encode_jwt, Claims};
use crate::rbac::{require_write_role, verify_profile_access};
use crate::routes::ApiError;
use crate::AppState;

#[derive(Debug, Clone, Deserialize)]
pub struct StartRunRequest {
    pub id: Option<Uuid>,
    pub profile_id: Uuid,
    pub build_id: Uuid,
    pub agent_id: String,
    pub fingerprint_checksum: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EndRunRequest {
    pub exit_code: Option<i32>,
    pub exit_reason: String,
}

#[derive(Debug, Clone, FromRow)]
struct RunRow {
    id: Uuid,
    profile_id: Uuid,
    build_id: Uuid,
    agent_id: String,
    pid: Option<i32>,
    cdp_port: Option<i32>,
    started_at: DateTime<Utc>,
    ended_at: Option<DateTime<Utc>>,
    exit_code: Option<i32>,
    exit_reason: Option<String>,
    fingerprint_checksum: String,
    containment_ms: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunResponse {
    pub id: Uuid,
    pub profile_id: Uuid,
    pub build_id: Uuid,
    pub agent_id: String,
    pub pid: Option<i32>,
    pub cdp_port: Option<i32>,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub exit_code: Option<i32>,
    pub exit_reason: Option<String>,
    pub fingerprint_checksum: String,
    pub containment_ms: Option<i32>,
    pub run_token: Option<String>,
}

impl RunResponse {
    fn from_row(row: RunRow, run_token: Option<String>) -> Self {
        Self {
            id: row.id,
            profile_id: row.profile_id,
            build_id: row.build_id,
            agent_id: row.agent_id,
            pid: row.pid,
            cdp_port: row.cdp_port,
            started_at: row.started_at,
            ended_at: row.ended_at,
            exit_code: row.exit_code,
            exit_reason: row.exit_reason,
            fingerprint_checksum: row.fingerprint_checksum,
            containment_ms: row.containment_ms,
            run_token,
        }
    }
}

/// `POST /runs` — Inicia uma execução de perfil e emite token vinculado ao `run` (R-SEC-15).
pub async fn start_run(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<StartRunRequest>,
) -> Result<(StatusCode, Json<RunResponse>), ApiError> {
    require_write_role(&claims)?;
    verify_profile_access(&claims, req.profile_id)?;

    let run_id = req.id.unwrap_or_else(Uuid::new_v4);
    let row: RunRow = sqlx::query_as(
        "INSERT INTO runs (id, profile_id, build_id, agent_id, fingerprint_checksum)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, profile_id, build_id, agent_id, pid, cdp_port, started_at, ended_at, exit_code, exit_reason, fingerprint_checksum, containment_ms",
    )
    .bind(run_id)
    .bind(req.profile_id)
    .bind(req.build_id)
    .bind(&req.agent_id)
    .bind(&req.fingerprint_checksum)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    let run_claims = Claims {
        sub: claims.sub.clone(),
        role: claims.role,
        exp: (Utc::now() + Duration::hours(12)).timestamp(),
        run_id: Some(run_id),
        allowed_profiles: Some(vec![req.profile_id]),
    };
    let run_token = encode_jwt(&run_claims, &state.jwt_secret)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    record_write_audit(
        &state.pool,
        state.audit_anchor.as_ref(),
        state.jwt_secret.as_bytes(),
        &claims.sub,
        "run.start",
        Some(req.profile_id),
        serde_json::json!({
            "run_id": run_id,
            "build_id": req.build_id,
            "agent_id": req.agent_id,
        }),
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(RunResponse::from_row(row, Some(run_token))),
    ))
}

/// `POST /runs/:run_id/end` — Finaliza o `run` e invalida imediatamente tokens vinculados (R-SEC-15).
pub async fn end_run(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(run_id): Path<Uuid>,
    Json(req): Json<EndRunRequest>,
) -> Result<Json<RunResponse>, ApiError> {
    require_write_role(&claims)?;

    let existing: Option<(Uuid,)> = sqlx::query_as(
        "SELECT profile_id FROM runs WHERE id = $1",
    )
    .bind(run_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    let Some((profile_id,)) = existing else {
        return Err(ApiError::NotFound(format!("run {run_id}")));
    };

    verify_profile_access(&claims, profile_id)?;

    let row: RunRow = sqlx::query_as(
        "UPDATE runs
         SET ended_at = NOW(), exit_code = $2, exit_reason = $3
         WHERE id = $1
         RETURNING id, profile_id, build_id, agent_id, pid, cdp_port, started_at, ended_at, exit_code, exit_reason, fingerprint_checksum, containment_ms",
    )
    .bind(run_id)
    .bind(req.exit_code)
    .bind(&req.exit_reason)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    record_write_audit(
        &state.pool,
        state.audit_anchor.as_ref(),
        state.jwt_secret.as_bytes(),
        &claims.sub,
        "run.end",
        Some(profile_id),
        serde_json::json!({
            "run_id": run_id,
            "exit_reason": req.exit_reason,
        }),
    )
    .await?;

    Ok(Json(RunResponse::from_row(row, None)))
}

/// `GET /runs/:run_id` — Consulta um `run` específico verificando acesso ao `profile_id`.
pub async fn get_run(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(run_id): Path<Uuid>,
) -> Result<Json<RunResponse>, ApiError> {
    let row: Option<RunRow> = sqlx::query_as(
        "SELECT id, profile_id, build_id, agent_id, pid, cdp_port, started_at, ended_at, exit_code, exit_reason, fingerprint_checksum, containment_ms
         FROM runs
         WHERE id = $1",
    )
    .bind(run_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    let Some(r) = row else {
        return Err(ApiError::NotFound(format!("run {run_id}")));
    };

    verify_profile_access(&claims, r.profile_id)?;

    Ok(Json(RunResponse::from_row(r, None)))
}
