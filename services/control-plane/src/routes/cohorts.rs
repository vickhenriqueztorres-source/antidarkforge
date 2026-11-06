use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::FromRow;
use uuid::Uuid;

use crate::audit::record_write_audit;
use crate::auth::Claims;
use crate::rbac::require_write_role;
use crate::routes::ApiError;
use crate::AppState;

#[derive(Debug, Clone, Deserialize)]
pub struct CreateCohortRequest {
    pub id: Option<Uuid>,
    pub host_id: Uuid,
    pub build_channel: String,
    pub max_profiles: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct CohortResponse {
    pub id: Uuid,
    pub host_id: Uuid,
    pub build_channel: String,
    pub max_profiles: i32,
    pub status: String,
    pub validated_at: Option<DateTime<Utc>>,
    pub validation: Option<Value>,
}

/// `POST /cohorts` — Cria um cohort de hardware/OS validando papel RBAC e registrando auditoria.
pub async fn create_cohort(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<CreateCohortRequest>,
) -> Result<(StatusCode, Json<CohortResponse>), ApiError> {
    require_write_role(&claims)?;

    let cohort_id = req.id.unwrap_or_else(Uuid::new_v4);
    let row: CohortResponse = sqlx::query_as(
        "INSERT INTO cohorts (id, host_id, build_channel, max_profiles)
         VALUES ($1, $2, $3, $4)
         RETURNING id, host_id, build_channel, max_profiles, status, validated_at, validation",
    )
    .bind(cohort_id)
    .bind(req.host_id)
    .bind(&req.build_channel)
    .bind(req.max_profiles)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    record_write_audit(
        &state.pool,
        state.audit_anchor.as_ref(),
        state.jwt_secret.as_bytes(),
        &claims.sub,
        "cohort.create",
        None,
        serde_json::json!({
            "cohort_id": cohort_id,
            "host_id": req.host_id,
            "build_channel": req.build_channel,
            "max_profiles": req.max_profiles,
        }),
    )
    .await?;

    Ok((StatusCode::CREATED, Json(row)))
}

/// `GET /cohorts` — Lista cohorts cadastrados sem usar `SELECT *`.
pub async fn list_cohorts(
    State(state): State<AppState>,
    Extension(_claims): Extension<Claims>,
) -> Result<Json<Vec<CohortResponse>>, ApiError> {
    let items: Vec<CohortResponse> = sqlx::query_as(
        "SELECT id, host_id, build_channel, max_profiles, status, validated_at, validation
         FROM cohorts
         ORDER BY id ASC",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    Ok(Json(items))
}
