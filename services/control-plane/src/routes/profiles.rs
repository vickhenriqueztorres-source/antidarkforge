use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use crate::audit::record_write_audit;
use crate::auth::Claims;
use crate::rbac::{require_write_role, verify_profile_access};
use crate::routes::ApiError;
use crate::AppState;

#[derive(Debug, Clone, Deserialize)]
pub struct CreateProfileRequest {
    pub profile_id: Option<Uuid>,
    pub name: String,
    pub cohort_id: Uuid,
    pub build_id: Uuid,
    pub fingerprint_id: Uuid,
    pub proxy_id: Option<Uuid>,
    pub interface_id: Option<Uuid>,
    pub network_mode: String,
    pub data_dir: String,
    pub status: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateProfileStateRequest {
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ProfileResponse {
    pub id: Uuid,
    pub name: String,
    pub cohort_id: Uuid,
    pub build_id: Uuid,
    pub fingerprint_id: Uuid,
    pub proxy_id: Option<Uuid>,
    pub interface_id: Option<Uuid>,
    pub network_mode: String,
    pub data_dir: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// `POST /profiles` — Cria um perfil com verificação RBAC, escopo e auditoria encadeada.
pub async fn create_profile(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<CreateProfileRequest>,
) -> Result<(StatusCode, Json<ProfileResponse>), ApiError> {
    require_write_role(&claims)?;

    let profile_id = req.profile_id.unwrap_or_else(Uuid::new_v4);
    if claims.allowed_profiles.is_some() {
        verify_profile_access(&claims, profile_id)?;
    }

    let seed_enc = vec![0xAAu8; 32];
    let row: ProfileResponse = sqlx::query_as(
        "INSERT INTO profiles (id, name, cohort_id, build_id, seed_enc, fingerprint_id, proxy_id, interface_id, network_mode, data_dir, status)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id, name, cohort_id, build_id, fingerprint_id, proxy_id, interface_id, network_mode, data_dir, status, created_at, updated_at",
    )
    .bind(profile_id)
    .bind(&req.name)
    .bind(req.cohort_id)
    .bind(req.build_id)
    .bind(&seed_enc)
    .bind(req.fingerprint_id)
    .bind(req.proxy_id)
    .bind(req.interface_id)
    .bind(&req.network_mode)
    .bind(&req.data_dir)
    .bind(&req.status)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    record_write_audit(
        &state.pool,
        state.audit_anchor.as_ref(),
        state.jwt_secret.as_bytes(),
        &claims.sub,
        "profile.create",
        Some(profile_id),
        serde_json::json!({
            "name": req.name,
            "cohort_id": req.cohort_id,
            "build_id": req.build_id,
            "network_mode": req.network_mode,
        }),
    )
    .await?;

    Ok((StatusCode::CREATED, Json(row)))
}

/// `GET /profiles/:profile_id` — Consulta perfil validando acesso ao `profile_id`.
pub async fn get_profile(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(profile_id): Path<Uuid>,
) -> Result<Json<ProfileResponse>, ApiError> {
    verify_profile_access(&claims, profile_id)?;

    let row: Option<ProfileResponse> = sqlx::query_as(
        "SELECT id, name, cohort_id, build_id, fingerprint_id, proxy_id, interface_id, network_mode, data_dir, status, created_at, updated_at
         FROM profiles
         WHERE id = $1",
    )
    .bind(profile_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    let Some(r) = row else {
        return Err(ApiError::NotFound(format!("profile {profile_id}")));
    };

    Ok(Json(r))
}

/// `PUT /profiles/:profile_id/state` — Atualiza estado do perfil.
pub async fn update_profile_state(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(profile_id): Path<Uuid>,
    Json(req): Json<UpdateProfileStateRequest>,
) -> Result<Json<ProfileResponse>, ApiError> {
    require_write_role(&claims)?;
    verify_profile_access(&claims, profile_id)?;

    let row: Option<ProfileResponse> = sqlx::query_as(
        "UPDATE profiles
         SET status = $2, updated_at = now()
         WHERE id = $1
         RETURNING id, name, cohort_id, build_id, fingerprint_id, proxy_id, interface_id, network_mode, data_dir, status, created_at, updated_at",
    )
    .bind(profile_id)
    .bind(&req.status)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    let Some(r) = row else {
        return Err(ApiError::NotFound(format!("profile {profile_id}")));
    };

    record_write_audit(
        &state.pool,
        state.audit_anchor.as_ref(),
        state.jwt_secret.as_bytes(),
        &claims.sub,
        "profile.update_state",
        Some(profile_id),
        serde_json::json!({ "status": req.status }),
    )
    .await?;

    Ok(Json(r))
}

/// `DELETE /profiles/:profile_id` — Remove perfil validando papel e acesso ao `profile_id`.
pub async fn delete_profile(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(profile_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    require_write_role(&claims)?;
    verify_profile_access(&claims, profile_id)?;

    record_write_audit(
        &state.pool,
        state.audit_anchor.as_ref(),
        state.jwt_secret.as_bytes(),
        &claims.sub,
        "profile.delete",
        None,
        serde_json::json!({ "deleted_profile_id": profile_id }),
    )
    .await?;

    let res = sqlx::query("DELETE FROM profiles WHERE id = $1")
        .bind(profile_id)
        .execute(&state.pool)
        .await
        .map_err(|e| ApiError::Database(e.to_string()))?;

    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound(format!("profile {profile_id}")));
    }

    Ok(StatusCode::NO_CONTENT)
}
