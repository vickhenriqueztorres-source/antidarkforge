use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use crate::audit::record_write_audit;
use crate::auth::Claims;
use crate::rbac::require_write_role;
use crate::routes::ApiError;
use crate::AppState;

#[derive(Debug, Clone, Deserialize)]
pub struct CreateHostRequest {
    pub id: Option<Uuid>,
    pub label: String,
    pub os_template: String,
    pub gpu_renderer: String,
    pub driver_version: String,
    pub fonts_profile: String,
    pub timezone: String,
    pub locale: String,
    pub display_scale: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct HostResponse {
    pub id: Uuid,
    pub label: String,
    pub os_template: String,
    pub gpu_renderer: String,
    pub driver_version: String,
    pub fonts_profile: String,
    pub timezone: String,
    pub locale: String,
    pub display_scale: f64,
    pub status: String,
    pub provisioned_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateHostInterfaceRequest {
    pub id: Option<Uuid>,
    pub name: String,
    pub kind: String,
    pub line_label: Option<String>,
    pub public_ip: Option<String>,
    pub asn: Option<String>,
    pub country: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct HostInterfaceResponse {
    pub id: Uuid,
    pub host_id: Uuid,
    pub name: String,
    pub kind: String,
    pub line_label: Option<String>,
    pub public_ip: Option<String>,
    pub asn: Option<String>,
    pub country: Option<String>,
    pub status: String,
}

/// `POST /hosts` — Registra um novo host conforme §10.
pub async fn create_host(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<CreateHostRequest>,
) -> Result<(StatusCode, Json<HostResponse>), ApiError> {
    require_write_role(&claims)?;

    let host_id = req.id.unwrap_or_else(Uuid::new_v4);
    let row: HostResponse = sqlx::query_as(
        "INSERT INTO hosts (id, label, os_template, gpu_renderer, driver_version, fonts_profile, timezone, locale, display_scale)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING id, label, os_template, gpu_renderer, driver_version, fonts_profile, timezone, locale, display_scale::float8 AS display_scale, status, provisioned_at",
    )
    .bind(host_id)
    .bind(&req.label)
    .bind(&req.os_template)
    .bind(&req.gpu_renderer)
    .bind(&req.driver_version)
    .bind(&req.fonts_profile)
    .bind(&req.timezone)
    .bind(&req.locale)
    .bind(req.display_scale)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    record_write_audit(
        &state.pool,
        state.audit_anchor.as_ref(),
        state.jwt_secret.as_bytes(),
        &claims.sub,
        "host.create",
        None,
        serde_json::json!({
            "host_id": host_id,
            "label": req.label,
            "os_template": req.os_template,
        }),
    )
    .await?;

    Ok((StatusCode::CREATED, Json(row)))
}

/// `GET /hosts` — Lista hosts registrados sem usar `SELECT *`.
pub async fn list_hosts(
    State(state): State<AppState>,
    Extension(_claims): Extension<Claims>,
) -> Result<Json<Vec<HostResponse>>, ApiError> {
    let items: Vec<HostResponse> = sqlx::query_as(
        "SELECT id, label, os_template, gpu_renderer, driver_version, fonts_profile, timezone, locale, display_scale::float8 AS display_scale, status, provisioned_at
         FROM hosts
         ORDER BY provisioned_at DESC",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    Ok(Json(items))
}

/// `POST /hosts/:host_id/interfaces` — Registra interface de rede no host.
pub async fn create_host_interface(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(host_id): Path<Uuid>,
    Json(req): Json<CreateHostInterfaceRequest>,
) -> Result<(StatusCode, Json<HostInterfaceResponse>), ApiError> {
    require_write_role(&claims)?;

    let interface_id = req.id.unwrap_or_else(Uuid::new_v4);
    let row: HostInterfaceResponse = sqlx::query_as(
        "INSERT INTO host_interfaces (id, host_id, name, kind, line_label, public_ip, asn, country, status)
         VALUES ($1, $2, $3, $4, $5, $6::inet, $7, $8, $9)
         RETURNING id, host_id, name, kind, line_label, host(public_ip) AS public_ip, asn, country, status",
    )
    .bind(interface_id)
    .bind(host_id)
    .bind(&req.name)
    .bind(&req.kind)
    .bind(&req.line_label)
    .bind(req.public_ip.as_deref())
    .bind(&req.asn)
    .bind(&req.country)
    .bind(&req.status)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    record_write_audit(
        &state.pool,
        state.audit_anchor.as_ref(),
        state.jwt_secret.as_bytes(),
        &claims.sub,
        "host_interface.create",
        None,
        serde_json::json!({
            "interface_id": interface_id,
            "host_id": host_id,
            "name": req.name,
            "status": req.status,
        }),
    )
    .await?;

    Ok((StatusCode::CREATED, Json(row)))
}
