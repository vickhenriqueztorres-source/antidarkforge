use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use crate::audit::record_write_audit;
use crate::auth::{encode_jwt, Claims};
use crate::rbac::{require_admin_role, require_write_role, verify_profile_access};
use crate::routes::ApiError;
use crate::AppState;

#[derive(Debug, Clone, Deserialize)]
pub struct StartRunRequest {
    pub id: Option<Uuid>,
    pub profile_id: Uuid,
    pub build_id: Uuid,
    pub agent_id: String,
    pub fingerprint_checksum: String,
    pub custom_x_client_data: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RecordBuildParityReportRequest {
    pub reference_version: String,
    pub identity_path: Option<String>,
    pub x_client_data_status: String,
    pub diffs: serde_json::Value,
    pub blocking_diff_count: i32,
    pub verdict: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SwitchIdentityPathRequest {
    pub target_path: String,
    pub is_autonomous_agent: Option<bool>,
    pub operator_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildParityGateResponse {
    pub build_id: Uuid,
    pub parity_status: String,
    pub identity_path: String,
    pub gate_state: String,
    pub real_profiles_allowed: bool,
    pub synthetic_profiles_allowed: bool,
    pub parity_report_id: Option<Uuid>,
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

/// `POST /runs` — Inicia uma execução de perfil com verificação da trava de paridade (R-PAR-07 / R-PAR-06), proibição de `X-Client-Data` sintético (D-20) e emissão de token vinculado ao `run` (R-SEC-15).
pub async fn start_run(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<StartRunRequest>,
) -> Result<(StatusCode, Json<RunResponse>), ApiError> {
    require_write_role(&claims)?;
    verify_profile_access(&claims, req.profile_id)?;

    // D-20 / R-PAR-03: É proibido inventar, fixar ou injetar X-Client-Data artificial.
    if req.custom_x_client_data.is_some() {
        return Err(ApiError::PolicyRefused(
            "D-20 / R-PAR-03: é proibido inventar, fixar ou injetar cabeçalho X-Client-Data sintético"
                .to_string(),
        ));
    }

    // R-PAR-07 / R-PAR-06: Trava fail-closed de paridade da build.
    let prof_row: Option<(bool,)> = sqlx::query_as("SELECT is_synthetic FROM profiles WHERE id = $1")
        .bind(req.profile_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| ApiError::Database(e.to_string()))?;
    let Some((is_synthetic,)) = prof_row else {
        return Err(ApiError::NotFound(format!("profile {}", req.profile_id)));
    };

    let build_row: Option<(String,)> =
        sqlx::query_as("SELECT parity_status FROM builds WHERE id = $1")
            .bind(req.build_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| ApiError::Database(e.to_string()))?;
    let Some((parity_status,)) = build_row else {
        return Err(ApiError::NotFound(format!("build {}", req.build_id)));
    };

    if !is_synthetic && parity_status != "green" {
        return Err(ApiError::PolicyRefused(format!(
            "R-PAR-07: perfil real ({}) bloqueado pela trava de paridade — build ({}) com parity_status={}",
            req.profile_id, req.build_id, parity_status
        )));
    }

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
            "is_synthetic": is_synthetic,
            "build_parity_status": parity_status,
        }),
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(RunResponse::from_row(row, Some(run_token))),
    ))
}

/// `POST /builds/:build_id/parity-report` — Registra resultado do arnês de paridade (SP-17) e atualiza a trava da build (R-PAR-04, R-PAR-07, D-20).
pub async fn record_build_parity_report(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(build_id): Path<Uuid>,
    Json(req): Json<RecordBuildParityReportRequest>,
) -> Result<(StatusCode, Json<BuildParityGateResponse>), ApiError> {
    require_write_role(&claims)?;

    // D-20 / R-PAR-03: Apenas 'variations_native' ou 'absent_reported' são permitidos.
    if req.x_client_data_status != "variations_native"
        && req.x_client_data_status != "absent_reported"
    {
        return Err(ApiError::PolicyRefused(format!(
            "D-20 / R-PAR-03: x_client_data_status inválido ou forjado ('{}') — proibido sintetizar X-Client-Data",
            req.x_client_data_status
        )));
    }

    if req.verdict != "green" && req.verdict != "red" {
        return Err(ApiError::BadRequest(format!(
            "R-PAR-04: verdict deve ser 'green' ou 'red', recebido '{}'",
            req.verdict
        )));
    }

    if req.verdict == "green" && req.blocking_diff_count > 0 {
        return Err(ApiError::PolicyRefused(format!(
            "R-PAR-04 / R-PAR-07: veredito 'green' exige zero diferenças bloqueantes (blocking_diff_count={})",
            req.blocking_diff_count
        )));
    }

    let identity_path = req.identity_path.unwrap_or_else(|| "fork_a".to_string());
    if identity_path != "fork_a" && identity_path != "third_party_b" {
        return Err(ApiError::BadRequest(format!(
            "identity_path inválido: '{identity_path}'"
        )));
    }

    let report_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO build_parity_reports (
            id, build_id, reference_version, identity_path, x_client_data_status,
            diffs, blocking_diff_count, verdict
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(report_id)
    .bind(build_id)
    .bind(&req.reference_version)
    .bind(&identity_path)
    .bind(&req.x_client_data_status)
    .bind(&req.diffs)
    .bind(req.blocking_diff_count)
    .bind(&req.verdict)
    .execute(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    sqlx::query(
        "UPDATE builds
         SET parity_status = $2, parity_report_id = $3
         WHERE id = $1",
    )
    .bind(build_id)
    .bind(&req.verdict)
    .bind(report_id)
    .execute(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    let is_green = req.verdict == "green";
    record_write_audit(
        &state.pool,
        state.audit_anchor.as_ref(),
        state.jwt_secret.as_bytes(),
        &claims.sub,
        "build.parity_report",
        None,
        serde_json::json!({
            "build_id": build_id,
            "report_id": report_id,
            "verdict": req.verdict,
            "blocking_diff_count": req.blocking_diff_count,
            "x_client_data_status": req.x_client_data_status,
        }),
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(BuildParityGateResponse {
            build_id,
            parity_status: req.verdict,
            identity_path,
            gate_state: if is_green {
                "open".to_string()
            } else {
                "closed".to_string()
            },
            real_profiles_allowed: is_green,
            synthetic_profiles_allowed: true,
            parity_report_id: Some(report_id),
        }),
    ))
}

/// `GET /builds/:build_id/parity-gate` — Consulta o estado atual da trava de paridade da build (R-PAR-07).
pub async fn get_build_parity_gate(
    State(state): State<AppState>,
    Extension(_claims): Extension<Claims>,
    Path(build_id): Path<Uuid>,
) -> Result<Json<BuildParityGateResponse>, ApiError> {
    let row: Option<(String, String, Option<Uuid>)> = sqlx::query_as(
        "SELECT parity_status, identity_path, parity_report_id
         FROM builds
         WHERE id = $1",
    )
    .bind(build_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    let Some((parity_status, identity_path, parity_report_id)) = row else {
        return Err(ApiError::NotFound(format!("build {build_id}")));
    };

    let is_green = parity_status == "green";
    Ok(Json(BuildParityGateResponse {
        build_id,
        parity_status,
        identity_path,
        gate_state: if is_green {
            "open".to_string()
        } else {
            "closed".to_string()
        },
        real_profiles_allowed: is_green,
        synthetic_profiles_allowed: true,
        parity_report_id,
    }))
}

/// `PUT /builds/:build_id/identity-path` — Altera o caminho de identidade da build; bloqueia qualquer troca autônoma para Caminho B (`D-19` / `R-PAR-05`).
pub async fn switch_build_identity_path(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(build_id): Path<Uuid>,
    Json(req): Json<SwitchIdentityPathRequest>,
) -> Result<Json<BuildParityGateResponse>, ApiError> {
    if req.is_autonomous_agent.unwrap_or(false) {
        return Err(ApiError::PolicyRefused(
            "D-19 / R-PAR-05: o agente NUNCA pode trocar autonomamente para o Caminho B (third_party_b); decisão exclusiva do operador humano"
                .to_string(),
        ));
    }

    require_admin_role(&claims)?;

    if req.target_path != "fork_a" && req.target_path != "third_party_b" {
        return Err(ApiError::BadRequest(format!(
            "target_path inválido: '{}'",
            req.target_path
        )));
    }

    let reason = req
        .operator_reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::PolicyRefused(
                "D-19 / R-PAR-05: troca de caminho de identidade exige justificativa explícita do operador"
                    .to_string(),
            )
        })?;

    let row: Option<(String, String, Option<Uuid>)> = sqlx::query_as(
        "UPDATE builds
         SET identity_path = $2
         WHERE id = $1
         RETURNING parity_status, identity_path, parity_report_id",
    )
    .bind(build_id)
    .bind(&req.target_path)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    let Some((parity_status, identity_path, parity_report_id)) = row else {
        return Err(ApiError::NotFound(format!("build {build_id}")));
    };

    record_write_audit(
        &state.pool,
        state.audit_anchor.as_ref(),
        state.jwt_secret.as_bytes(),
        &claims.sub,
        "build.identity_path_switch",
        None,
        serde_json::json!({
            "build_id": build_id,
            "target_path": req.target_path,
            "operator_reason": reason,
        }),
    )
    .await?;

    let is_green = parity_status == "green";
    Ok(Json(BuildParityGateResponse {
        build_id,
        parity_status,
        identity_path,
        gate_state: if is_green {
            "open".to_string()
        } else {
            "closed".to_string()
        },
        real_profiles_allowed: is_green,
        synthetic_profiles_allowed: true,
        parity_report_id,
    }))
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
