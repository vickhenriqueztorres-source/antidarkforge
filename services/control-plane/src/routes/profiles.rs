use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use crate::audit::record_write_audit;
use crate::auth::Claims;
use crate::rbac::{require_admin_role, require_write_role, verify_profile_access};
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
    pub channel_id: Option<String>,
    pub is_existing_channel_with_history: Option<bool>,
    pub is_synthetic: Option<bool>,
    pub operator_checklist_confirmed: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateProfileStateRequest {
    pub status: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AdvancePhaseRequest {
    pub target_phase: String,
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PhaseIncidentRequest {
    pub trigger: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UploadActionRequest {
    pub media_asset_id: Option<Uuid>,
    pub title: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MetadataEditActionRequest {
    pub video_id: String,
    pub field: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChannelConfigActionRequest {
    pub is_basic_profile: bool,
    pub setting_name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ToggleAutomationRequest {
    pub enabled: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MediaReuseOverrideRequest {
    pub media_asset_id: Uuid,
    pub reason: Option<String>,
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
    pub channel_id: Option<String>,
    pub host_id: Option<Uuid>,
    pub automation_enabled: bool,
    pub is_synthetic: bool,
    pub operator_checklist_confirmed_by: Option<String>,
    pub operator_checklist_confirmed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ProfilePhaseDto {
    pub profile_id: Uuid,
    pub current_phase: String,
    pub previous_phase: Option<String>,
    pub phase_started_at: DateTime<Utc>,
    pub incidents_in_phase: i32,
    pub uploads_this_week: i32,
    pub metadata_edits_this_week: i32,
    pub channel_config_changes: i32,
    pub updated_at: DateTime<Utc>,
}

/// `POST /profiles` — Cria um perfil com verificação RBAC, escopo, fase inicial (R-LIF-05) e auditoria encadeada.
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

    if let Some(ref cid) = req.channel_id {
        if !cid.starts_with("UC") {
            return Err(ApiError::BadRequest(
                "R-ACC-01: channel_id deve começar com 'UC'".to_string(),
            ));
        }
    }

    let is_synthetic = req.is_synthetic.unwrap_or(false);
    // D-14 / R-MAN-01: Automação em perfil real desligada por padrão na criação.
    let automation_enabled = false;
    let checklist_by = if req.operator_checklist_confirmed.unwrap_or(false) {
        Some(claims.sub.clone())
    } else {
        None
    };
    let checklist_at = if checklist_by.is_some() {
        Some(Utc::now())
    } else {
        None
    };

    let seed_enc = vec![0xAAu8; 32];
    let row: ProfileResponse = sqlx::query_as(
        "INSERT INTO profiles (
            id, name, cohort_id, build_id, seed_enc, fingerprint_id, proxy_id, interface_id,
            network_mode, data_dir, status, channel_id, automation_enabled, is_synthetic,
            operator_checklist_confirmed_by, operator_checklist_confirmed_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
         RETURNING
            id, name, cohort_id, build_id, fingerprint_id, proxy_id, interface_id,
            network_mode, data_dir, status, channel_id, host_id, automation_enabled,
            is_synthetic, operator_checklist_confirmed_by, operator_checklist_confirmed_at,
            created_at, updated_at",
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
    .bind(&req.channel_id)
    .bind(automation_enabled)
    .bind(is_synthetic)
    .bind(&checklist_by)
    .bind(checklist_at)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    // R-LIF-01 e R-LIF-05: Canal que já existe com histórico entra como 'ativo'; canal novo entra como 'novo'.
    let initial_phase = if req.is_existing_channel_with_history.unwrap_or(false) {
        "ativo"
    } else {
        "novo"
    };

    sqlx::query(
        "INSERT INTO profile_phase (profile_id, current_phase)
         VALUES ($1, $2)",
    )
    .bind(profile_id)
    .bind(initial_phase)
    .execute(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    sqlx::query(
        "INSERT INTO phase_event (id, profile_id, from_phase, to_phase, reason, actor)
         VALUES ($1, $2, NULL, $3, $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(profile_id)
    .bind(initial_phase)
    .bind(if initial_phase == "ativo" {
        "R-LIF-05: canal existente importado com histórico"
    } else {
        "R-LIF-01: criação de canal novo"
    })
    .bind(&claims.sub)
    .execute(&state.pool)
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
            "channel_id": req.channel_id,
            "initial_phase": initial_phase,
            "automation_enabled": automation_enabled,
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
        "SELECT
            id, name, cohort_id, build_id, fingerprint_id, proxy_id, interface_id,
            network_mode, data_dir, status, channel_id, host_id, automation_enabled,
            is_synthetic, operator_checklist_confirmed_by, operator_checklist_confirmed_at,
            created_at, updated_at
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

/// `GET /profiles/:profile_id/phase` — Consulta a fase de vida atual do canal (R-LIF-01..06).
pub async fn get_profile_phase(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(profile_id): Path<Uuid>,
) -> Result<Json<ProfilePhaseDto>, ApiError> {
    verify_profile_access(&claims, profile_id)?;

    let phase: Option<ProfilePhaseDto> = sqlx::query_as(
        "SELECT
            profile_id, current_phase, previous_phase, phase_started_at,
            incidents_in_phase, uploads_this_week, metadata_edits_this_week,
            channel_config_changes, updated_at
         FROM profile_phase
         WHERE profile_id = $1",
    )
    .bind(profile_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    let Some(p) = phase else {
        return Err(ApiError::NotFound(format!("profile_phase {profile_id}")));
    };

    Ok(Json(p))
}

/// `POST /profiles/:profile_id/phase/advance` — Avança a fase do canal respeitando tempo mínimo, zero incidentes e proibição de pulo (R-LIF-01, R-LIF-03, R-LIF-06).
pub async fn advance_profile_phase(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(profile_id): Path<Uuid>,
    Json(req): Json<AdvancePhaseRequest>,
) -> Result<Json<ProfilePhaseDto>, ApiError> {
    require_write_role(&claims)?;
    verify_profile_access(&claims, profile_id)?;

    let phase: Option<ProfilePhaseDto> = sqlx::query_as(
        "SELECT
            profile_id, current_phase, previous_phase, phase_started_at,
            incidents_in_phase, uploads_this_week, metadata_edits_this_week,
            channel_config_changes, updated_at
         FROM profile_phase
         WHERE profile_id = $1",
    )
    .bind(profile_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    let Some(curr) = phase else {
        return Err(ApiError::NotFound(format!("profile_phase {profile_id}")));
    };

    let target = req.target_phase.as_str();
    // R-LIF-01 / R-LIF-03 / R-LIF-05: verifica transições permitidas e proíbe pulo de fase inclusive para admin
    let min_days_required: i64 = match (curr.current_phase.as_str(), target) {
        ("novo", "aquecendo") => 14,
        ("aquecendo", "ativo") => 21,
        ("resfriando", t) => {
            let expected_return = curr.previous_phase.as_deref().unwrap_or("novo");
            if t != expected_return {
                return Err(ApiError::PolicyRefused(format!(
                    "R-LIF-06 / R-LIF-03: ao sair de 'resfriando', o perfil deve voltar exatamente para a fase anterior ('{expected_return}'), não para '{t}'"
                )));
            }
            7
        }
        (from, to) => {
            return Err(ApiError::PolicyRefused(format!(
                "R-LIF-01 / R-LIF-03: transição de fase inválida ou tentativa proibida de pular fase ('{from}' -> '{to}') recusada inclusive para admin"
            )));
        }
    };

    if curr.incidents_in_phase > 0 {
        return Err(ApiError::PolicyRefused(format!(
            "R-LIF-03: avanço de fase exige zero incidentes na fase atual (incidentes registrados: {})",
            curr.incidents_in_phase
        )));
    }

    let elapsed_days = (Utc::now() - curr.phase_started_at).num_days();
    if elapsed_days < min_days_required {
        return Err(ApiError::PolicyRefused(format!(
            "R-LIF-03: tempo mínimo na fase '{}' é de {} dias (decorridos: {} dias) — não é permitido pular fase nem por admin",
            curr.current_phase, min_days_required, elapsed_days
        )));
    }

    let updated: ProfilePhaseDto = sqlx::query_as(
        "UPDATE profile_phase
         SET current_phase = $2,
             previous_phase = $3,
             phase_started_at = now(),
             incidents_in_phase = 0,
             uploads_this_week = 0,
             metadata_edits_this_week = 0,
             updated_at = now()
         WHERE profile_id = $1
         RETURNING
            profile_id, current_phase, previous_phase, phase_started_at,
            incidents_in_phase, uploads_this_week, metadata_edits_this_week,
            channel_config_changes, updated_at",
    )
    .bind(profile_id)
    .bind(target)
    .bind(&curr.current_phase)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    sqlx::query(
        "INSERT INTO phase_event (id, profile_id, from_phase, to_phase, reason, actor)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(Uuid::new_v4())
    .bind(profile_id)
    .bind(&curr.current_phase)
    .bind(target)
    .bind(&req.reason)
    .bind(&claims.sub)
    .execute(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    record_write_audit(
        &state.pool,
        state.audit_anchor.as_ref(),
        state.jwt_secret.as_bytes(),
        &claims.sub,
        "profile.phase_advance",
        Some(profile_id),
        serde_json::json!({
            "from_phase": curr.current_phase,
            "to_phase": target,
            "reason": req.reason,
        }),
    )
    .await?;

    Ok(Json(updated))
}

/// `POST /profiles/:profile_id/phase/incident` — Move o perfil automaticamente para `resfriando` em caso de incidente (R-LIF-04).
pub async fn record_phase_incident(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(profile_id): Path<Uuid>,
    Json(req): Json<PhaseIncidentRequest>,
) -> Result<Json<ProfilePhaseDto>, ApiError> {
    require_write_role(&claims)?;
    verify_profile_access(&claims, profile_id)?;

    let valid_triggers = [
        "egress_changed",
        "leak",
        "persona_changed",
        "cross_channel",
        "hardware_changed",
        "login_challenge",
    ];
    if !valid_triggers.contains(&req.trigger.as_str()) {
        return Err(ApiError::BadRequest(format!(
            "R-LIF-04: gatilho de resfriamento inválido '{}'",
            req.trigger
        )));
    }

    let phase: Option<ProfilePhaseDto> = sqlx::query_as(
        "SELECT
            profile_id, current_phase, previous_phase, phase_started_at,
            incidents_in_phase, uploads_this_week, metadata_edits_this_week,
            channel_config_changes, updated_at
         FROM profile_phase
         WHERE profile_id = $1",
    )
    .bind(profile_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    let Some(curr) = phase else {
        return Err(ApiError::NotFound(format!("profile_phase {profile_id}")));
    };

    let saved_prev = if curr.current_phase == "resfriando" {
        curr.previous_phase.unwrap_or_else(|| "novo".to_string())
    } else {
        curr.current_phase.clone()
    };

    let updated: ProfilePhaseDto = sqlx::query_as(
        "UPDATE profile_phase
         SET current_phase = 'resfriando',
             previous_phase = $2,
             phase_started_at = now(),
             incidents_in_phase = 0,
             updated_at = now()
         WHERE profile_id = $1
         RETURNING
            profile_id, current_phase, previous_phase, phase_started_at,
            incidents_in_phase, uploads_this_week, metadata_edits_this_week,
            channel_config_changes, updated_at",
    )
    .bind(profile_id)
    .bind(&saved_prev)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    let reason = format!(
        "R-LIF-04 ({}): {}",
        req.trigger,
        req.detail.as_deref().unwrap_or("incidente automático")
    );
    sqlx::query(
        "INSERT INTO phase_event (id, profile_id, from_phase, to_phase, reason, actor)
         VALUES ($1, $2, $3, 'resfriando', $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(profile_id)
    .bind(&curr.current_phase)
    .bind(&reason)
    .bind(&claims.sub)
    .execute(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    record_write_audit(
        &state.pool,
        state.audit_anchor.as_ref(),
        state.jwt_secret.as_bytes(),
        &claims.sub,
        "profile.phase_incident",
        Some(profile_id),
        serde_json::json!({
            "trigger": req.trigger,
            "from_phase": curr.current_phase,
            "to_phase": "resfriando",
            "saved_previous_phase": saved_prev,
        }),
    )
    .await?;

    Ok(Json(updated))
}

/// `POST /profiles/:profile_id/actions/upload` — Valida e registra upload respeitando os limites da fase de vida (R-LIF-02).
pub async fn register_upload_action(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(profile_id): Path<Uuid>,
    Json(req): Json<UploadActionRequest>,
) -> Result<Json<ProfilePhaseDto>, ApiError> {
    require_write_role(&claims)?;
    verify_profile_access(&claims, profile_id)?;

    let phase: Option<ProfilePhaseDto> = sqlx::query_as(
        "SELECT
            profile_id, current_phase, previous_phase, phase_started_at,
            incidents_in_phase, uploads_this_week, metadata_edits_this_week,
            channel_config_changes, updated_at
         FROM profile_phase
         WHERE profile_id = $1",
    )
    .bind(profile_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    let Some(curr) = phase else {
        return Err(ApiError::NotFound(format!("profile_phase {profile_id}")));
    };

    match curr.current_phase.as_str() {
        "novo" | "resfriando" => {
            return Err(ApiError::PolicyRefused(format!(
                "R-LIF-02: perfil na fase '{}' não pode realizar uploads (limite = 0)",
                curr.current_phase
            )));
        }
        "aquecendo" if curr.uploads_this_week >= 1 => {
            return Err(ApiError::PolicyRefused(
                "R-LIF-02: perfil na fase 'aquecendo' atingiu o limite máximo de 1 upload por semana"
                    .to_string(),
            ));
        }
        _ => {}
    }

    let updated: ProfilePhaseDto = sqlx::query_as(
        "UPDATE profile_phase
         SET uploads_this_week = uploads_this_week + 1,
             updated_at = now()
         WHERE profile_id = $1
         RETURNING
            profile_id, current_phase, previous_phase, phase_started_at,
            incidents_in_phase, uploads_this_week, metadata_edits_this_week,
            channel_config_changes, updated_at",
    )
    .bind(profile_id)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    record_write_audit(
        &state.pool,
        state.audit_anchor.as_ref(),
        state.jwt_secret.as_bytes(),
        &claims.sub,
        "profile.upload_registered",
        Some(profile_id),
        serde_json::json!({
            "phase": curr.current_phase,
            "media_asset_id": req.media_asset_id,
            "title": req.title,
        }),
    )
    .await?;

    Ok(Json(updated))
}

/// `POST /profiles/:profile_id/actions/metadata-edit` — Valida e registra edição de metadados conforme a fase (R-LIF-02).
pub async fn register_metadata_edit_action(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(profile_id): Path<Uuid>,
    Json(req): Json<MetadataEditActionRequest>,
) -> Result<Json<ProfilePhaseDto>, ApiError> {
    require_write_role(&claims)?;
    verify_profile_access(&claims, profile_id)?;

    let phase: Option<ProfilePhaseDto> = sqlx::query_as(
        "SELECT
            profile_id, current_phase, previous_phase, phase_started_at,
            incidents_in_phase, uploads_this_week, metadata_edits_this_week,
            channel_config_changes, updated_at
         FROM profile_phase
         WHERE profile_id = $1",
    )
    .bind(profile_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    let Some(curr) = phase else {
        return Err(ApiError::NotFound(format!("profile_phase {profile_id}")));
    };

    match curr.current_phase.as_str() {
        "novo" | "resfriando" => {
            return Err(ApiError::PolicyRefused(format!(
                "R-LIF-02: perfil na fase '{}' não pode editar metadados (limite = 0)",
                curr.current_phase
            )));
        }
        "aquecendo" if curr.metadata_edits_this_week >= 2 => {
            return Err(ApiError::PolicyRefused(
                "R-LIF-02: perfil na fase 'aquecendo' atingiu o limite máximo de 2 edições de metadados por semana"
                    .to_string(),
            ));
        }
        _ => {}
    }

    let updated: ProfilePhaseDto = sqlx::query_as(
        "UPDATE profile_phase
         SET metadata_edits_this_week = metadata_edits_this_week + 1,
             updated_at = now()
         WHERE profile_id = $1
         RETURNING
            profile_id, current_phase, previous_phase, phase_started_at,
            incidents_in_phase, uploads_this_week, metadata_edits_this_week,
            channel_config_changes, updated_at",
    )
    .bind(profile_id)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    record_write_audit(
        &state.pool,
        state.audit_anchor.as_ref(),
        state.jwt_secret.as_bytes(),
        &claims.sub,
        "profile.metadata_edit",
        Some(profile_id),
        serde_json::json!({
            "phase": curr.current_phase,
            "video_id": req.video_id,
            "field": req.field,
        }),
    )
    .await?;

    Ok(Json(updated))
}

/// `POST /profiles/:profile_id/actions/channel-config` — Valida e registra alteração de configuração do canal conforme a fase (R-LIF-02).
pub async fn register_channel_config_action(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(profile_id): Path<Uuid>,
    Json(req): Json<ChannelConfigActionRequest>,
) -> Result<Json<ProfilePhaseDto>, ApiError> {
    require_write_role(&claims)?;
    verify_profile_access(&claims, profile_id)?;

    let phase: Option<ProfilePhaseDto> = sqlx::query_as(
        "SELECT
            profile_id, current_phase, previous_phase, phase_started_at,
            incidents_in_phase, uploads_this_week, metadata_edits_this_week,
            channel_config_changes, updated_at
         FROM profile_phase
         WHERE profile_id = $1",
    )
    .bind(profile_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    let Some(curr) = phase else {
        return Err(ApiError::NotFound(format!("profile_phase {profile_id}")));
    };

    match curr.current_phase.as_str() {
        "resfriando" => {
            return Err(ApiError::PolicyRefused(
                "R-LIF-02: perfil na fase 'resfriando' não pode alterar configurações do canal (limite = 0)"
                    .to_string(),
            ));
        }
        "novo" => {
            if !req.is_basic_profile || curr.channel_config_changes >= 1 {
                return Err(ApiError::PolicyRefused(
                    "R-LIF-02: perfil na fase 'novo' só pode configurar o perfil básico uma única vez"
                        .to_string(),
                ));
            }
        }
        "aquecendo" => {
            return Err(ApiError::PolicyRefused(
                "R-LIF-02: perfil na fase 'aquecendo' não pode alterar configurações além do perfil básico inicial"
                    .to_string(),
            ));
        }
        _ => {}
    }

    let updated: ProfilePhaseDto = sqlx::query_as(
        "UPDATE profile_phase
         SET channel_config_changes = channel_config_changes + 1,
             updated_at = now()
         WHERE profile_id = $1
         RETURNING
            profile_id, current_phase, previous_phase, phase_started_at,
            incidents_in_phase, uploads_this_week, metadata_edits_this_week,
            channel_config_changes, updated_at",
    )
    .bind(profile_id)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    record_write_audit(
        &state.pool,
        state.audit_anchor.as_ref(),
        state.jwt_secret.as_bytes(),
        &claims.sub,
        "profile.channel_config",
        Some(profile_id),
        serde_json::json!({
            "phase": curr.current_phase,
            "is_basic_profile": req.is_basic_profile,
            "setting_name": req.setting_name,
        }),
    )
    .await?;

    Ok(Json(updated))
}

/// `PUT /profiles/:profile_id/automation` — Liga ou desliga automação no perfil; exige papel `admin` e motivo não vazio (R-MAN-01, D-14).
pub async fn update_profile_automation(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(profile_id): Path<Uuid>,
    Json(req): Json<ToggleAutomationRequest>,
) -> Result<Json<ProfileResponse>, ApiError> {
    require_admin_role(&claims)?;

    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::PolicyRefused(
                "R-MAN-01 / D-14: alterar automação exige motivo explícito não vazio".to_string(),
            )
        })?;

    let row: Option<ProfileResponse> = sqlx::query_as(
        "UPDATE profiles
         SET automation_enabled = $2, updated_at = now()
         WHERE id = $1
         RETURNING
            id, name, cohort_id, build_id, fingerprint_id, proxy_id, interface_id,
            network_mode, data_dir, status, channel_id, host_id, automation_enabled,
            is_synthetic, operator_checklist_confirmed_by, operator_checklist_confirmed_at,
            created_at, updated_at",
    )
    .bind(profile_id)
    .bind(req.enabled)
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
        "profile.automation_toggle",
        Some(profile_id),
        serde_json::json!({
            "automation_enabled": req.enabled,
            "reason": reason,
        }),
    )
    .await?;

    Ok(Json(r))
}

/// `POST /profiles/:profile_id/media/reuse-override` — Autoriza override de reuso de mídia entre canais; exige `admin` e motivo registrado (D-13).
pub async fn override_media_reuse(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(profile_id): Path<Uuid>,
    Json(req): Json<MediaReuseOverrideRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin_role(&claims)?;

    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::PolicyRefused(
                "D-13: override de reuso de mídia exige motivo explícito registrado pelo admin"
                    .to_string(),
            )
        })?;

    sqlx::query(
        "UPDATE media_asset
         SET reuse_override_by = $2,
             reuse_override_reason = $3
         WHERE id = $1 AND profile_id = $4",
    )
    .bind(req.media_asset_id)
    .bind(&claims.sub)
    .bind(reason)
    .bind(profile_id)
    .execute(&state.pool)
    .await
    .map_err(|e| ApiError::Database(e.to_string()))?;

    record_write_audit(
        &state.pool,
        state.audit_anchor.as_ref(),
        state.jwt_secret.as_bytes(),
        &claims.sub,
        "media.reuse_override",
        Some(profile_id),
        serde_json::json!({
            "media_asset_id": req.media_asset_id,
            "approved_by": claims.sub,
            "reason": reason,
        }),
    )
    .await?;

    Ok(Json(serde_json::json!({
        "status": "override_recorded",
        "profile_id": profile_id,
        "media_asset_id": req.media_asset_id,
        "approved_by": claims.sub,
        "reason": reason,
    })))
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
         RETURNING
            id, name, cohort_id, build_id, fingerprint_id, proxy_id, interface_id,
            network_mode, data_dir, status, channel_id, host_id, automation_enabled,
            is_synthetic, operator_checklist_confirmed_by, operator_checklist_confirmed_at,
            created_at, updated_at",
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
