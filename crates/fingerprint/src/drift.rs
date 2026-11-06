use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::generate::{compute_fingerprint_checksum, ProfileFingerprint, VaryingSignals};

/// Tipo de evento de deriva programada (§7.8 / §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DriftEventType {
    Build,
    Driver,
    Scale,
    Resolution,
    Reimage,
}

/// Evento planejado de deriva de fingerprint com janela explícita (R-DRV-01).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftPlanEntry {
    pub id: Uuid,
    pub profile_id: Uuid,
    pub event_type: DriftEventType,
    pub window_start: DateTime<Utc>,
    pub window_end: DateTime<Utc>,
    pub from_version: u32,
    pub to_version: u32,
    pub reason: String,
    pub actor: String,
    pub applied_at: Option<DateTime<Utc>>,
}

/// Incidente crítico aberto quando o fingerprint muda entre sessões sem evento válido em `drift_plan` (R-FP-11 / F11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnplannedDriftIncident {
    pub incident_id: Uuid,
    pub profile_id: Uuid,
    pub failure_code: String,
    pub expected_checksum: String,
    pub observed_checksum: String,
    pub profile_frozen: bool,
    pub detected_at: DateTime<Utc>,
    pub reason: String,
}

/// Erros de planejamento e aplicação de deriva de fingerprint (R-DRV-01..03, R-FP-11).
#[derive(Debug, Error)]
pub enum DriftError {
    #[error("janela de drift inválida: window_end deve ser posterior a window_start (R-DRV-01)")]
    InvalidDriftWindow,

    #[error("deriva não monotônica: to_version ({to_version}) deve ser maior que from_version ({from_version}) (R-DRV-02)")]
    NonMonotonicVersion { from_version: u32, to_version: u32 },

    #[error("drift de perfil não pode alterar sinal constante do cohort ({signal}) (R-DRV-02)")]
    ConstantSignalMutationForbidden { signal: String },

    #[error("mudança de fingerprint detectada sem evento válido na janela de drift_plan — incidente F11 aberto (R-FP-11)")]
    UnplannedDriftDetected(Box<UnplannedDriftIncident>),
}

impl DriftPlanEntry {
    /// Cria uma entrada de `drift_plan` validando a janela temporal (R-DRV-01) e monotonicidade de versão (R-DRV-02).
    #[allow(clippy::too_many_arguments)]
    pub fn new_checked(
        profile_id: Uuid,
        event_type: DriftEventType,
        window_start: DateTime<Utc>,
        window_end: DateTime<Utc>,
        from_version: u32,
        to_version: u32,
        reason: String,
        actor: String,
    ) -> Result<Self, DriftError> {
        if window_end <= window_start {
            return Err(DriftError::InvalidDriftWindow);
        }
        if to_version <= from_version {
            return Err(DriftError::NonMonotonicVersion {
                from_version,
                to_version,
            });
        }
        Ok(Self {
            id: Uuid::new_v4(),
            profile_id,
            event_type,
            window_start,
            window_end,
            from_version,
            to_version,
            reason,
            actor,
            applied_at: None,
        })
    }

    /// Verifica se o instante `now` está dentro da janela autorizada deste evento de drift.
    pub fn is_within_window(&self, now: DateTime<Utc>) -> bool {
        now >= self.window_start && now <= self.window_end
    }
}

/// Aplica uma transição de deriva planejada a um fingerprint, garantindo que:
/// 1. Existe evento válido na janela temporal ativa (R-DRV-01, R-FP-11 / F11).
/// 2. Nenhum sinal constante do cohort foi alterado (R-DRV-02).
/// 3. A versão avança monotonicamente (R-DRV-02).
pub fn apply_planned_drift(
    current: &ProfileFingerprint,
    proposed_next: &ProfileFingerprint,
    plan_entries: &[DriftPlanEntry],
    profile_id: Uuid,
    now: DateTime<Utc>,
) -> Result<ProfileFingerprint, DriftError> {
    // R-DRV-02: Drift NUNCA pode alterar sinal constante do cohort (GPU, fontes, fuso, locale, SO, ruído)
    if current.constants != proposed_next.constants {
        let mut changed = "unknown";
        if current.constants.os_template != proposed_next.constants.os_template {
            changed = "os_template";
        } else if current.constants.gpu_renderer != proposed_next.constants.gpu_renderer {
            changed = "gpu_renderer";
        } else if current.constants.fonts_profile != proposed_next.constants.fonts_profile {
            changed = "fonts_profile";
        } else if current.constants.timezone != proposed_next.constants.timezone {
            changed = "timezone";
        } else if current.constants.locale != proposed_next.constants.locale {
            changed = "locale";
        } else if current.constants.canvas_noise_budget != proposed_next.constants.canvas_noise_budget
            || current.constants.audio_noise_budget != proposed_next.constants.audio_noise_budget
        {
            changed = "noise_budget";
        }
        return Err(DriftError::ConstantSignalMutationForbidden {
            signal: changed.to_string(),
        });
    }

    // Se o fingerprint mudou entre sessões, exige evento registrado na janela ativa (R-FP-11 / F11)
    if current.checksum != proposed_next.checksum || current.version != proposed_next.version {
        if proposed_next.version <= current.version {
            return Err(DriftError::NonMonotonicVersion {
                from_version: current.version,
                to_version: proposed_next.version,
            });
        }

        let matching_event = plan_entries.iter().find(|e| {
            e.profile_id == profile_id
                && e.from_version == current.version
                && e.to_version == proposed_next.version
                && e.is_within_window(now)
        });

        if matching_event.is_none() {
            return Err(DriftError::UnplannedDriftDetected(Box::new(
                UnplannedDriftIncident {
                    incident_id: Uuid::new_v4(),
                    profile_id,
                    failure_code: "F11".to_string(),
                    expected_checksum: current.checksum.clone(),
                    observed_checksum: proposed_next.checksum.clone(),
                    profile_frozen: true,
                    detected_at: now,
                    reason: "mudança de fingerprint sem evento correspondente na janela de fingerprint_drift_plan (R-FP-11 / F11)".to_string(),
                },
            )));
        }
    }

    let mut updated = proposed_next.clone();
    updated.checksum =
        compute_fingerprint_checksum(updated.version, &updated.constants, &updated.varying);
    Ok(updated)
}

/// Constrói uma proposta de novo fingerprint variando apenas os sinais variáveis permitidos (R-DRV-02).
pub fn propose_varying_drift(
    current: &ProfileFingerprint,
    to_version: u32,
    new_varying: VaryingSignals,
) -> ProfileFingerprint {
    let checksum = compute_fingerprint_checksum(to_version, &current.constants, &new_varying);
    ProfileFingerprint {
        version: to_version,
        constants: current.constants.clone(),
        varying: new_varying,
        checksum,
    }
}
