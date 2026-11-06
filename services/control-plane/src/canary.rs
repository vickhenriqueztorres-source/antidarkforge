use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Estado operacional do canário permanente em execução paralela à frota (R-CAN-01).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermanentCanary {
    pub canary_profile_id: Uuid,
    pub cohort_id: Uuid,
    pub canary_build_id: Uuid,
    pub fleet_build_id: Uuid,
    pub is_running_in_parallel: bool,
    pub started_at: DateTime<Utc>,
}

/// Telemetria de saúde observada no canário versus resto da frota do cohort (RB-03).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryHealthObservation {
    pub canary_degraded: bool,
    pub fleet_degraded: bool,
    pub symptom: String,
    pub observed_at: DateTime<Utc>,
}

/// Causa suspeita classificada pelo monitor de canário (R-CAN-02 / RB-03).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CanarySuspectKind {
    /// Apenas o canário degradou enquanto o resto do cohort segue saudável -> build do canário é suspeita.
    CanaryBuildSuspect,
    /// Tanto o canário quanto a frota degradaram -> ambiente compartilhado (rede, driver, host).
    SharedEnvironmentSuspect,
}

/// Incidente aberto automaticamente quando o canário permanente apresenta degradação (R-CAN-02).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryIncident {
    pub incident_id: Uuid,
    pub cohort_id: Uuid,
    pub canary_profile_id: Uuid,
    pub suspected_build_id: Option<Uuid>,
    pub suspect_kind: CanarySuspectKind,
    pub symptom: String,
    pub opened_at: DateTime<Utc>,
}

impl PermanentCanary {
    /// Inicia um canário permanente em paralelo à frota (R-CAN-01).
    pub fn start_parallel(
        canary_profile_id: Uuid,
        cohort_id: Uuid,
        canary_build_id: Uuid,
        fleet_build_id: Uuid,
    ) -> Self {
        Self {
            canary_profile_id,
            cohort_id,
            canary_build_id,
            fleet_build_id,
            is_running_in_parallel: true,
            started_at: Utc::now(),
        }
    }

    /// Avalia uma observação de saúde do canário e, se degradado, abre incidente
    /// apontando o `canary_build_id` como suspeito (R-CAN-02 / RB-03).
    pub fn evaluate_health(&self, obs: &CanaryHealthObservation) -> Option<CanaryIncident> {
        if !self.is_running_in_parallel || !obs.canary_degraded {
            return None;
        }

        let (suspect_kind, suspected_build_id) = if !obs.fleet_degraded {
            (
                CanarySuspectKind::CanaryBuildSuspect,
                Some(self.canary_build_id),
            )
        } else {
            (
                CanarySuspectKind::SharedEnvironmentSuspect,
                Some(self.canary_build_id),
            )
        };

        Some(CanaryIncident {
            incident_id: Uuid::new_v4(),
            cohort_id: self.cohort_id,
            canary_profile_id: self.canary_profile_id,
            suspected_build_id,
            suspect_kind,
            symptom: obs.symptom.clone(),
            opened_at: obs.observed_at,
        })
    }
}
