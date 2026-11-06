//! Orçamento mensal de banda por perfil (R-NET-28 / F20): exceder a cota bloqueia novos uploads.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Orçamento mensal padrão por perfil em bytes (50 GiB).
pub const DEFAULT_MONTHLY_BANDWIDTH_QUOTA_BYTES: u64 = 50 * 1024 * 1024 * 1024;

/// Erros de controle de orçamento mensal de banda (`R-NET-28` / `F20`).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BandwidthError {
    #[error("R-NET-28 / F20: orçamento mensal de banda excedido para o perfil {profile_id} (usado: {used_bytes} B, limite: {quota_bytes} B) — upload bloqueado")]
    MonthlyUploadQuotaExceeded {
        profile_id: Uuid,
        used_bytes: u64,
        quota_bytes: u64,
    },
}

/// Estado do consumo mensal de banda de um perfil (`R-NET-28`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileBandwidthLedger {
    pub profile_id: Uuid,
    pub year_month: String,
    pub quota_bytes: u64,
    pub used_bytes: u64,
}

/// Gerenciador de orçamento de banda por perfil/mês (`R-NET-28` / `F20`).
#[derive(Debug, Default, Clone)]
pub struct MonthlyBandwidthEnforcer {
    ledgers: HashMap<(Uuid, String), ProfileBandwidthLedger>,
}

impl MonthlyBandwidthEnforcer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registra consumo de tráfego e verifica se um upload de `candidate_upload_bytes` é permitido (`R-NET-28` / `F20`).
    pub fn authorize_and_record_upload(
        &mut self,
        profile_id: Uuid,
        year_month: &str,
        quota_bytes: u64,
        candidate_upload_bytes: u64,
    ) -> Result<ProfileBandwidthLedger, BandwidthError> {
        let entry = self
            .ledgers
            .entry((profile_id, year_month.to_string()))
            .or_insert_with(|| ProfileBandwidthLedger {
                profile_id,
                year_month: year_month.to_string(),
                quota_bytes,
                used_bytes: 0,
            });

        let projected = entry.used_bytes.saturating_add(candidate_upload_bytes);
        if projected > entry.quota_bytes {
            return Err(BandwidthError::MonthlyUploadQuotaExceeded {
                profile_id,
                used_bytes: projected,
                quota_bytes: entry.quota_bytes,
            });
        }

        entry.used_bytes = projected;
        Ok(entry.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_r_net_28_f20_monthly_bandwidth_exceeded_blocks_upload() {
        let mut enforcer = MonthlyBandwidthEnforcer::new();
        let profile_id = Uuid::new_v4();
        let quota = 1_000_000_000u64; // 1 GB para teste

        let l1 = enforcer
            .authorize_and_record_upload(profile_id, "2026-11", quota, 600_000_000)
            .expect("1º upload dentro da cota");
        assert_eq!(l1.used_bytes, 600_000_000);

        // 2º upload que ultrapassa 1 GB -> bloqueado (R-NET-28 / F20)
        assert_eq!(
            enforcer.authorize_and_record_upload(profile_id, "2026-11", quota, 500_000_000),
            Err(BandwidthError::MonthlyUploadQuotaExceeded {
                profile_id,
                used_bytes: 1_100_000_000,
                quota_bytes: quota,
            })
        );
    }
}
