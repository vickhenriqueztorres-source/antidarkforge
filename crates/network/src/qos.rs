//! Limite de banda (QoS) por perfil sem colisão por caminho de binário (§6.11 / R-RN-30..32).

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Limite padrão de banda por perfil: 20 Mbps (§6.11 / R-RN-30).
pub const DEFAULT_PROFILE_MAX_MBPS: u32 = 20;

/// Mecanismo de identificação do perfil para aplicação de QoS (§6.11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum QosClassifier {
    /// Classificação individual por SID de processo ou porta local dedicada do perfil.
    PerProfileSidAndJob {
        profile_id: Uuid,
        process_sid: String,
    },
    /// Proibido quando múltiplos perfis compartilham o mesmo `chrome.exe` (§6.11).
    AppPathNameMatchCondition { binary_path: String },
}

/// Controlador de QoS por perfil (token bucket determinístico — R-RN-30).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileQosLimiter {
    pub profile_id: Uuid,
    pub process_sid: String,
    pub max_mbps: u32,
    pub max_bytes_per_sec: u64,
}

/// Erros de configuração e aplicação de QoS (§6.11).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum QosError {
    #[error("§6.11: AppPathNameMatchCondition em '{0}' é proibido pois aplicaria o mesmo limite somado a todos os perfis que usam o mesmo binário")]
    SharedBinaryAppPathConditionForbidden(String),

    #[error("R-RN-30: limite de banda inválido ({0} Mbps)")]
    InvalidBandwidthLimit(u32),
}

impl ProfileQosLimiter {
    /// Cria um limitador de QoS por perfil com padrão de 20 Mbps, recusando `AppPathNameMatchCondition` (§6.11, R-RN-30).
    pub fn new(classifier: QosClassifier, max_mbps: Option<u32>) -> Result<Self, QosError> {
        let (profile_id, process_sid) = match classifier {
            QosClassifier::PerProfileSidAndJob {
                profile_id,
                process_sid,
            } => (profile_id, process_sid),
            QosClassifier::AppPathNameMatchCondition { binary_path } => {
                return Err(QosError::SharedBinaryAppPathConditionForbidden(binary_path));
            }
        };

        let mbps = max_mbps.unwrap_or(DEFAULT_PROFILE_MAX_MBPS);
        if mbps == 0 {
            return Err(QosError::InvalidBandwidthLimit(mbps));
        }

        let max_bytes_per_sec = u64::from(mbps) * 1_000_000 / 8;
        Ok(Self {
            profile_id,
            process_sid,
            max_mbps: mbps,
            max_bytes_per_sec,
        })
    }

    /// Simula/aplica o shaping de tráfego em uma janela de 1 segundo, limitando o throughput a `max_bytes_per_sec` (R-RN-30).
    pub fn shape_bytes_in_one_second(&self, requested_bytes: u64) -> (u64, u64) {
        let transmitted = requested_bytes.min(self.max_bytes_per_sec);
        let throttled = requested_bytes.saturating_sub(transmitted);
        (transmitted, throttled)
    }

    /// Retorna a taxa máxima transmitida em Mbps para uma carga solicitada em 1 segundo.
    pub fn effective_mbps_for_load(&self, requested_mbps: u32) -> u32 {
        let req_bytes = u64::from(requested_mbps) * 1_000_000 / 8;
        let (tx_bytes, _) = self.shape_bytes_in_one_second(req_bytes);
        ((tx_bytes * 8) / 1_000_000) as u32
    }
}
