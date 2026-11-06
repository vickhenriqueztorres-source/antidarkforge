//! Release train com rollout progressivo 10/50/100 (R-CAP-02, R-CAP-03), gate de paridade R-PAR-07 (SP-15-R3) e custo medido por perfil (R-COST-01).

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::builds::BuildParityStatus;

/// Estágios obrigatórios do rollout progressivo (`R-CAP-03`).
/// Nunca é permitido pular direto para 100%.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RolloutStage {
    Canary,
    Pct10,
    Pct50,
    Pct100,
}

impl RolloutStage {
    pub fn percentage(self) -> u8 {
        match self {
            Self::Canary => 2,
            Self::Pct10 => 10,
            Self::Pct50 => 50,
            Self::Pct100 => 100,
        }
    }
}

/// Erros do release train e medição de custo (`R-CAP-02..03`, `R-PAR-07`, `R-COST-01`).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ReleaseTrainError {
    #[error("R-CAP-02: lag de versão do Chromium ({lag} releases) excede o máximo permitido de 1 release frente ao Chrome {official_major}")]
    ReleaseLagExceeded {
        build_major: u32,
        official_major: u32,
        lag: u32,
    },

    #[error("R-CAP-03: transição de estágio de rollout inválida de {from:?} para {to:?} (obrigatório respeitar Canary -> Pct10 -> Pct50 -> Pct100)")]
    InvalidRolloutProgression {
        from: RolloutStage,
        to: RolloutStage,
    },

    #[error("SP-15-R3 / R-PAR-07: build '{build_id}' possui paridade '{parity_status:?}' — proibida promoção no release train de perfis reais sem paridade verde")]
    ParityGateNotGreenForRealProfiles {
        build_id: String,
        parity_status: BuildParityStatus,
    },

    #[error("R-COST-01: medição de custo do perfil ({0}) exige telemetria real de amostras (> 0), proibido usar estimativa fixa")]
    MissingRealTelemetrySamples(Uuid),
}

/// Estado de uma build dentro do release train (`SP-15` / `SP-15-R3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseTrainState {
    pub build_id: String,
    pub build_major: u32,
    pub official_chrome_major: u32,
    pub parity_status: BuildParityStatus,
    pub stage: RolloutStage,
}

impl ReleaseTrainState {
    /// Registra uma nova build no estágio `Canary` do release train de perfis reais,
    /// verificando o lag máximo de 1 release (`R-CAP-02`) e a trava de paridade verde (`SP-15-R3` / `R-PAR-07`).
    pub fn enroll_for_real_profiles(
        build_id: &str,
        build_major: u32,
        official_chrome_major: u32,
        parity_status: BuildParityStatus,
    ) -> Result<Self, ReleaseTrainError> {
        let lag = official_chrome_major.saturating_sub(build_major);
        if lag > 1 {
            return Err(ReleaseTrainError::ReleaseLagExceeded {
                build_major,
                official_major: official_chrome_major,
                lag,
            });
        }
        if parity_status != BuildParityStatus::Green {
            return Err(ReleaseTrainError::ParityGateNotGreenForRealProfiles {
                build_id: build_id.to_string(),
                parity_status,
            });
        }
        Ok(Self {
            build_id: build_id.to_string(),
            build_major,
            official_chrome_major,
            parity_status,
            stage: RolloutStage::Canary,
        })
    }

    /// Promove a build para o próximo estágio do rollout 10/50/100 (`R-CAP-03`),
    /// revalidando que a paridade permanece verde (`SP-15-R3` / `R-PAR-07`).
    pub fn promote_to(&mut self, target: RolloutStage) -> Result<RolloutStage, ReleaseTrainError> {
        if self.parity_status != BuildParityStatus::Green {
            return Err(ReleaseTrainError::ParityGateNotGreenForRealProfiles {
                build_id: self.build_id.clone(),
                parity_status: self.parity_status,
            });
        }
        let valid = matches!(
            (self.stage, target),
            (RolloutStage::Canary, RolloutStage::Pct10)
                | (RolloutStage::Pct10, RolloutStage::Pct50)
                | (RolloutStage::Pct50, RolloutStage::Pct100)
        );
        if !valid {
            return Err(ReleaseTrainError::InvalidRolloutProgression {
                from: self.stage,
                to: target,
            });
        }
        self.stage = target;
        Ok(self.stage)
    }
}

/// Telemetria real medida de consumo de recursos de um perfil (`R-COST-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileResourceTelemetry {
    pub profile_id: Uuid,
    pub sample_count: u32,
    pub cpu_seconds_used: u64,
    pub ram_mb_hours_used: u64,
    pub disk_mb_used: u64,
    pub egress_mb_used: u64,
}

/// Custo mensal medido em centavos de USD para um perfil (`R-COST-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeasuredProfileCost {
    pub profile_id: Uuid,
    pub compute_cents: u64,
    pub storage_cents: u64,
    pub network_cents: u64,
    pub total_cents: u64,
}

/// Calcula o custo real de um perfil a partir das métricas medidas (`R-COST-01`).
/// Recusa calcular se `sample_count == 0` (proibido estimar sem medição).
pub fn compute_measured_profile_cost(
    telemetry: &ProfileResourceTelemetry,
) -> Result<MeasuredProfileCost, ReleaseTrainError> {
    if telemetry.sample_count == 0 {
        return Err(ReleaseTrainError::MissingRealTelemetrySamples(
            telemetry.profile_id,
        ));
    }
    let compute_cents =
        (telemetry.cpu_seconds_used / 360) + (telemetry.ram_mb_hours_used / 512);
    let storage_cents = telemetry.disk_mb_used / 100;
    let network_cents = telemetry.egress_mb_used / 50;
    let total_cents = compute_cents + storage_cents + network_cents;

    Ok(MeasuredProfileCost {
        profile_id: telemetry.profile_id,
        compute_cents,
        storage_cents,
        network_cents,
        total_cents,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sp15_and_sp15_r3_release_train_10_50_100_max_lag_and_parity_gate() {
        // R-CAP-02: Lag > 1 release (ex.: build 128 vs oficial 130) é rejeitado
        assert_eq!(
            ReleaseTrainState::enroll_for_real_profiles(
                "chromium-128.0.0.1",
                128,
                130,
                BuildParityStatus::Green
            ),
            Err(ReleaseTrainError::ReleaseLagExceeded {
                build_major: 128,
                official_major: 130,
                lag: 2,
            })
        );

        // SP-15-R3 / R-PAR-07: Build sem paridade verde (Red ou Pending) não entra no release train de perfis reais
        assert_eq!(
            ReleaseTrainState::enroll_for_real_profiles(
                "chromium-130.0.6723.91-r1",
                130,
                130,
                BuildParityStatus::Red
            ),
            Err(ReleaseTrainError::ParityGateNotGreenForRealProfiles {
                build_id: "chromium-130.0.6723.91-r1".to_string(),
                parity_status: BuildParityStatus::Red,
            })
        );

        // Build com paridade verde e lag <= 1 entra em Canary e respeita estritamente 10 -> 50 -> 100 (R-CAP-03)
        let mut train = ReleaseTrainState::enroll_for_real_profiles(
            "chrome-130-verified",
            130,
            130,
            BuildParityStatus::Green,
        )
        .unwrap();
        assert_eq!(train.stage, RolloutStage::Canary);

        // Pular direto de Canary para Pct100 é proibido
        assert_eq!(
            train.promote_to(RolloutStage::Pct100),
            Err(ReleaseTrainError::InvalidRolloutProgression {
                from: RolloutStage::Canary,
                to: RolloutStage::Pct100,
            })
        );

        assert_eq!(train.promote_to(RolloutStage::Pct10).unwrap(), RolloutStage::Pct10);
        assert_eq!(train.promote_to(RolloutStage::Pct50).unwrap(), RolloutStage::Pct50);
        assert_eq!(train.promote_to(RolloutStage::Pct100).unwrap(), RolloutStage::Pct100);
    }

    #[test]
    fn test_r_cost_01_profile_cost_is_measured_from_real_telemetry() {
        let profile_id = Uuid::new_v4();
        let zero_samples = ProfileResourceTelemetry {
            profile_id,
            sample_count: 0,
            cpu_seconds_used: 0,
            ram_mb_hours_used: 0,
            disk_mb_used: 0,
            egress_mb_used: 0,
        };
        assert_eq!(
            compute_measured_profile_cost(&zero_samples),
            Err(ReleaseTrainError::MissingRealTelemetrySamples(profile_id))
        );

        let measured = ProfileResourceTelemetry {
            profile_id,
            sample_count: 48,
            cpu_seconds_used: 3_600,
            ram_mb_hours_used: 2_048,
            disk_mb_used: 1_500,
            egress_mb_used: 2_500,
        };
        let cost = compute_measured_profile_cost(&measured).unwrap();
        assert!(cost.total_cents > 0);
        assert_eq!(
            cost.total_cents,
            cost.compute_cents + cost.storage_cents + cost.network_cents
        );
    }
}
