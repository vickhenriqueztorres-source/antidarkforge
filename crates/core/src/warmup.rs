//! Sequência de warm-up e fases de vida do canal conforme `ALT-002` §3.3 (`SP-10` e `SP-10-R2`, `R-LIF-01..06`, `R-BEH-03`).

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Fases de vida do canal definidas na seção 3.3 da `ALT-002` (`R-LIF-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChannelLifecyclePhase {
    Novo,
    Aquecendo,
    Ativo,
    Resfriando,
}

impl ChannelLifecyclePhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Novo => "novo",
            Self::Aquecendo => "aquecendo",
            Self::Ativo => "ativo",
            Self::Resfriando => "resfriando",
        }
    }

    pub fn min_days_required(self) -> u32 {
        match self {
            Self::Novo => 14,
            Self::Aquecendo => 21,
            Self::Ativo => 0,
            Self::Resfriando => 7,
        }
    }
}

/// Passos obrigatórios da sequência de warm-up dentro de uma sessão (`R-BEH-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarmupStep {
    FeedHomeBrowse,
    WatchOrganicVideo,
    ScrollCommentsOrRelated,
    OpenCreatorStudio,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WarmupLifecycleError {
    #[error("R-BEH-03: sequência de warm-up fora de ordem ou proibida para a fase {phase:?}: esperado {expected:?}, recebido {actual:?}")]
    InvalidWarmupSequence {
        phase: ChannelLifecyclePhase,
        expected: WarmupStep,
        actual: WarmupStep,
    },

    #[error("R-LIF-02: ação '{action}' proibida ou acima do limite semanal na fase {phase:?}")]
    PhaseActionLimitExceeded {
        phase: ChannelLifecyclePhase,
        action: String,
    },

    #[error("R-LIF-01 / R-LIF-03: transição de fase inválida de {from:?} para {to:?} (dias na fase={days_in_phase}, incidentes={incidents})")]
    InvalidPhaseAdvance {
        from: ChannelLifecyclePhase,
        to: ChannelLifecyclePhase,
        days_in_phase: u32,
        incidents: u32,
    },
}

/// Estado do ciclo de vida e warm-up de um canal (`R-LIF-01..06`, `R-BEH-03`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelWarmupState {
    pub phase: ChannelLifecyclePhase,
    pub previous_phase: Option<ChannelLifecyclePhase>,
    pub days_in_current_phase: u32,
    pub incidents_in_phase: u32,
    pub uploads_this_week: u32,
    pub metadata_edits_this_week: u32,
    pub basic_config_done: bool,
    pub completed_warmup_steps: Vec<WarmupStep>,
}

impl ChannelWarmupState {
    /// Cria o estado inicial de um canal (`R-LIF-01`, `R-LIF-05`):
    /// canal novo começa em `Novo`; canal existente com histórico começa diretamente em `Ativo`.
    pub fn new(is_existing_channel_with_history: bool) -> Self {
        Self {
            phase: if is_existing_channel_with_history {
                ChannelLifecyclePhase::Ativo
            } else {
                ChannelLifecyclePhase::Novo
            },
            previous_phase: None,
            days_in_current_phase: 0,
            incidents_in_phase: 0,
            uploads_this_week: 0,
            metadata_edits_this_week: 0,
            basic_config_done: false,
            completed_warmup_steps: Vec::new(),
        }
    }

    /// Executa um passo da sequência de warm-up da sessão (`R-BEH-03`) respeitando a fase (`ALT-002` §3.3):
    /// - Em `Novo` e `Resfriando`, sessões são exclusivamente de consumo (`OpenCreatorStudio` proibido).
    /// - A ordem obrigatória é `FeedHomeBrowse` -> `WatchOrganicVideo` -> `ScrollCommentsOrRelated` (-> `OpenCreatorStudio` apenas em `Aquecendo`/`Ativo`).
    pub fn execute_warmup_step(&mut self, step: WarmupStep) -> Result<(), WarmupLifecycleError> {
        let expected = match self.completed_warmup_steps.len() {
            0 => WarmupStep::FeedHomeBrowse,
            1 => WarmupStep::WatchOrganicVideo,
            2 => WarmupStep::ScrollCommentsOrRelated,
            _ => {
                if matches!(
                    self.phase,
                    ChannelLifecyclePhase::Novo | ChannelLifecyclePhase::Resfriando
                ) {
                    return Err(WarmupLifecycleError::PhaseActionLimitExceeded {
                        phase: self.phase,
                        action: "studio_session_forbidden_in_consumption_only_phase".to_string(),
                    });
                }
                WarmupStep::OpenCreatorStudio
            }
        };

        if step != expected {
            return Err(WarmupLifecycleError::InvalidWarmupSequence {
                phase: self.phase,
                expected,
                actual: step,
            });
        }

        self.completed_warmup_steps.push(step);
        Ok(())
    }

    /// Tenta registrar um upload respeitando os limites da tabela da seção 3.3 da `ALT-002` (`R-LIF-02`).
    pub fn register_upload(&mut self, persona_weekly_cap: u32) -> Result<(), WarmupLifecycleError> {
        let max_allowed = match self.phase {
            ChannelLifecyclePhase::Novo | ChannelLifecyclePhase::Resfriando => 0,
            ChannelLifecyclePhase::Aquecendo => 1,
            ChannelLifecyclePhase::Ativo => persona_weekly_cap,
        };
        if self.uploads_this_week >= max_allowed {
            return Err(WarmupLifecycleError::PhaseActionLimitExceeded {
                phase: self.phase,
                action: "upload".to_string(),
            });
        }
        self.uploads_this_week += 1;
        Ok(())
    }

    /// Registra a passagem de 1 dia no calendário do canal.
    pub fn tick_day(&mut self) {
        self.days_in_current_phase += 1;
        if self.days_in_current_phase.is_multiple_of(7) {
            self.uploads_this_week = 0;
            self.metadata_edits_this_week = 0;
        }
    }

    /// Registra um incidente (`egress_changed`, `cross_channel`, `persona_changed`, etc.) e move o perfil imediatamente para `Resfriando` (`R-LIF-04`).
    pub fn trigger_incident(&mut self, _trigger: &str) {
        let prev = if self.phase == ChannelLifecyclePhase::Resfriando {
            self.previous_phase.unwrap_or(ChannelLifecyclePhase::Novo)
        } else {
            self.phase
        };
        self.previous_phase = Some(prev);
        self.phase = ChannelLifecyclePhase::Resfriando;
        self.days_in_current_phase = 0;
        self.incidents_in_phase = 0;
        self.uploads_this_week = 0;
        self.metadata_edits_this_week = 0;
    }

    /// Avança de fase exigindo o tempo mínimo da seção 3.3, zero incidentes e proibindo pulo de fase (`R-LIF-01`, `R-LIF-03`, `R-LIF-06`).
    pub fn advance_phase(
        &mut self,
        target: ChannelLifecyclePhase,
    ) -> Result<ChannelLifecyclePhase, WarmupLifecycleError> {
        let min_days = self.phase.min_days_required();
        let valid_target = match (self.phase, target) {
            (ChannelLifecyclePhase::Novo, ChannelLifecyclePhase::Aquecendo) => true,
            (ChannelLifecyclePhase::Aquecendo, ChannelLifecyclePhase::Ativo) => true,
            (ChannelLifecyclePhase::Resfriando, t) => {
                t == self.previous_phase.unwrap_or(ChannelLifecyclePhase::Novo)
            }
            _ => false,
        };

        if !valid_target
            || self.days_in_current_phase < min_days
            || self.incidents_in_phase > 0
        {
            return Err(WarmupLifecycleError::InvalidPhaseAdvance {
                from: self.phase,
                to: target,
                days_in_phase: self.days_in_current_phase,
                incidents: self.incidents_in_phase,
            });
        }

        self.previous_phase = Some(self.phase);
        self.phase = target;
        self.days_in_current_phase = 0;
        self.incidents_in_phase = 0;
        self.uploads_this_week = 0;
        self.metadata_edits_this_week = 0;
        Ok(self.phase)
    }
}
