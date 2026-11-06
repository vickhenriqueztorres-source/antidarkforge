//! Máquina de estados explícita da sessão de perfil (`SP-10`, `R-BEH-01`, `R-PAR-07`).
//!
//! Toda transição inválida retorna erro explícito (`SessionError::InvalidTransition`), nunca no-op.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Estados formais da sessão de um perfil (`R-BEH-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Idle,
    PreFlight,
    Warmup,
    ActiveEpisode,
    Cooldown,
    Terminated,
    Aborted,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SessionError {
    #[error("R-BEH-01: transição de estado de sessão inválida de {from:?} para {to:?} (perfil {profile_id})")]
    InvalidTransition {
        profile_id: Uuid,
        from: SessionState,
        to: SessionState,
    },

    #[error("R-PAR-07: sessão de perfil real ({0}) bloqueada no PreFlight porque a paridade da build não está verde")]
    ParityGateClosed(Uuid),
}

/// Máquina de estados de uma sessão vinculada a um `profile_id` e `run_id` (`R-BEH-01`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSessionMachine {
    pub profile_id: Uuid,
    pub run_id: Uuid,
    pub is_synthetic: bool,
    pub state: SessionState,
}

impl ProfileSessionMachine {
    pub fn new(profile_id: Uuid, run_id: Uuid, is_synthetic: bool) -> Self {
        Self {
            profile_id,
            run_id,
            is_synthetic,
            state: SessionState::Idle,
        }
    }

    /// Verifica se a aresta `from -> to` é permitida na máquina de estados (`R-BEH-01`).
    pub fn is_valid_transition(from: SessionState, to: SessionState) -> bool {
        matches!(
            (from, to),
            (SessionState::Idle, SessionState::PreFlight)
                | (SessionState::PreFlight, SessionState::Warmup)
                | (SessionState::PreFlight, SessionState::Aborted)
                | (SessionState::Warmup, SessionState::ActiveEpisode)
                | (SessionState::Warmup, SessionState::Cooldown)
                | (SessionState::Warmup, SessionState::Aborted)
                | (SessionState::ActiveEpisode, SessionState::Cooldown)
                | (SessionState::ActiveEpisode, SessionState::Aborted)
                | (SessionState::Cooldown, SessionState::ActiveEpisode)
                | (SessionState::Cooldown, SessionState::Terminated)
                | (SessionState::Cooldown, SessionState::Aborted)
        )
    }

    /// Executa transição validada. Rejeita transições inválidas com erro explícito (`R-BEH-01`).
    pub fn transition_to(&mut self, next: SessionState) -> Result<SessionState, SessionError> {
        if !Self::is_valid_transition(self.state, next) {
            return Err(SessionError::InvalidTransition {
                profile_id: self.profile_id,
                from: self.state,
                to: next,
            });
        }
        self.state = next;
        Ok(self.state)
    }

    /// Avança de `PreFlight` para `Warmup` verificando a trava de paridade da build (`R-PAR-07`).
    pub fn complete_preflight(&mut self, build_parity_green: bool) -> Result<SessionState, SessionError> {
        if !self.is_synthetic && !build_parity_green {
            self.state = SessionState::Aborted;
            return Err(SessionError::ParityGateClosed(self.profile_id));
        }
        self.transition_to(SessionState::Warmup)
    }
}
