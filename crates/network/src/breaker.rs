//! Circuit breaker por proxy/túnel (R-NET-25): 3 falhas consecutivas colocam o proxy em quarentena por 15 minutos.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Limiar de falhas consecutivas que abre o circuit breaker (`R-NET-25`).
pub const PROXY_BREAKER_FAILURE_THRESHOLD: u32 = 3;

/// Duração da quarentena após 3 falhas consecutivas: 15 minutos (`900 s`, `R-NET-25`).
pub const PROXY_QUARANTINE_DURATION_SECS: u64 = 15 * 60;

/// Estado do circuit breaker de um endpoint de proxy (`R-NET-25`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyBreakerState {
    Closed { consecutive_failures: u32 },
    Quarantined { remaining_secs: u64 },
}

/// Erros do circuit breaker de proxy (`R-NET-25`).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProxyBreakerError {
    #[error("R-NET-25: proxy '{endpoint_id}' em quarentena por mais {remaining_secs}s após 3 falhas consecutivas")]
    ProxyInQuarantine {
        endpoint_id: String,
        remaining_secs: u64,
    },
}

/// Circuit breaker por endpoint de proxy/túnel (`R-NET-25`).
#[derive(Debug, Clone)]
pub struct ProxyCircuitBreaker {
    pub endpoint_id: String,
    pub state: ProxyBreakerState,
}

impl ProxyCircuitBreaker {
    pub fn new(endpoint_id: &str) -> Self {
        Self {
            endpoint_id: endpoint_id.to_string(),
            state: ProxyBreakerState::Closed {
                consecutive_failures: 0,
            },
        }
    }

    /// Verifica se o proxy pode receber tráfego ou abertura de sessão.
    pub fn ensure_available(&self) -> Result<(), ProxyBreakerError> {
        if let ProxyBreakerState::Quarantined { remaining_secs } = self.state {
            if remaining_secs > 0 {
                return Err(ProxyBreakerError::ProxyInQuarantine {
                    endpoint_id: self.endpoint_id.clone(),
                    remaining_secs,
                });
            }
        }
        Ok(())
    }

    /// Registra uma falha de probe/túnel; ao atingir 3 falhas consecutivas, entra em quarentena de 15 min (`R-NET-25`).
    pub fn record_failure(&mut self) -> ProxyBreakerState {
        match self.state {
            ProxyBreakerState::Closed {
                consecutive_failures,
            } => {
                let next = consecutive_failures + 1;
                if next >= PROXY_BREAKER_FAILURE_THRESHOLD {
                    self.state = ProxyBreakerState::Quarantined {
                        remaining_secs: PROXY_QUARANTINE_DURATION_SECS,
                    };
                } else {
                    self.state = ProxyBreakerState::Closed {
                        consecutive_failures: next,
                    };
                }
            }
            ProxyBreakerState::Quarantined { .. } => {
                self.state = ProxyBreakerState::Quarantined {
                    remaining_secs: PROXY_QUARANTINE_DURATION_SECS,
                };
            }
        }
        self.state
    }

    /// Registra sucesso de probe/conexão quando o circuit breaker está fechado.
    pub fn record_success(&mut self) {
        if matches!(self.state, ProxyBreakerState::Closed { .. }) {
            self.state = ProxyBreakerState::Closed {
                consecutive_failures: 0,
            };
        }
    }

    /// Avança o relógio da quarentena; quando os 900s expiram, reabre para tentativa.
    pub fn advance_time_secs(&mut self, elapsed_secs: u64) {
        if let ProxyBreakerState::Quarantined { remaining_secs } = self.state {
            let left = remaining_secs.saturating_sub(elapsed_secs);
            if left == 0 {
                self.state = ProxyBreakerState::Closed {
                    consecutive_failures: 0,
                };
            } else {
                self.state = ProxyBreakerState::Quarantined {
                    remaining_secs: left,
                };
            }
        }
    }
}
