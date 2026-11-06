//! Contabilidade de tráfego, política de retenção (`R-RN-23`), desvio de 5× da mediana do cohort (`R-RN-25`),
//! limite de 200 conexões por perfil (`R-RN-27`), sonda TCP/IP passiva (`R-NX-03`), coerência de latência (`R-NX-04`)
//! e nota composta do grupo/proxy (`R-NX-08`) — `SP-09` e `SP-09-R2` (`ALT-002`).

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::bypass::AlertSeverity;

/// Retenção em dias para eventos `allowed` (`R-RN-23`: 30 dias).
pub const RETENTION_DAYS_ALLOWED: u32 = 30;

/// Retenção em dias para eventos `blocked` e `observed` (`R-RN-23`: 1 ano = 365 dias).
pub const RETENTION_DAYS_BLOCKED_OR_OBSERVED: u32 = 365;

/// Limite de conexões simultâneas por perfil acima do qual é emitido alerta (`R-RN-27`).
pub const MAX_CONNECTIONS_PER_PROFILE_ALERT: usize = 200;

/// Multiplicador de desvio sobre a mediana de tráfego do cohort que dispara alerta (`R-RN-25`).
pub const COHORT_TRAFFIC_MEDIAN_MULTIPLIER_ALERT: f64 = 5.0;

/// Retorna o prazo de retenção em dias segundo a decisão do evento (`R-RN-23`).
pub fn retention_days_for_decision(decision: &str) -> u32 {
    match decision {
        "allowed" => RETENTION_DAYS_ALLOWED,
        "blocked" | "observed" => RETENTION_DAYS_BLOCKED_OR_OBSERVED,
        _ => RETENTION_DAYS_BLOCKED_OR_OBSERVED,
    }
}

/// Alerta de anomalia de volume de tráfego ou número de conexões (`R-RN-25`, `R-RN-27`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrafficAnomalyAlert {
    pub profile_id: Uuid,
    pub rule_id: String,
    pub severity: AlertSeverity,
    pub observed_value: f64,
    pub threshold_value: f64,
    pub detail: String,
}

/// Avalia se o tráfego diário de um perfil excede `5×` a mediana do seu cohort (`R-RN-25`).
pub fn evaluate_cohort_traffic_deviation(
    profile_id: Uuid,
    profile_daily_bytes: u64,
    cohort_peer_daily_bytes: &[u64],
) -> Option<TrafficAnomalyAlert> {
    if cohort_peer_daily_bytes.is_empty() {
        return None;
    }
    let mut sorted = cohort_peer_daily_bytes.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    let median = if sorted.len().is_multiple_of(2) {
        (sorted[mid - 1] as f64 + sorted[mid] as f64) / 2.0
    } else {
        sorted[mid] as f64
    };

    if median <= 0.0 {
        return None;
    }

    let threshold = median * COHORT_TRAFFIC_MEDIAN_MULTIPLIER_ALERT;
    let observed = profile_daily_bytes as f64;
    if observed > threshold {
        Some(TrafficAnomalyAlert {
            profile_id,
            rule_id: "R-RN-25".to_string(),
            severity: AlertSeverity::High,
            observed_value: observed,
            threshold_value: threshold,
            detail: format!(
                "tráfego diário ({observed} bytes) excedeu 5x a mediana do cohort ({median} bytes)"
            ),
        })
    } else {
        None
    }
}

/// Avalia se o número de conexões abertas por um perfil ultrapassa 200 (`R-RN-27`).
pub fn evaluate_profile_connection_limit(
    profile_id: Uuid,
    active_connections: usize,
) -> Option<TrafficAnomalyAlert> {
    if active_connections > MAX_CONNECTIONS_PER_PROFILE_ALERT {
        Some(TrafficAnomalyAlert {
            profile_id,
            rule_id: "R-RN-27".to_string(),
            severity: AlertSeverity::Medium,
            observed_value: active_connections as f64,
            threshold_value: MAX_CONNECTIONS_PER_PROFILE_ALERT as f64,
            detail: format!(
                "perfil abriu {active_connections} conexões simultâneas (limite de alerta = {MAX_CONNECTIONS_PER_PROFILE_ALERT})"
            ),
        })
    } else {
        None
    }
}

/// Resultado da avaliação da sonda passiva TCP/IP (`SP-09-R2` / `ALT-002`, `R-NX-03`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PassiveTcpIpProbeResult {
    pub group_id: String,
    pub expected_os_class: String,
    pub observed_exit_os_class: String,
    pub observed_ttl: u8,
    pub observed_mss: u16,
    pub os_mismatch: bool,
    /// `R-NX-03`: divergência gera alerta mas NÃO bloqueia a operação.
    pub blocks_execution: bool,
    pub alert_message: Option<String>,
}

/// Avalia a sonda TCP/IP passiva (`R-NX-03`): se o SO aparente na saída (`observed_exit_os_class`)
/// divergir do SO do cohort (ex.: `"Linux"` num proxy SOCKS5 quando o perfil declara `"Windows"`),
/// gera alerta sem bloquear (`blocks_execution = false`).
pub fn evaluate_passive_tcpip_probe(
    group_id: &str,
    expected_os_class: &str,
    observed_exit_os_class: &str,
    observed_ttl: u8,
    observed_mss: u16,
) -> PassiveTcpIpProbeResult {
    let mismatch = !expected_os_class.eq_ignore_ascii_case(observed_exit_os_class);
    let alert_message = if mismatch {
        Some(format!(
            "R-NX-03: SO aparente na saída TCP/IP do grupo '{group_id}' ('{observed_exit_os_class}', TTL={observed_ttl}, MSS={observed_mss}) diverge do SO do cohort ('{expected_os_class}')"
        ))
    } else {
        None
    };

    PassiveTcpIpProbeResult {
        group_id: group_id.to_string(),
        expected_os_class: expected_os_class.to_string(),
        observed_exit_os_class: observed_exit_os_class.to_string(),
        observed_ttl,
        observed_mss,
        os_mismatch: mismatch,
        blocks_execution: false,
        alert_message,
    }
}

/// Decisão de coerência de latência e país do proxy (`SP-09-R2` / `ALT-002`, `R-NX-04`, `D-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyAllocationVerdict {
    /// Latência dentro do limite baixo e país igual ao do operador.
    Approved,
    /// Latência entre `latency_alert_ms` e `latency_reject_ms`: aprovado com alerta.
    ApprovedWithLatencyAlert { observed_rtt_ms: u32, alert_ms: u32 },
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProxyAllocationError {
    #[error("D-11 / R-NX-06: proxy no país '{proxy_country}' recusado — deve coincidir com o país do operador ('{operator_country}')")]
    CountryMismatch {
        operator_country: String,
        proxy_country: String,
    },

    #[error("R-NX-04: latência observada ({observed_rtt_ms} ms) excede o limite máximo de rejeição ({reject_ms} ms) na alocação")]
    LatencyAboveRejectThreshold { observed_rtt_ms: u32, reject_ms: u32 },
}

/// Valida país (`D-11`) e coerência de latência (`R-NX-04`) na alocação do proxy de um grupo.
pub fn evaluate_proxy_latency_and_country(
    operator_country: &str,
    proxy_country: &str,
    observed_rtt_ms: u32,
    latency_alert_ms: u32,
    latency_reject_ms: u32,
) -> Result<ProxyAllocationVerdict, ProxyAllocationError> {
    if !operator_country.eq_ignore_ascii_case(proxy_country) {
        return Err(ProxyAllocationError::CountryMismatch {
            operator_country: operator_country.to_string(),
            proxy_country: proxy_country.to_string(),
        });
    }

    if observed_rtt_ms > latency_reject_ms {
        return Err(ProxyAllocationError::LatencyAboveRejectThreshold {
            observed_rtt_ms,
            reject_ms: latency_reject_ms,
        });
    }

    if observed_rtt_ms > latency_alert_ms {
        Ok(ProxyAllocationVerdict::ApprovedWithLatencyAlert {
            observed_rtt_ms,
            alert_ms: latency_alert_ms,
        })
    } else {
        Ok(ProxyAllocationVerdict::Approved)
    }
}

/// Calcula a nota composta `[0.0, 100.0]` da saída de rede / proxy de um grupo (`R-NX-08`).
pub fn compute_proxy_group_score(
    os_mismatch: bool,
    observed_rtt_ms: u32,
    latency_alert_ms: u32,
    latency_reject_ms: u32,
    egress_changed_recently: bool,
) -> f64 {
    let mut score = 100.0_f64;
    if os_mismatch {
        score -= 25.0;
    }
    if egress_changed_recently {
        score -= 40.0;
    }
    if observed_rtt_ms > latency_reject_ms {
        score -= 50.0;
    } else if observed_rtt_ms > latency_alert_ms {
        score -= 15.0;
    }
    score.clamp(0.0, 100.0)
}
