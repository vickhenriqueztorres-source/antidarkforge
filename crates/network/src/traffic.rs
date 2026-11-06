//! Contabilidade de tráfego, política de retenção (`R-RN-23`), desvio de 5× da mediana do cohort (`R-RN-25`),
//! limite de 200 conexões por perfil (`R-RN-27`), sonda TCP/IP passiva (`R-NX-03`), coerência de pilha TCP/IP
//! `wireguard` vs `socks5` (`R-NX-01`, `R-NX-02`, `D-12` — `SP-19`), coerência de latência (`R-NX-04`)
//! e nota composta do grupo/proxy (`R-NX-08`) — `SP-09`, `SP-09-R2` (`ALT-002`) e `SP-19` (`ALT-004`).

use antidetect_core::mode::{FullDeploymentFile, GroupTransport};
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

/// Parâmetros de entrada para verificação completa da coerência da pilha TCP/IP (`SP-19`, `R-NX-01`, `R-NX-02`, `R-NX-03`, `D-12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpIpStackCoherenceInput {
    pub group_id: String,
    pub transport: GroupTransport,
    /// Classe de SO declarada pelo cohort/perfil (ex.: `"Windows"`).
    pub declared_os_class: String,
    /// Classe de SO reportada/inferida pelo endpoint de saída na sonda TCP/IP (ex.: `"Windows"` ou `"Linux"`).
    pub observed_exit_os_class: String,
    /// TTL observado nos pacotes TCP de saída (Windows 11 nativo = `128`, faixa após hops `65..=128`; Linux = `<= 64`).
    pub observed_ttl: u8,
    /// MSS observado no SYN TCP (ex.: `1380` no túnel WireGuard vs `1460` em Ethernet direta).
    pub observed_mss: u16,
    /// TCP Window Size inicial observada no SYN (ex.: `64240` / `65535` no Windows vs `29200` / `14600` no Linux).
    pub observed_tcp_window: u32,
}

/// Relatório auditável de coerência de pilha TCP/IP e sinal residual de túnel WireGuard (`SP-19`, `R-NX-01..03`, `R-NX-08`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TcpIpStackCoherenceReport {
    pub group_id: String,
    pub transport: GroupTransport,
    pub stack_coherent: bool,
    pub os_mismatch: bool,
    pub ttl_mismatch: bool,
    pub window_mismatch: bool,
    pub pmtu_anomaly: bool,
    pub host_tcp_stack_preserved: bool,
    /// `R-NX-03`: divergência na sonda passiva gera alerta e reduz `proxy_score`, mas NÃO bloqueia por padrão (`false`).
    pub blocks_execution: bool,
    /// Nota calculada para o grupo/proxy integrando com `compute_proxy_group_score` (`R-NX-08`).
    pub computed_proxy_score: f64,
    pub residual_mss_bytes: Option<u16>,
    pub mss_reduction_from_ethernet: u16,
    /// Sinal residual de redução de MSS no transporte `wireguard` (`R-NX-02`).
    pub residual_tunnel_mss_signal: Option<String>,
    pub alerts: Vec<String>,
    pub recommendation: Option<String>,
}

/// Janelas TCP iniciais clássicas de kernel Linux default (que denunciam proxy `socks5` em servidor Linux).
const LINUX_TYPICAL_TCP_WINDOWS: [u32; 5] = [29200, 14600, 5840, 28960, 14480];

/// Verifica a coerência da pilha TCP/IP na saída do grupo (`SP-19`, `R-NX-01`, `R-NX-02`, `R-NX-03`, `R-NX-08`, `D-12`).
///
/// - Detecta divergência entre `declared_os_class` e `observed_exit_os_class` (`os_mismatch`).
/// - Detecta `ttl_mismatch`: para perfis `Windows` (TTL inicial 128), exige `observed_ttl` em `65..=128`;
///   qualquer `observed_ttl <= 64` denuncia pilha Linux (mesmo se a string de SO tentar fingir `"Windows"`).
/// - Detecta `window_mismatch`: janelas TCP típicas de Linux (`29200`, `14600`, `5840`, etc. ou `< 8192`) quando o perfil declara `Windows`.
/// - Detecta `pmtu_anomaly`: `observed_mss < 1220` ou `observed_mss > 1460`.
/// - Registra honestamente o sinal residual de redução de MSS (`R-NX-02`) quando o transporte é `wireguard`.
pub fn verify_tcpip_stack_coherence(
    input: &TcpIpStackCoherenceInput,
) -> TcpIpStackCoherenceReport {
    let os_mismatch = !input
        .declared_os_class
        .trim()
        .eq_ignore_ascii_case(input.observed_exit_os_class.trim());

    let declares_windows = input
        .declared_os_class
        .to_ascii_lowercase()
        .contains("win");

    let ttl_mismatch = if declares_windows {
        !(65..=128).contains(&input.observed_ttl)
    } else {
        input.observed_ttl == 0 || input.observed_ttl > 64
    };

    let window_mismatch = if declares_windows {
        LINUX_TYPICAL_TCP_WINDOWS.contains(&input.observed_tcp_window)
            || input.observed_tcp_window < 8192
    } else {
        false
    };

    let pmtu_anomaly = input.observed_mss < 1220 || input.observed_mss > 1460;

    let host_tcp_stack_preserved = input.transport == GroupTransport::Wireguard
        && !os_mismatch
        && !ttl_mismatch
        && !window_mismatch;

    let stack_coherent = host_tcp_stack_preserved && !pmtu_anomaly;

    let mss_reduction_from_ethernet = 1460u16.saturating_sub(input.observed_mss);

    let (residual_mss_bytes, residual_tunnel_mss_signal) = match input.transport {
        GroupTransport::Wireguard => {
            let signal = format!(
                "R-NX-02: túnel wireguard no grupo '{}' preserva pilha TCP/IP nativa do Windows (TTL={}), com redução honesta de MSS={} vs 1460 Ethernet (delta={} bytes frente a 1460 Ethernet) registrada como sinal residual",
                input.group_id,
                input.observed_ttl,
                input.observed_mss,
                mss_reduction_from_ethernet
            );
            (Some(input.observed_mss), Some(signal))
        }
        GroupTransport::Socks5 => (None, None),
    };

    let mut alerts = Vec::new();
    if os_mismatch {
        alerts.push(format!(
            "R-NX-03: SO aparente na saída TCP/IP do grupo '{}' ('{}') diverge do SO declarado no cohort ('{}')",
            input.group_id, input.observed_exit_os_class, input.declared_os_class
        ));
    }
    if ttl_mismatch {
        alerts.push(format!(
            "R-NX-01 / R-NX-03: TTL observado ({}) no grupo '{}' é incompatível com pilha nativa '{}' (esperado 65..=128 para Windows 11; TTL<=64 indica kernel Linux)",
            input.observed_ttl, input.group_id, input.declared_os_class
        ));
    }
    if window_mismatch {
        alerts.push(format!(
            "R-NX-01 / R-NX-03: TCP Window Size ({}) no grupo '{}' apresenta assinatura de kernel Linux em vez de Windows 11",
            input.observed_tcp_window, input.group_id
        ));
    }
    if input.transport == GroupTransport::Socks5 {
        alerts.push(format!(
            "D-12 / R-NX-01: grupo '{}' opera com transporte socks5, expondo a pilha TCP/IP do servidor remoto em vez do Windows 11 do host",
            input.group_id
        ));
    }
    if pmtu_anomaly {
        alerts.push(format!(
            "R-NX-02: anomalia de PMTU/MSS no grupo '{}': MSS observado ({}) fora da faixa operacional segura (1220..=1460)",
            input.group_id, input.observed_mss
        ));
    }

    let recommendation = if os_mismatch
        || ttl_mismatch
        || window_mismatch
        || input.transport == GroupTransport::Socks5
    {
        Some(
            "Use sempre wireguard em vez de socks5, ou garanta que o endpoint de saída preserve a assinatura TCP do Windows 11 (TTL=128, Window=64240+)"
                .to_string(),
        )
    } else if pmtu_anomaly {
        Some(
            "Ajuste o MTU do túnel WireGuard para a faixa recomendada (MSS entre 1220 e 1420 bytes) para evitar blackhole PMTU ou fragmentação anômala"
                .to_string(),
        )
    } else {
        None
    };

    let any_stack_divergence =
        os_mismatch || ttl_mismatch || window_mismatch || input.transport == GroupTransport::Socks5;
    let computed_proxy_score =
        compute_proxy_group_score(any_stack_divergence, 30, 85, 180, false);

    TcpIpStackCoherenceReport {
        group_id: input.group_id.clone(),
        transport: input.transport,
        stack_coherent,
        os_mismatch,
        ttl_mismatch,
        window_mismatch,
        pmtu_anomaly,
        host_tcp_stack_preserved,
        blocks_execution: false,
        computed_proxy_score,
        residual_mss_bytes,
        mss_reduction_from_ethernet,
        residual_tunnel_mss_signal,
        alerts,
        recommendation,
    }
}

/// Audita os grupos de rede de `config/deployment.yaml` verificando se todos usam `wireguard` (`D-12`, `R-NX-01`, `SP-19`).
/// Retorna lista vazia quando todos os grupos estão padronizados em `wireguard`, ou alertas para grupos em `socks5`.
pub fn audit_deployment_groups_wireguard(deployment_file: &FullDeploymentFile) -> Vec<String> {
    let mut warnings = Vec::new();
    if let Some(ref spec) = deployment_file.deployment {
        for group in &spec.network.groups {
            if group.transport != GroupTransport::Wireguard {
                warnings.push(format!(
                    "D-12 / SP-19: grupo '{}' utiliza {:?} em vez de wireguard — recomenda-se migrar para wireguard para preservar a pilha TCP/IP nativa do Windows 11",
                    group.id, group.transport
                ));
            }
        }
    }
    warnings
}
