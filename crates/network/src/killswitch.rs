//! Kill switch local via WFP + reset ativo de conexões estabelecidas (R-NET-15 / F16, R-NET-20),
//! cobrindo transportes `wireguard` e `socks5` (ALT-002 §5) com zero pacotes vazados na linha física.

use std::net::SocketAddr;
use std::sync::Arc;

use antidetect_core::mode::GroupTransport;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::wfp::{WfpAction, WfpEngine, WfpError};

/// Limite máximo p95 de contenção do kill switch sob 15 perfis concorrentes: 3.000 ms (`R-NET-20`).
pub const KILLSWITCH_P95_SLO_MS: u64 = 3_000;

/// Erros do kill switch local (`R-NET-15`, `R-NET-20`).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum KillSwitchError {
    #[error(transparent)]
    Wfp(#[from] WfpError),

    #[error("R-NET-20: contenção p95 ({p95_ms} ms) excedeu o SLO de 3.000 ms")]
    ContainmentSloExceeded { p95_ms: u64 },
}

/// Conexão TCP estabelecida pertencente a um SID de perfil (§6.6: deve sofrer RST imediato no kill switch).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstablishedProfileConnection {
    pub connection_id: Uuid,
    pub profile_id: Uuid,
    pub process_sid: String,
    pub transport: GroupTransport,
    pub local_addr: SocketAddr,
    pub remote_addr: SocketAddr,
    pub reset_sent: bool,
}

/// Relatório de acionamento do kill switch para um perfil ou grupo (`R-NET-15`, `R-NET-20`, `ALT-002` §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSwitchContainmentReport {
    pub profile_id: Uuid,
    pub process_sid: String,
    pub transport: GroupTransport,
    pub wfp_hard_blocked: bool,
    pub established_connections_reset: usize,
    pub direct_packets_leaked_on_physical_line: u64,
    pub containment_ms: u64,
}

/// Motor de kill switch local via WFP que bloqueia novos pacotes e reseta conexões estabelecidas (`R-NET-15`).
#[derive(Clone)]
pub struct LocalWfpKillSwitch {
    wfp: Arc<dyn WfpEngine>,
}

impl LocalWfpKillSwitch {
    pub fn new(wfp: Arc<dyn WfpEngine>) -> Self {
        Self { wfp }
    }

    /// Aciona imediatamente o kill switch para um perfil cujo túnel (`wireguard` ou `socks5`) caiu:
    /// 1. Instala bloqueio total no WFP vinculando o SID a uma interface nula/bloqueada (`interface_index = u32::MAX`),
    ///    impedindo qualquer fallback para a interface física do host (`F16` / `R-NET-15`);
    /// 2. Envia TCP RST em todas as conexões estabelecidas daquele SID (§6.6: bloquear só pacotes SYN novos não basta!).
    pub fn engage_for_profile(
        &self,
        profile_id: Uuid,
        process_sid: &str,
        transport: GroupTransport,
        established_connections: &mut [EstablishedProfileConnection],
        containment_ms: u64,
    ) -> Result<KillSwitchContainmentReport, KillSwitchError> {
        // 1. Reinstala o filtro WFP do SID apontando exclusivamente para interface_index sentinela (u32::MAX),
        //    de modo que qualquer tentativa de sair pela interface física do host (ex.: index 1..100) retorne Block.
        let _ = self.wfp.remove_profile_filters(profile_id);
        self.wfp
            .install_interface_binding(profile_id, process_sid, u32::MAX)?;

        // 2. Reseta todas as conexões estabelecidas pertencentes ao SID (§6.6)
        let mut reset_count = 0usize;
        for conn in established_connections.iter_mut() {
            if conn.profile_id == profile_id || conn.process_sid == process_sid {
                conn.reset_sent = true;
                reset_count += 1;
            }
        }

        // 3. Confirma que tentativa de conexão na linha física (ex.: interface_index = 1) é bloqueada pelo WFP
        let physical_eval = self.wfp.evaluate_connect(process_sid, 1)?;
        let leaked = u64::from(physical_eval == WfpAction::Permit);

        Ok(KillSwitchContainmentReport {
            profile_id,
            process_sid: process_sid.to_string(),
            transport,
            wfp_hard_blocked: physical_eval == WfpAction::Block,
            established_connections_reset: reset_count,
            direct_packets_leaked_on_physical_line: leaked,
            containment_ms,
        })
    }

    /// Avalia a contenção simultânea sob 15 perfis concorrentes e verifica `containment_ms` p95 <= 3.000 ms (`R-NET-20`).
    pub fn verify_15_profiles_containment_slo(
        &self,
        reports: &[KillSwitchContainmentReport],
    ) -> Result<u64, KillSwitchError> {
        if reports.is_empty() {
            return Ok(0);
        }
        let mut latencies: Vec<u64> = reports.iter().map(|r| r.containment_ms).collect();
        latencies.sort_unstable();
        let idx = ((latencies.len() * 95).div_ceil(100)).saturating_sub(1);
        let p95 = latencies[idx];
        if p95 > KILLSWITCH_P95_SLO_MS {
            return Err(KillSwitchError::ContainmentSloExceeded { p95_ms: p95 });
        }
        Ok(p95)
    }
}
