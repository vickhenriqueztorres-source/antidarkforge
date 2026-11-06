//! Controle de IPv6 por SID de processo via WFP (§6.5 / R-RN-13..15, SP-08-R2 / R-HYB-10).

use antidetect_core::mode::{DeploymentMode, GroupTransport};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::wfp::{WfpAction, WfpLayer};

/// Estado da política de bloqueio IPv6 por SID de processo (R-RN-13, R-RN-14).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidIpv6FilterState {
    pub profile_id: Uuid,
    pub process_sid: String,
    pub layer: WfpLayer,
    /// `false` no modo `Direct` nativo; `true` automaticamente no modo `Proxied` e em grupos `wireguard`/`socks5` (R-RN-14, SP-08-R2).
    pub block_ipv6_active: bool,
    /// Confirma que o adaptador do Windows nunca foi desativado globalmente (R-RN-13).
    pub adapter_ipv6_untouched: bool,
}

impl SidIpv6FilterState {
    /// Avalia uma tentativa de conexão IPv6 em `FWPM_LAYER_ALE_AUTH_CONNECT_V6` para este SID.
    pub fn evaluate_ipv6_connect(&self) -> WfpAction {
        if self.block_ipv6_active {
            WfpAction::Block
        } else {
            WfpAction::Permit
        }
    }
}

/// Erros da política de IPv6 (§6.5).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Ipv6PolicyError {
    #[error("R-RN-13: é proibido desativar IPv6 globalmente no adaptador do Windows; o bloqueio deve ser exclusivamente por SID via WFP")]
    GlobalAdapterDisableForbidden,
}

/// Constrói o filtro IPv6 por SID a partir do `DeploymentMode`:
/// desligado no modo `Direct`, ativado automaticamente no modo `Proxied` (R-RN-13, R-RN-14).
pub fn build_ipv6_filter_for_mode(
    profile_id: Uuid,
    process_sid: &str,
    mode: DeploymentMode,
    attempted_global_adapter_disable: bool,
) -> Result<SidIpv6FilterState, Ipv6PolicyError> {
    if attempted_global_adapter_disable {
        return Err(Ipv6PolicyError::GlobalAdapterDisableForbidden);
    }

    let block_ipv6_active = match mode {
        DeploymentMode::Direct => false,
        DeploymentMode::Proxied => true,
    };

    Ok(SidIpv6FilterState {
        profile_id,
        process_sid: process_sid.to_string(),
        layer: WfpLayer::AleAuthConnectV6,
        block_ipv6_active,
        adapter_ipv6_untouched: true,
    })
}

/// Constrói o filtro IPv6 por SID para um grupo de transporte da ALT-002 (`wireguard` ou `socks5` — SP-08-R2 / R-HYB-10).
/// Ambos bloqueiam vazamento IPv6 fora do túnel por SID em `FWPM_LAYER_ALE_AUTH_CONNECT_V6`.
pub fn build_ipv6_filter_for_group_transport(
    profile_id: Uuid,
    process_sid: &str,
    _transport: GroupTransport,
) -> SidIpv6FilterState {
    SidIpv6FilterState {
        profile_id,
        process_sid: process_sid.to_string(),
        layer: WfpLayer::AleAuthConnectV6,
        block_ipv6_active: true,
        adapter_ipv6_untouched: true,
    }
}
