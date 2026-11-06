//! Política de WebRTC derivada exclusivamente do modo de rede e validação de candidatos ICE (§6.4 / R-RN-10..12).

use std::net::IpAddr;

use antidetect_core::mode::{DeploymentMode, GroupTransport};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::provider::WebRtcPolicy;

/// Candidato ICE coletado durante pré-voo ou inspeção de sessão WebRTC (R-RN-12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IceCandidate {
    pub foundation: String,
    pub protocol: String,
    pub address: IpAddr,
    pub port: u16,
    pub candidate_type: String,
}

/// Erros da política de WebRTC (§6.4).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum WebRtcError {
    #[error("R-RN-11: política de WebRTC é derivada exclusivamente do modo de implantação e nunca pode ser sobrescrita por perfil")]
    PerProfileOverrideForbidden,

    #[error("R-RN-12: vazamento de IP privado/local detectado em candidato ICE: {0}")]
    PrivateIpLeakInIceCandidate(IpAddr),
}

/// Deriva a política de WebRTC exclusivamente a partir do `DeploymentMode` (R-RN-10, R-RN-11).
pub fn derive_webrtc_policy_for_mode(mode: DeploymentMode) -> WebRtcPolicy {
    match mode {
        DeploymentMode::Direct => WebRtcPolicy::DefaultPublicInterfaceOnly,
        DeploymentMode::Proxied => WebRtcPolicy::DisableNonProxiedUdp,
    }
}

/// Deriva a política de WebRTC para um grupo de transporte da ALT-002 (`wireguard` ou `socks5` — SP-08-R2).
pub fn derive_webrtc_policy_for_transport(_transport: GroupTransport) -> WebRtcPolicy {
    WebRtcPolicy::DisableNonProxiedUdp
}

/// Recusa qualquer tentativa de configurar política de WebRTC manualmente por perfil (R-RN-11).
pub fn enforce_mode_derived_webrtc_policy(
    mode: DeploymentMode,
    requested_per_profile_override: Option<WebRtcPolicy>,
) -> Result<WebRtcPolicy, WebRtcError> {
    if requested_per_profile_override.is_some() {
        return Err(WebRtcError::PerProfileOverrideForbidden);
    }
    Ok(derive_webrtc_policy_for_mode(mode))
}

/// Verifica se um endereço IP é privado (RFC 1918, loopback, link-local ou ULA IPv6).
pub fn is_private_or_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

/// Valida uma lista de candidatos ICE garantindo que nenhum contenha IP privado ou local (R-RN-12).
pub fn validate_ice_candidates_no_private_ip(
    candidates: &[IceCandidate],
) -> Result<(), WebRtcError> {
    for cand in candidates {
        if is_private_or_local_ip(cand.address) {
            return Err(WebRtcError::PrivateIpLeakInIceCandidate(cand.address));
        }
    }
    Ok(())
}
