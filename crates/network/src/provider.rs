use std::net::IpAddr;
use std::sync::Arc;

use antidetect_core::mode::DeploymentMode;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::direct::DirectProvider;
use crate::interface::{HostInterfaceDescriptor, InterfaceBindError, InterfaceBindingResult};
use crate::proxied::ProxiedProvider;
use crate::wfp::WfpEngine;

/// Política de WebRTC derivada do modo de rede (§6.4 / R-RN-10, R-RN-11, R-NET-10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WebRtcPolicy {
    /// Modo `Direct`: oculta IP privado local (`192.168.x.x`), mantém candidatos públicos.
    DefaultPublicInterfaceOnly,
    /// Modo `Proxied`: desabilita qualquer UDP fora do túnel.
    DisableNonProxiedUdp,
}

impl WebRtcPolicy {
    pub fn as_chromium_policy_str(self) -> &'static str {
        match self {
            WebRtcPolicy::DefaultPublicInterfaceOnly => "default_public_interface_only",
            WebRtcPolicy::DisableNonProxiedUdp => "disable_non_proxied_udp",
        }
    }
}

/// Política de resolução DNS derivada do modo de rede (§6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsPolicy {
    /// Modo `Direct` (D-04): resolvedor do ISP herdado do host, com DoH desligado.
    HostIspResolverWithDohOff,
    /// Modo `Proxied`: resolução obrigatoriamente pelo túnel (`socks5h` / WireGuard DNS).
    TunnelResolverOnlyWithDohOff,
}

/// Política de IPv6 derivada do modo de rede (§6.5 / R-RN-13, R-RN-14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ipv6Policy {
    /// Modo `Direct`: permitido no link nativo; capacidade de bloqueio por SID disponível no código.
    AllowNativeWithSidBlockCapability,
    /// Modo `Proxied`: bloqueado obrigatoriamente por SID em `FWPM_LAYER_ALE_AUTH_CONNECT_V6`.
    BlockBySidMandatory,
}

/// Parâmetros de entrada do perfil para preparação do plano de rede.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkProfileContext {
    pub profile_id: Uuid,
    pub process_sid: String,
    pub requested_interface_id: Option<Uuid>,
    pub host_interfaces: Vec<HostInterfaceDescriptor>,
    pub observed_egress_ip: Option<IpAddr>,
}

/// Plano de rede preparado para uma sessão de perfil (§6.0.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPlan {
    pub plan_id: Uuid,
    pub profile_id: Uuid,
    pub mode: DeploymentMode,
    pub interface_binding: InterfaceBindingResult,
    pub webrtc_policy: WebRtcPolicy,
    pub dns_policy: DnsPolicy,
    pub ipv6_policy: Ipv6Policy,
    pub chromium_flags: Vec<String>,
}

/// Relatório de verificação de saúde da camada de rede (§6.0.1 / R-RN-03, R-RN-43).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    pub profile_id: Uuid,
    pub healthy: bool,
    pub verified_egress_ip: IpAddr,
    pub interface_id: Uuid,
    pub checked_at: DateTime<Utc>,
    pub delivers_network_separation: bool,
}

/// Erros unificados do `NetworkProvider`.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum NetworkError {
    #[error(transparent)]
    InterfaceBind(#[from] InterfaceBindError),

    #[error("health probe falhou para o perfil {profile_id}: {reason}")]
    HealthProbeFailed { profile_id: Uuid, reason: String },
}

/// Abstração obrigatória da camada de rede (§6.0.1 / R-RN-40..43).
pub trait NetworkProvider: Send + Sync {
    fn prepare(&self, profile: &NetworkProfileContext) -> Result<NetworkPlan, NetworkError>;
    fn health_check(&self, plan: &NetworkPlan) -> Result<HealthReport, NetworkError>;
    fn egress_ip(&self, plan: &NetworkPlan) -> Result<IpAddr, NetworkError>;
    fn webrtc_policy(&self) -> WebRtcPolicy;
    fn dns_policy(&self) -> DnsPolicy;
    fn ipv6_policy(&self) -> Ipv6Policy;
    fn teardown(&self, plan: &NetworkPlan);
}

/// Fábrica que seleciona o `NetworkProvider` a partir da configuração (`DeploymentMode`),
/// garantindo que a troca entre `Direct` e `Proxied` é configuração, não código (R-RN-42).
pub fn create_provider_for_mode(
    mode: DeploymentMode,
    wfp: Arc<dyn WfpEngine>,
) -> Box<dyn NetworkProvider> {
    match mode {
        DeploymentMode::Direct => Box::new(DirectProvider::new(wfp)),
        DeploymentMode::Proxied => Box::new(ProxiedProvider::new_contract_disabled(wfp)),
    }
}
