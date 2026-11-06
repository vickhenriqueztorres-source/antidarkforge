//! Política de DNS por cohort, bloqueio de UDP/53 e TCP/53 fora do resolvedor declarado e sonda canário (§6.3 / R-RN-06..09, SP-08-R2).

use std::net::IpAddr;

use antidetect_core::mode::{DeploymentMode, GroupTransport};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::wfp::WfpAction;

/// Mecanismo de resolução DNS efetivo por modo ou transporte de grupo (§6.3, SP-08-R2 / R-HYB-10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsResolutionMechanism {
    /// Modo `Direct` (D-04): resolvedor do ISP herdado do host, DoH desligado no navegador.
    HostIspResolver { resolver_ip: IpAddr },
    /// Transporte `wireguard` (SP-08-R2 / R-NX-01): DNS roteado exclusivamente pelo adaptador do túnel WireGuard.
    WireGuardAdapterDns {
        group_id: String,
        adapter_index: u32,
        tunnel_dns_ip: IpAddr,
    },
    /// Transporte `socks5` (SP-08-R2 / R-HYB-10): resolução remota via `socks5h://` pelo túnel, UDP/53 local bloqueado.
    Socks5hRemoteResolution {
        group_id: String,
        local_proxy_port: u16,
    },
}

/// Política de DNS declarada no nível do cohort (nunca por perfil — R-RN-06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CohortDnsPolicy {
    pub cohort_id: Uuid,
    pub mode: DeploymentMode,
    pub declared_resolver_ip: IpAddr,
    pub browser_doh_disabled: bool,
    pub mechanism: DnsResolutionMechanism,
}

/// Regra de filtragem de porta 53 (UDP/53 e TCP/53) por SID de processo (R-RN-07).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsPortFilterRule {
    pub profile_id: Uuid,
    pub process_sid: String,
    pub allowed_resolver_ip: Option<IpAddr>,
    pub allowed_adapter_index: Option<u32>,
}

impl DnsPortFilterRule {
    /// Avalia uma tentativa de conexão na porta 53 (UDP ou TCP) a partir do processo do perfil (R-RN-07).
    pub fn evaluate_port53_packet(
        &self,
        dest_ip: IpAddr,
        dest_port: u16,
        interface_index: u32,
    ) -> WfpAction {
        if dest_port != 53 {
            return WfpAction::Permit;
        }
        if let Some(req_idx) = self.allowed_adapter_index {
            if interface_index != req_idx {
                return WfpAction::Block;
            }
        }
        match self.allowed_resolver_ip {
            Some(allowed_ip) if allowed_ip == dest_ip => WfpAction::Permit,
            _ => WfpAction::Block,
        }
    }
}

/// Resultado da verificação de domínio canário de DNS (R-RN-09).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryDnsCheckResult {
    pub canary_domain: String,
    pub expected_resolver: IpAddr,
    pub observed_resolver: IpAddr,
    pub path_verified: bool,
}

/// Erros da política de DNS (§6.3).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DnsPolicyError {
    #[error("R-RN-06: o resolvedor DNS deve ser declarado por cohort, nunca customizado por perfil")]
    PerProfileResolverForbidden,

    #[error("R-RN-08: DoH interno do navegador deve estar obrigatoriamente desligado para evitar bypass da política DNS")]
    BrowserDohMustBeDisabled,

    #[error("R-RN-09: falha na verificação do domínio canário '{canary_domain}': esperado resolvedor {expected}, observado {observed}")]
    CanaryResolutionPathMismatch {
        canary_domain: String,
        expected: IpAddr,
        observed: IpAddr,
    },
}

/// Constrói a política de DNS de um cohort no modo `Direct` (D-04, R-RN-06..08).
pub fn build_cohort_dns_policy_direct(
    cohort_id: Uuid,
    isp_resolver_ip: IpAddr,
    per_profile_override: Option<IpAddr>,
) -> Result<CohortDnsPolicy, DnsPolicyError> {
    if per_profile_override.is_some() {
        return Err(DnsPolicyError::PerProfileResolverForbidden);
    }
    Ok(CohortDnsPolicy {
        cohort_id,
        mode: DeploymentMode::Direct,
        declared_resolver_ip: isp_resolver_ip,
        browser_doh_disabled: true,
        mechanism: DnsResolutionMechanism::HostIspResolver {
            resolver_ip: isp_resolver_ip,
        },
    })
}

/// Constrói a política de DNS de um cohort por transporte de grupo (`wireguard` ou `socks5` — SP-08-R2 / R-HYB-10).
pub fn build_group_dns_policy(
    cohort_id: Uuid,
    group_id: &str,
    transport: GroupTransport,
    adapter_index: u32,
    tunnel_dns_ip: IpAddr,
    local_socks5_port: u16,
) -> CohortDnsPolicy {
    let mechanism = match transport {
        GroupTransport::Wireguard => DnsResolutionMechanism::WireGuardAdapterDns {
            group_id: group_id.to_string(),
            adapter_index,
            tunnel_dns_ip,
        },
        GroupTransport::Socks5 => DnsResolutionMechanism::Socks5hRemoteResolution {
            group_id: group_id.to_string(),
            local_proxy_port: local_socks5_port,
        },
    };

    CohortDnsPolicy {
        cohort_id,
        mode: DeploymentMode::Proxied,
        declared_resolver_ip: tunnel_dns_ip,
        browser_doh_disabled: true,
        mechanism,
    }
}

/// Gera a regra WFP de bloqueio de UDP/53 e TCP/53 por SID de processo (R-RN-07, SP-08-R2).
pub fn create_port53_rule_for_profile(
    profile_id: Uuid,
    process_sid: &str,
    policy: &CohortDnsPolicy,
) -> DnsPortFilterRule {
    match &policy.mechanism {
        DnsResolutionMechanism::HostIspResolver { resolver_ip } => DnsPortFilterRule {
            profile_id,
            process_sid: process_sid.to_string(),
            allowed_resolver_ip: Some(*resolver_ip),
            allowed_adapter_index: None,
        },
        DnsResolutionMechanism::WireGuardAdapterDns {
            adapter_index,
            tunnel_dns_ip,
            ..
        } => DnsPortFilterRule {
            profile_id,
            process_sid: process_sid.to_string(),
            allowed_resolver_ip: Some(*tunnel_dns_ip),
            allowed_adapter_index: Some(*adapter_index),
        },
        DnsResolutionMechanism::Socks5hRemoteResolution { .. } => {
            // Em socks5h, toda resolução é feita remotamente pelo túnel; qualquer pacote UDP/TCP 53 direto do SID é bloqueado
            DnsPortFilterRule {
                profile_id,
                process_sid: process_sid.to_string(),
                allowed_resolver_ip: None,
                allowed_adapter_index: None,
            }
        }
    }
}

/// Confirma por domínio canário que a resolução DNS passa pelo resolvedor esperado (R-RN-09).
pub fn verify_canary_dns_path(
    policy: &CohortDnsPolicy,
    canary_domain: &str,
    observed_resolver: IpAddr,
) -> Result<CanaryDnsCheckResult, DnsPolicyError> {
    if !policy.browser_doh_disabled {
        return Err(DnsPolicyError::BrowserDohMustBeDisabled);
    }
    if policy.declared_resolver_ip != observed_resolver {
        return Err(DnsPolicyError::CanaryResolutionPathMismatch {
            canary_domain: canary_domain.to_string(),
            expected: policy.declared_resolver_ip,
            observed: observed_resolver,
        });
    }
    Ok(CanaryDnsCheckResult {
        canary_domain: canary_domain.to_string(),
        expected_resolver: policy.declared_resolver_ip,
        observed_resolver,
        path_verified: true,
    })
}
