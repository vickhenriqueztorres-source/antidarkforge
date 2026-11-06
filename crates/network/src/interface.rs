use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use antidetect_core::mode::GroupTransport;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use vault::{EnvelopeVault, VaultError};

use crate::provider::{DnsPolicy, Ipv6Policy, WebRtcPolicy};
use crate::wfp::{WfpEngine, WfpError, WfpInterfaceBindRule};

/// Estado de uma interface de rede física/virtual do host (§6.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInterfaceDescriptor {
    pub interface_id: Uuid,
    pub interface_index: u32,
    pub name: String,
    pub line_label: String,
    pub link_up: bool,
    pub local_ip: Option<IpAddr>,
    pub expected_egress_ip: Option<IpAddr>,
}

/// Resultado auditável da vinculação de interface por perfil via WFP (§6.1 / R-RN-01..05).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceBindingResult {
    pub profile_id: Uuid,
    pub interface_id: Uuid,
    pub interface_index: u32,
    pub process_sid: String,
    pub expected_egress_ip: IpAddr,
    pub installed_rules: Vec<WfpInterfaceBindRule>,
    /// Conforme D-03: com 1 linha de internet, vinculação de interface entrega controle, NÃO separação.
    pub delivers_network_separation: bool,
}

/// Credencial de túnel (chave privada WireGuard ou senha SOCKS5) selada no Vault (R-HYB-11, R-NET-05).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupTunnelCredential {
    pub group_id: String,
    pub sealed_envelope: Vec<u8>,
}

impl fmt::Debug for GroupTunnelCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupTunnelCredential")
            .field("group_id", &self.group_id)
            .field("sealed_envelope", &"[REDACTED_TUNNEL_CREDENTIAL_R_HYB_11]")
            .finish()
    }
}

impl GroupTunnelCredential {
    /// Cifra a credencial do túnel no `EnvelopeVault` vinculada ao `group_id` como AAD (R-HYB-11).
    pub fn seal_for_group(
        vault: &EnvelopeVault,
        group_id: &str,
        secret_bytes: &[u8],
    ) -> Result<Self, InterfaceBindError> {
        let sealed = vault
            .seal_bytes(secret_bytes, group_id.as_bytes())
            .map_err(|e| InterfaceBindError::VaultCredentialError(e.to_string()))?;
        Ok(Self {
            group_id: group_id.to_string(),
            sealed_envelope: sealed,
        })
    }

    /// Desencapsula a credencial apenas em memória para o motor do túnel (nunca em `argv` — R-NET-05).
    pub fn unseal_in_memory(&self, vault: &EnvelopeVault) -> Result<Vec<u8>, InterfaceBindError> {
        vault
            .unseal_bytes(&self.sealed_envelope, self.group_id.as_bytes())
            .map_err(|e: VaultError| InterfaceBindError::VaultCredentialError(e.to_string()))
    }
}

/// Descritor de grupo de rede (`net-a`, `net-b`, `net-c`) com transporte `wireguard` ou `socks5` (SP-07-R2 / R-NX-01).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupTransportDescriptor {
    pub group_id: String,
    pub transport: GroupTransport,
    pub adapter: HostInterfaceDescriptor,
    pub credential: GroupTunnelCredential,
    pub local_socks5_port: Option<u16>,
    pub observed_mss: u16,
}

/// Resultado do roteamento por grupo e transporte (SP-07-R2 / R-NX-01, R-NX-02, D-12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupTransportRouteResult {
    pub group_id: String,
    pub transport: GroupTransport,
    pub interface_binding: InterfaceBindingResult,
    pub dns_policy: DnsPolicy,
    pub webrtc_policy: WebRtcPolicy,
    pub ipv6_policy: Ipv6Policy,
    /// `true` para `wireguard` (pilha TCP/IP real do Windows do host preservada); `false` para `socks5` (R-NX-02).
    pub host_tcp_stack_preserved: bool,
    /// Registro explícito do sinal residual de MSS reduzido no transporte `wireguard` (R-NX-02).
    pub residual_tunnel_mss_signal: Option<String>,
    pub chromium_flags: Vec<String>,
}

/// Roteador de transporte por grupo (`wireguard` e `socks5`) da ALT-002 (SP-07-R2).
pub struct GroupTransportRouter {
    wfp: Arc<dyn WfpEngine>,
    vault: EnvelopeVault,
    groups: HashMap<String, GroupTransportDescriptor>,
}

impl GroupTransportRouter {
    pub fn new(wfp: Arc<dyn WfpEngine>, vault: EnvelopeVault) -> Self {
        Self {
            wfp,
            vault,
            groups: HashMap::new(),
        }
    }

    pub fn register_group(&mut self, descriptor: GroupTransportDescriptor) {
        self.groups.insert(descriptor.group_id.clone(), descriptor);
    }

    /// Vincula um perfil ao adaptador do seu grupo e prepara o transporte (`wireguard` ou `socks5`) (R-NX-01, R-NX-02, R-HYB-11).
    pub fn route_profile_to_group(
        &self,
        profile_id: Uuid,
        process_sid: &str,
        group_id: &str,
    ) -> Result<GroupTransportRouteResult, InterfaceBindError> {
        let group = self
            .groups
            .get(group_id)
            .ok_or_else(|| InterfaceBindError::GroupNotFound(group_id.to_string()))?;

        // R-HYB-11 / R-NET-05: Desbloqueia e valida a credencial em memória via Vault (nunca vai para argv)
        let decrypted_secret = group.credential.unseal_in_memory(&self.vault)?;
        if decrypted_secret.is_empty() {
            return Err(InterfaceBindError::VaultCredentialError(
                "credencial desencapsulada do túnel está vazia".to_string(),
            ));
        }

        let all_interfaces: Vec<HostInterfaceDescriptor> =
            self.groups.values().map(|g| g.adapter.clone()).collect();

        // R-NX-01: Prende o perfil ao adaptador do grupo pelo binding de interface do SP-07 (WFP por SID)
        let binding = bind_profile_to_interface(
            self.wfp.as_ref(),
            profile_id,
            process_sid,
            Some(group.adapter.interface_id),
            &all_interfaces,
        )?;

        let mut chromium_flags = vec![
            "--disable-background-networking".to_string(),
            "--disable-component-update".to_string(),
            "--no-pings".to_string(),
            "--remote-debugging-port=0".to_string(),
        ];

        let (host_tcp_stack_preserved, residual_tunnel_mss_signal) = match group.transport {
            GroupTransport::Wireguard => {
                // R-NX-02: Com WireGuard, quem abre o TCP é o Windows do host (pilha real),
                // mas o MSS menor (ex.: 1380) revela túnel e DEVE ser registrado como sinal residual.
                let signal = format!(
                    "R-NX-02: transporte wireguard no grupo '{}' preserva pilha TCP/IP do Windows, mas MSS={} (< 1460) é sinal residual de túnel registrado",
                    group.group_id, group.observed_mss
                );
                (true, Some(signal))
            }
            GroupTransport::Socks5 => {
                let port = group.local_socks5_port.unwrap_or(1080);
                // R-NET-05: Em socks5, aponta para o endpoint local sem credenciais em argv
                chromium_flags.push(format!("--proxy-server=socks5://127.0.0.1:{port}"));
                (false, None)
            }
        };

        Ok(GroupTransportRouteResult {
            group_id: group.group_id.clone(),
            transport: group.transport,
            interface_binding: binding,
            dns_policy: DnsPolicy::TunnelResolverOnlyWithDohOff,
            webrtc_policy: WebRtcPolicy::DisableNonProxiedUdp,
            ipv6_policy: Ipv6Policy::BlockBySidMandatory,
            host_tcp_stack_preserved,
            residual_tunnel_mss_signal,
            chromium_flags,
        })
    }
}

/// Erros de vinculação de interface e verificação de link/egress (R-RN-01..05, F21, SP-07-R2).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum InterfaceBindError {
    #[error("R-RN-01: interface_id é obrigatório quando o host possui mais de uma interface ativa ({active_count} ativas)")]
    InterfaceIdRequiredForMultiInterfaceHost { active_count: usize },

    #[error("interface {0} não encontrada no inventário do host")]
    InterfaceNotFound(Uuid),

    #[error("grupo de rede '{0}' não encontrado no roteador (SP-07-R2)")]
    GroupNotFound(String),

    #[error("erro ao validar credencial do túnel no Vault (R-HYB-11): {0}")]
    VaultCredentialError(String),

    #[error("F21 / R-RN-04: interface {interface_id} ('{name}') está sem link ativo — abertura bloqueada (fail-closed)")]
    InterfaceLinkDown { interface_id: Uuid, name: String },

    #[error("F21 / R-RN-04: interface {interface_id} ('{name}') não possui IP local/egress válido — abertura bloqueada (fail-closed)")]
    InterfaceMissingValidIp { interface_id: Uuid, name: String },

    #[error("R-RN-03: IP de saída observado ({observed}) diverge do IP esperado da interface atribuída ({expected})")]
    EgressIpMismatch {
        expected: IpAddr,
        observed: IpAddr,
    },

    #[error("R-RN-05: troca de interface de {current} para {requested} em perfil ativo exige reinício do perfil")]
    InterfaceChangeRequiresRestart { current: Uuid, requested: Uuid },

    #[error(transparent)]
    Wfp(#[from] WfpError),
}

/// Seleciona e valida a interface de rede do perfil, aplicando o filtro WFP por SID (R-RN-01, R-RN-02, R-RN-04).
pub fn bind_profile_to_interface(
    wfp: &dyn WfpEngine,
    profile_id: Uuid,
    process_sid: &str,
    requested_interface_id: Option<Uuid>,
    host_interfaces: &[HostInterfaceDescriptor],
) -> Result<InterfaceBindingResult, InterfaceBindError> {
    let active_interfaces: Vec<&HostInterfaceDescriptor> =
        host_interfaces.iter().filter(|i| i.link_up).collect();

    // R-RN-01: interface_id obrigatório quando o host tem > 1 interface ativa
    if active_interfaces.len() > 1 && requested_interface_id.is_none() {
        return Err(InterfaceBindError::InterfaceIdRequiredForMultiInterfaceHost {
            active_count: active_interfaces.len(),
        });
    }

    let chosen = match requested_interface_id {
        Some(req_id) => host_interfaces
            .iter()
            .find(|i| i.interface_id == req_id)
            .ok_or(InterfaceBindError::InterfaceNotFound(req_id))?,
        None => host_interfaces
            .first()
            .ok_or_else(|| InterfaceBindError::InterfaceNotFound(Uuid::nil()))?,
    };

    // R-RN-04 / F21: Interface sem link ou sem IP válido => perfil não abre (fail-closed)
    if !chosen.link_up {
        return Err(InterfaceBindError::InterfaceLinkDown {
            interface_id: chosen.interface_id,
            name: chosen.name.clone(),
        });
    }

    let (_local_ip, expected_egress_ip) = match (chosen.local_ip, chosen.expected_egress_ip) {
        (Some(loc), Some(eg)) if !loc.is_unspecified() && !eg.is_unspecified() => (loc, eg),
        _ => {
            return Err(InterfaceBindError::InterfaceMissingValidIp {
                interface_id: chosen.interface_id,
                name: chosen.name.clone(),
            })
        }
    };

    // R-RN-02: Aplica filtro WFP por SID de processo e interface_index
    let installed_rules = wfp.install_interface_binding(
        profile_id,
        process_sid,
        chosen.interface_index,
    )?;

    // D-03: Duas interfaces na mesma linha não separam nada; com 1 linha, delivers_network_separation = false
    let distinct_active_lines: std::collections::HashSet<&str> = active_interfaces
        .iter()
        .map(|i| i.line_label.as_str())
        .collect();
    let delivers_network_separation = distinct_active_lines.len() > 1;

    Ok(InterfaceBindingResult {
        profile_id,
        interface_id: chosen.interface_id,
        interface_index: chosen.interface_index,
        process_sid: process_sid.to_string(),
        expected_egress_ip,
        installed_rules,
        delivers_network_separation,
    })
}

/// Verifica no health probe se o IP de saída observado corresponde ao IP da interface atribuída (R-RN-03).
pub fn verify_interface_egress_ip(
    binding: &InterfaceBindingResult,
    observed_egress_ip: IpAddr,
) -> Result<(), InterfaceBindError> {
    if binding.expected_egress_ip != observed_egress_ip {
        return Err(InterfaceBindError::EgressIpMismatch {
            expected: binding.expected_egress_ip,
            observed: observed_egress_ip,
        });
    }
    Ok(())
}

/// Valida que um perfil com execução ativa não pode trocar de interface sem reinício (R-RN-05).
pub fn validate_interface_hot_swap(
    current_interface_id: Uuid,
    requested_interface_id: Uuid,
    is_profile_running: bool,
) -> Result<(), InterfaceBindError> {
    if is_profile_running && current_interface_id != requested_interface_id {
        return Err(InterfaceBindError::InterfaceChangeRequiresRestart {
            current: current_interface_id,
            requested: requested_interface_id,
        });
    }
    Ok(())
}
