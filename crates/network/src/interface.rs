use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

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

/// Erros de vinculação de interface e verificação de link/egress (R-RN-01..05, F21).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum InterfaceBindError {
    #[error("R-RN-01: interface_id é obrigatório quando o host possui mais de uma interface ativa ({active_count} ativas)")]
    InterfaceIdRequiredForMultiInterfaceHost { active_count: usize },

    #[error("interface {0} não encontrada no inventário do host")]
    InterfaceNotFound(Uuid),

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
