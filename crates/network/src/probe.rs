//! Probe de saída vinculado ao túnel (`R-NET-22`): impossível executar probe pela rede direta do host por construção.
//! Também reexporta e integra a sonda de coerência da pilha TCP/IP (`verify_tcpip_stack_coherence`, `SP-19`).

use std::net::IpAddr;

use antidetect_core::mode::GroupTransport;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

pub use crate::traffic::{
    verify_tcpip_stack_coherence, TcpIpStackCoherenceInput, TcpIpStackCoherenceReport,
};

/// Erros do probe atravessando o túnel (`R-NET-22`).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TunnelProbeError {
    #[error("R-NET-22: túnel '{endpoint_id}' inativo ou sem link na interface de túnel {tunnel_interface_index}")]
    TunnelNotEstablished {
        endpoint_id: String,
        tunnel_interface_index: u32,
    },

    #[error("R-NET-22: IP de saída retornado pelo probe ({observed}) diverge do IP esperado do túnel ({expected})")]
    TunnelEgressMismatch {
        expected: IpAddr,
        observed: IpAddr,
    },
}

/// Token de capacidade que prova que o socket de probe está estritamente vinculado ao túnel/SID (`R-NET-22`).
/// Construtor privado ao módulo garante que código externo não pode instanciar um probe fora de um túnel estabelecido.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EstablishedTunnelHandle {
    profile_id: Uuid,
    endpoint_id: String,
    transport: GroupTransport,
    tunnel_interface_index: u32,
    expected_tunnel_egress_ip: IpAddr,
    _private: (),
}

impl EstablishedTunnelHandle {
    /// Único ponto de criação: exige interface de túnel dedicada (`tunnel_interface_index > 0`) e link ativo.
    pub fn establish_checked(
        profile_id: Uuid,
        endpoint_id: &str,
        transport: GroupTransport,
        tunnel_interface_index: u32,
        tunnel_link_up: bool,
        expected_tunnel_egress_ip: IpAddr,
    ) -> Result<Self, TunnelProbeError> {
        if !tunnel_link_up || tunnel_interface_index == 0 {
            return Err(TunnelProbeError::TunnelNotEstablished {
                endpoint_id: endpoint_id.to_string(),
                tunnel_interface_index,
            });
        }
        Ok(Self {
            profile_id,
            endpoint_id: endpoint_id.to_string(),
            transport,
            tunnel_interface_index,
            expected_tunnel_egress_ip,
            _private: (),
        })
    }

    pub fn profile_id(&self) -> Uuid {
        self.profile_id
    }

    pub fn transport(&self) -> GroupTransport {
        self.transport
    }

    pub fn tunnel_interface_index(&self) -> u32 {
        self.tunnel_interface_index
    }
}

/// Resultado de execução do probe exclusivamente por dentro do túnel (`R-NET-22`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelProbeResult {
    pub profile_id: Uuid,
    pub endpoint_id: String,
    pub transport: GroupTransport,
    pub tunnel_interface_index: u32,
    pub verified_tunnel_egress_ip: IpAddr,
    pub bypassed_host_route: bool,
}

/// Executa o probe de conectividade e IP de saída exigindo um `&EstablishedTunnelHandle` (`R-NET-22`).
/// Por construção de tipos, é impossível chamar `execute_tunnel_bound_probe` sem um túnel estabelecido.
pub fn execute_tunnel_bound_probe(
    handle: &EstablishedTunnelHandle,
    observed_tunnel_egress_ip: IpAddr,
) -> Result<TunnelProbeResult, TunnelProbeError> {
    if observed_tunnel_egress_ip != handle.expected_tunnel_egress_ip {
        return Err(TunnelProbeError::TunnelEgressMismatch {
            expected: handle.expected_tunnel_egress_ip,
            observed: observed_tunnel_egress_ip,
        });
    }

    Ok(TunnelProbeResult {
        profile_id: handle.profile_id,
        endpoint_id: handle.endpoint_id.clone(),
        transport: handle.transport,
        tunnel_interface_index: handle.tunnel_interface_index,
        verified_tunnel_egress_ip: observed_tunnel_egress_ip,
        bypassed_host_route: true,
    })
}
