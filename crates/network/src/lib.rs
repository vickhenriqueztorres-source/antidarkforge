//! Camada de rede: abstração `NetworkProvider`, `DirectProvider`, `ProxiedProvider`, vinculação de interface e WFP por SID.

pub mod direct;
pub mod interface;
pub mod provider;
pub mod proxied;
pub mod wfp;

/// Retorna o identificador do crate.
pub fn crate_id() -> &'static str {
    "network"
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::str::FromStr;
    use std::sync::Arc;
    use uuid::Uuid;

    use crate::direct::DirectProvider;
    use crate::interface::{HostInterfaceDescriptor, InterfaceBindError};
    use crate::provider::{NetworkError, NetworkProfileContext, NetworkProvider};
    use crate::wfp::{
        InMemoryWfpEngine, WfpAction, WfpEngine, WfpError, WindowsSystemWfpEngine,
        WINDOWS_SYSTEM_SID,
    };

    #[test]
    fn test_bootstrap_network() {
        assert_eq!(crate_id(), "network");
    }

    #[test]
    fn test_without_system_privilege_wfp_returns_explicit_error() {
        let current_sid = supervisor::launch::query_process_sid(std::process::id())
            .unwrap_or_else(|_| "UNKNOWN".to_string());
        if current_sid != WINDOWS_SYSTEM_SID {
            let sys_wfp = WindowsSystemWfpEngine::new();
            let err = sys_wfp
                .install_interface_binding(Uuid::new_v4(), "S-1-5-21-1000-1001", 12)
                .expect_err("sem privilégio SYSTEM deve retornar erro explícito");
            assert!(matches!(err, WfpError::SystemPrivilegeRequired { .. }));
        }
    }

    #[test]
    fn test_r_rn_02_forcing_wrong_interface_index_is_blocked_and_d_03_single_line_not_separated() {
        let wfp = Arc::new(InMemoryWfpEngine::new());
        let provider = DirectProvider::new(wfp.clone());

        let iface_id = Uuid::new_v4();
        let profile_id = Uuid::new_v4();
        let process_sid = "S-1-5-21-3000-4000-5000-1001".to_string();

        let ctx = NetworkProfileContext {
            profile_id,
            process_sid: process_sid.clone(),
            requested_interface_id: Some(iface_id),
            host_interfaces: vec![HostInterfaceDescriptor {
                interface_id: iface_id,
                interface_index: 7,
                name: "Ethernet0".to_string(),
                line_label: "isp-line-01".to_string(),
                link_up: true,
                local_ip: Some(IpAddr::from_str("192.168.1.50").unwrap()),
                expected_egress_ip: Some(IpAddr::from_str("203.0.113.10").unwrap()),
            }],
            observed_egress_ip: Some(IpAddr::from_str("203.0.113.10").unwrap()),
        };

        let plan = provider.prepare(&ctx).expect("prepare deve ter sucesso");

        // D-03: Com 1 linha de internet, separação de rede NÃO é entregue (apenas controle)
        assert!(
            !plan.interface_binding.delivers_network_separation,
            "D-03: com 1 linha de internet, delivers_network_separation deve ser false"
        );

        // Conexão pela interface atribuída (index 7) -> Permit
        assert_eq!(
            wfp.evaluate_connect(&process_sid, 7).unwrap(),
            WfpAction::Permit
        );

        // Forçar saída por outra interface (index 99) -> Block no filtro WFP!
        assert_eq!(
            wfp.evaluate_connect(&process_sid, 99).unwrap(),
            WfpAction::Block,
            "R-RN-02: tentativa de saída pela interface errada deve ser bloqueada"
        );

        provider.teardown(&plan);
    }

    #[test]
    fn test_r_rn_03_and_r_rn_04_link_down_or_wrong_egress_ip_blocks_profile_launch() {
        let wfp = Arc::new(InMemoryWfpEngine::new());
        let provider = DirectProvider::new(wfp);
        let iface_id = Uuid::new_v4();

        // 1. Interface sem link (R-RN-04 / F21) -> perfil não abre
        let ctx_down = NetworkProfileContext {
            profile_id: Uuid::new_v4(),
            process_sid: "S-1-5-21-3000-4000-5000-1002".to_string(),
            requested_interface_id: Some(iface_id),
            host_interfaces: vec![HostInterfaceDescriptor {
                interface_id: iface_id,
                interface_index: 5,
                name: "Wi-Fi".to_string(),
                line_label: "isp-line-01".to_string(),
                link_up: false,
                local_ip: Some(IpAddr::from_str("192.168.1.51").unwrap()),
                expected_egress_ip: Some(IpAddr::from_str("203.0.113.10").unwrap()),
            }],
            observed_egress_ip: None,
        };
        assert!(matches!(
            provider.prepare(&ctx_down),
            Err(NetworkError::InterfaceBind(
                InterfaceBindError::InterfaceLinkDown { .. }
            ))
        ));

        // 2. IP de saída divergente da interface atribuída (R-RN-03) -> erro
        let ctx_wrong_egress = NetworkProfileContext {
            profile_id: Uuid::new_v4(),
            process_sid: "S-1-5-21-3000-4000-5000-1003".to_string(),
            requested_interface_id: Some(iface_id),
            host_interfaces: vec![HostInterfaceDescriptor {
                interface_id: iface_id,
                interface_index: 5,
                name: "Wi-Fi".to_string(),
                line_label: "isp-line-01".to_string(),
                link_up: true,
                local_ip: Some(IpAddr::from_str("192.168.1.51").unwrap()),
                expected_egress_ip: Some(IpAddr::from_str("203.0.113.10").unwrap()),
            }],
            observed_egress_ip: Some(IpAddr::from_str("198.51.100.99").unwrap()),
        };
        assert!(matches!(
            provider.prepare(&ctx_wrong_egress),
            Err(NetworkError::InterfaceBind(
                InterfaceBindError::EgressIpMismatch { .. }
            ))
        ));
    }
}
