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

    #[test]
    fn test_sp07_r2_group_transport_router_wireguard_and_socks5_with_vault_credentials() {
        use antidetect_core::mode::GroupTransport;
        use crate::interface::{
            GroupTransportDescriptor, GroupTransportRouter, GroupTunnelCredential,
        };
        use vault::EnvelopeVault;

        let wfp = Arc::new(InMemoryWfpEngine::new());
        let vault = EnvelopeVault::new([0x77u8; 32]).expect("KEK válida");
        let mut router = GroupTransportRouter::new(wfp.clone(), vault.clone());

        let wg_cred = GroupTunnelCredential::seal_for_group(
            &vault,
            "net-a",
            b"wg-private-key-secret-net-a",
        )
        .expect("deve selar credencial wireguard no Vault");

        // Debug não expõe a chave privada do túnel (R-HYB-11)
        let dbg_cred = format!("{wg_cred:?}");
        assert!(!dbg_cred.contains("wg-private-key-secret-net-a"));
        assert!(dbg_cred.contains("REDACTED_TUNNEL_CREDENTIAL_R_HYB_11"));

        let socks_cred = GroupTunnelCredential::seal_for_group(
            &vault,
            "net-c",
            b"socks5-password-secret-net-c",
        )
        .expect("deve selar credencial socks5 no Vault");

        let wg_iface_id = Uuid::new_v4();
        let socks_iface_id = Uuid::new_v4();

        router.register_group(GroupTransportDescriptor {
            group_id: "net-a".to_string(),
            transport: GroupTransport::Wireguard,
            adapter: HostInterfaceDescriptor {
                interface_id: wg_iface_id,
                interface_index: 21,
                name: "wg-net-a".to_string(),
                line_label: "tunnel-net-a".to_string(),
                link_up: true,
                local_ip: Some(IpAddr::from_str("10.66.1.2").unwrap()),
                expected_egress_ip: Some(IpAddr::from_str("177.54.144.10").unwrap()),
            },
            credential: wg_cred,
            local_socks5_port: None,
            observed_mss: 1380,
        });

        router.register_group(GroupTransportDescriptor {
            group_id: "net-c".to_string(),
            transport: GroupTransport::Socks5,
            adapter: HostInterfaceDescriptor {
                interface_id: socks_iface_id,
                interface_index: 23,
                name: "tun-net-c".to_string(),
                line_label: "tunnel-net-c".to_string(),
                link_up: true,
                local_ip: Some(IpAddr::from_str("10.66.3.2").unwrap()),
                expected_egress_ip: Some(IpAddr::from_str("189.12.88.30").unwrap()),
            },
            credential: socks_cred,
            local_socks5_port: Some(1083),
            observed_mss: 1460,
        });

        // 1. Transporte WireGuard (net-a): prende perfil ao adaptador 21, preserva pilha TCP/IP do Windows e registra MSS reduzido como sinal residual (R-NX-01, R-NX-02)
        let sid_a = "S-1-5-21-9000-1000-2001";
        let route_a = router
            .route_profile_to_group(Uuid::new_v4(), sid_a, "net-a")
            .expect("roteamento wireguard net-a deve funcionar");
        assert_eq!(route_a.transport, GroupTransport::Wireguard);
        assert!(route_a.host_tcp_stack_preserved);
        assert!(
            route_a
                .residual_tunnel_mss_signal
                .as_deref()
                .unwrap_or("")
                .contains("MSS=1380"),
            "R-NX-02: sinal residual de MSS reduzido deve ser registrado"
        );
        assert_eq!(
            wfp.evaluate_connect(sid_a, 21).unwrap(),
            WfpAction::Permit
        );
        assert_eq!(
            wfp.evaluate_connect(sid_a, 23).unwrap(),
            WfpAction::Block,
            "R-NX-01: perfil do grupo net-a não pode sair pelo adaptador de outro grupo"
        );

        // 2. Transporte SOCKS5 (net-c): usa endpoint local sem credenciais em argv (R-NET-05, D-12)
        let sid_c = "S-1-5-21-9000-1000-2003";
        let route_c = router
            .route_profile_to_group(Uuid::new_v4(), sid_c, "net-c")
            .expect("roteamento socks5 net-c deve funcionar");
        assert_eq!(route_c.transport, GroupTransport::Socks5);
        assert!(!route_c.host_tcp_stack_preserved);
        assert!(route_c.residual_tunnel_mss_signal.is_none());
        assert!(route_c
            .chromium_flags
            .iter()
            .any(|f| f == "--proxy-server=socks5://127.0.0.1:1083"));
        for flag in &route_c.chromium_flags {
            assert!(
                !flag.contains("socks5-password-secret"),
                "R-NET-05: credencial nunca pode aparecer em argv"
            );
        }
    }
}
