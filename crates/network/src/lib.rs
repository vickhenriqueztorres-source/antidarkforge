//! Camada de rede: abstração `NetworkProvider`, `DirectProvider`, `ProxiedProvider`, vinculação de interface e WFP por SID.

pub mod allowlist;
pub mod direct;
pub mod dns;
pub mod interface;
pub mod ipv6;
pub mod provider;
pub mod proxied;
pub mod qos;
pub mod rtt;
pub mod webrtc;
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

    #[test]
    fn test_sp08_webrtc_policy_derived_from_mode_and_canary_ice_rejects_private_ip() {
        use antidetect_core::mode::DeploymentMode;
        use crate::provider::WebRtcPolicy;
        use crate::webrtc::{
            derive_webrtc_policy_for_mode, enforce_mode_derived_webrtc_policy, IceCandidate,
             validate_ice_candidates_no_private_ip, WebRtcError,
        };

        assert_eq!(
            derive_webrtc_policy_for_mode(DeploymentMode::Direct),
            WebRtcPolicy::DefaultPublicInterfaceOnly
        );
        assert_eq!(
            derive_webrtc_policy_for_mode(DeploymentMode::Proxied),
            WebRtcPolicy::DisableNonProxiedUdp
        );

        // R-RN-11: Nunca é configurável manualmente por perfil
        assert_eq!(
            enforce_mode_derived_webrtc_policy(
                DeploymentMode::Direct,
                Some(WebRtcPolicy::DisableNonProxiedUdp)
            ),
            Err(WebRtcError::PerProfileOverrideForbidden)
        );

        // R-RN-12: Candidato ICE com IP público passa; candidato com IP privado 192.168.x.x falha
        let public_cand = IceCandidate {
            foundation: "1".to_string(),
            protocol: "udp".to_string(),
            address: IpAddr::from_str("203.0.113.45").unwrap(),
            port: 54321,
            candidate_type: "srflx".to_string(),
        };
        assert!(validate_ice_candidates_no_private_ip(std::slice::from_ref(&public_cand)).is_ok());

        let private_cand = IceCandidate {
            foundation: "2".to_string(),
            protocol: "udp".to_string(),
            address: IpAddr::from_str("192.168.1.25").unwrap(),
            port: 54322,
            candidate_type: "host".to_string(),
        };
        assert_eq!(
            validate_ice_candidates_no_private_ip(&[public_cand, private_cand]),
            Err(WebRtcError::PrivateIpLeakInIceCandidate(
                IpAddr::from_str("192.168.1.25").unwrap()
            ))
        );
    }

    #[test]
    fn test_sp08_and_sp08_r2_dns_ipv6_allowlist_qos_and_rtt_policies_by_transport() {
        use antidetect_core::mode::{DeploymentMode, GroupTransport};
        use chrono::Utc;
        use crate::allowlist::{
            AllowlistDecision, AllowlistError, AllowlistMode, CohortDestinationAllowlist,
        };
        use crate::dns::{
            build_cohort_dns_policy_direct, build_group_dns_policy, create_port53_rule_for_profile,
            verify_canary_dns_path, DnsPolicyError,
        };
        use crate::ipv6::{
            build_ipv6_filter_for_group_transport, build_ipv6_filter_for_mode, Ipv6PolicyError,
        };
        use crate::qos::{ProfileQosLimiter, QosClassifier, QosError, DEFAULT_PROFILE_MAX_MBPS};
        use crate::rtt::{compute_rtt_baseline, RttSampleRecord};

        let cohort_id = Uuid::new_v4();
        let profile_id = Uuid::new_v4();
        let sid = "S-1-5-21-7777-8888-1001";
        let isp_dns = IpAddr::from_str("200.204.0.10").unwrap();
        let rogue_dns = IpAddr::from_str("8.8.8.8").unwrap();

        // 1. DNS por cohort + bloqueio de UDP/53 e TCP/53 fora do resolvedor declarado + domínio canário (R-RN-06..09)
        assert_eq!(
            build_cohort_dns_policy_direct(cohort_id, isp_dns, Some(rogue_dns)),
            Err(DnsPolicyError::PerProfileResolverForbidden)
        );
        let direct_dns =
            build_cohort_dns_policy_direct(cohort_id, isp_dns, None).expect("política DNS Direct");
        let rule_direct = create_port53_rule_for_profile(profile_id, sid, &direct_dns);
        assert_eq!(
            rule_direct.evaluate_port53_packet(isp_dns, 53, 10),
            WfpAction::Permit
        );
        assert_eq!(
            rule_direct.evaluate_port53_packet(rogue_dns, 53, 10),
            WfpAction::Block,
            "R-RN-07: UDP/53 e TCP/53 fora do resolvedor declarado devem ser bloqueados por SID"
        );
        let canary = verify_canary_dns_path(&direct_dns, "canary.internal.check", isp_dns)
            .expect("R-RN-09: domínio canário deve confirmar o resolvedor esperado");
        assert!(canary.path_verified);
        assert!(verify_canary_dns_path(&direct_dns, "canary.internal.check", rogue_dns).is_err());

        // SP-08-R2: Política DNS e IPv6 por adaptador WireGuard vs SOCKS5 (R-HYB-10)
        let wg_dns_ip = IpAddr::from_str("10.66.1.1").unwrap();
        let wg_dns = build_group_dns_policy(
            cohort_id,
            "net-a",
            GroupTransport::Wireguard,
            21,
            wg_dns_ip,
            0,
        );
        let wg_rule = create_port53_rule_for_profile(profile_id, sid, &wg_dns);
        // No adaptador WireGuard (21) e para o DNS do túnel (10.66.1.1) -> Permit; qualquer outro adaptador ou IP -> Block
        assert_eq!(
            wg_rule.evaluate_port53_packet(wg_dns_ip, 53, 21),
            WfpAction::Permit
        );
        assert_eq!(
            wg_rule.evaluate_port53_packet(wg_dns_ip, 53, 10),
            WfpAction::Block
        );
        assert_eq!(
            wg_rule.evaluate_port53_packet(rogue_dns, 53, 21),
            WfpAction::Block
        );

        let socks_dns = build_group_dns_policy(
            cohort_id,
            "net-c",
            GroupTransport::Socks5,
            23,
            wg_dns_ip,
            1083,
        );
        let socks_rule = create_port53_rule_for_profile(profile_id, sid, &socks_dns);
        // Em socks5h, todo UDP/TCP 53 direto do processo é bloqueado
        assert_eq!(
            socks_rule.evaluate_port53_packet(wg_dns_ip, 53, 23),
            WfpAction::Block
        );

        // 2. IPv6: desligado no modo Direct, ativado automaticamente no Proxied e nos transportes de grupo (R-RN-13, R-RN-14, SP-08-R2)
        assert_eq!(
            build_ipv6_filter_for_mode(profile_id, sid, DeploymentMode::Direct, true),
            Err(Ipv6PolicyError::GlobalAdapterDisableForbidden)
        );
        let v6_direct =
            build_ipv6_filter_for_mode(profile_id, sid, DeploymentMode::Direct, false).unwrap();
        assert!(!v6_direct.block_ipv6_active);
        assert_eq!(v6_direct.evaluate_ipv6_connect(), WfpAction::Permit);

        let v6_proxied =
            build_ipv6_filter_for_mode(profile_id, sid, DeploymentMode::Proxied, false).unwrap();
        assert!(v6_proxied.block_ipv6_active);
        assert_eq!(v6_proxied.evaluate_ipv6_connect(), WfpAction::Block);

        let v6_wg =
            build_ipv6_filter_for_group_transport(profile_id, sid, GroupTransport::Wireguard);
        assert!(v6_wg.block_ipv6_active);
        assert_eq!(v6_wg.evaluate_ipv6_connect(), WfpAction::Block);

        // 3. Allowlist: começa em observe (registra sem bloquear); enforce exige approved_by e bloqueia fora da lista (R-RN-16..19)
        let mut allowlist = CohortDestinationAllowlist::new_observe(
            cohort_id,
            vec!["youtube.com".to_string(), "googlevideo.com".to_string()],
        );
        assert_eq!(allowlist.mode, AllowlistMode::Observe);

        let ip_yt = IpAddr::from_str("142.250.190.46").unwrap();
        let ip_unknown = IpAddr::from_str("198.51.100.77").unwrap();
        let obs_rec = allowlist.evaluate_destination(profile_id, "new-cdn.ytimg.com", ip_unknown);
        assert_eq!(obs_rec.decision, AllowlistDecision::Observed);
        assert!(
            obs_rec.allowed_to_proceed,
            "R-RN-16..18: allowlist em observe deve registrar sem bloquear"
        );

        assert_eq!(
            allowlist.promote_to_enforce("   "),
            Err(AllowlistError::EnforceRequiresApproval)
        );
        allowlist
            .promote_to_enforce("sec-admin")
            .expect("deve ativar enforce com approved_by válido");
        assert_eq!(allowlist.mode, AllowlistMode::Enforce);

        let ok_rec =
            allowlist.evaluate_destination(profile_id, "studio.youtube.com", ip_yt);
        assert_eq!(ok_rec.decision, AllowlistDecision::Allowed);
        assert!(ok_rec.allowed_to_proceed);

        let blk_rec = allowlist.evaluate_destination(
            profile_id,
            "telemetry-updater.chromium.org",
            ip_unknown,
        );
        assert_eq!(blk_rec.decision, AllowlistDecision::Blocked);
        assert!(
            !blk_rec.allowed_to_proceed,
            "R-RN-18: allowlist em enforce deve bloquear e registrar destino fora da lista"
        );

        // 4. QoS: recusa AppPathNameMatchCondition e limita cada perfil a 20 Mbps (R-RN-30, §6.11)
        assert_eq!(
            ProfileQosLimiter::new(
                QosClassifier::AppPathNameMatchCondition {
                    binary_path: "C:\\Chromium\\chrome.exe".to_string()
                },
                None
            ),
            Err(QosError::SharedBinaryAppPathConditionForbidden(
                "C:\\Chromium\\chrome.exe".to_string()
            ))
        );

        let qos = ProfileQosLimiter::new(
            QosClassifier::PerProfileSidAndJob {
                profile_id,
                process_sid: sid.to_string(),
            },
            None,
        )
        .expect("deve criar limitador QoS de 20 Mbps por SID");
        assert_eq!(qos.max_mbps, DEFAULT_PROFILE_MAX_MBPS);
        assert!(
            qos.effective_mbps_for_load(100) <= 20,
            "R-RN-30: um perfil nunca pode consumir mais de 20 Mbps"
        );

        // 5. RTT Baseline por host e por group_id (R-NX-04, §6.13)
        let host_id = Uuid::new_v4();
        let samples = vec![
            RttSampleRecord {
                host_id,
                group_id: Some("net-a".to_string()),
                target: "1.1.1.1".to_string(),
                rtt_ms: 22.0,
                loss_pct: 0.0,
                sampled_at: Utc::now(),
            },
            RttSampleRecord {
                host_id,
                group_id: Some("net-a".to_string()),
                target: "1.1.1.1".to_string(),
                rtt_ms: 26.0,
                loss_pct: 0.0,
                sampled_at: Utc::now(),
            },
            RttSampleRecord {
                host_id,
                group_id: Some("net-a".to_string()),
                target: "1.1.1.1".to_string(),
                rtt_ms: 30.0,
                loss_pct: 0.0,
                sampled_at: Utc::now(),
            },
        ];
        let baseline =
            compute_rtt_baseline(host_id, Some("net-a"), &samples).expect("baseline net-a");
        assert_eq!(baseline.median_rtt_ms, 26.0);
        assert_eq!(baseline.p95_rtt_ms, 30.0);
    }
}
