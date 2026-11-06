//! Camada de rede: abstração `NetworkProvider`, `DirectProvider`, `ProxiedProvider`, vinculação de interface e WFP por SID.

pub mod allowlist;
pub mod breaker;
pub mod bypass;
pub mod direct;
pub mod dns;
pub mod etw;
pub mod health;
pub mod interface;
pub mod ipv6;
pub mod killswitch;
pub mod probe;
pub mod provider;
pub mod proxied;
pub mod qos;
pub mod rtt;
pub mod traffic;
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

    #[test]
    fn test_sp09_and_sp09_r2_etw_bypass_quarantine_traffic_anomalies_tcpip_probe_and_cross_channel()
    {
        use chrono::Utc;
        use crate::bypass::{
            ActiveRunBinding, AlertSeverity, BypassDetector, ProfileContainmentStatus,
        };
        use crate::etw::{DiskBackedEtwSession, EtwError, EtwNetworkEvent, ETW_REQUIRED_PROVIDERS};
        use crate::traffic::{
            compute_proxy_group_score, evaluate_cohort_traffic_deviation,
            evaluate_passive_tcpip_probe, evaluate_profile_connection_limit,
            evaluate_proxy_latency_and_country, retention_days_for_decision, ProxyAllocationError,
            ProxyAllocationVerdict, RETENTION_DAYS_ALLOWED, RETENTION_DAYS_BLOCKED_OR_OBSERVED,
        };

        // 1. ETW com os 3 provedores da §6.15.2, buffer em disco sem perda e R-RN-22 / R-SEC-16
        let spool_file =
            std::env::temp_dir().join(format!("etw_spool_{}.jsonl", Uuid::new_v4()));
        let mut etw = DiskBackedEtwSession::new(&spool_file).expect("sessão ETW em disco");
        assert_eq!(etw.active_providers().len(), 3);
        for req_prov in ETW_REQUIRED_PROVIDERS {
            assert!(etw.active_providers().contains(&req_prov.to_string()));
        }

        let profile_id = Uuid::new_v4();
        let run_id = Uuid::new_v4();
        let tracked_sid = "S-1-5-21-5000-6000-1001".to_string();
        let bypass_sid = "S-1-5-21-5000-6000-1002".to_string();
        let bypass_profile_id = Uuid::new_v4();

        // R-RN-22: Evento sem domínio resolvido é recusado
        let missing_domain_ev = EtwNetworkEvent {
            event_id: Uuid::new_v4(),
            observed_at: Utc::now(),
            provider_name: "Microsoft-Windows-TCPIP".to_string(),
            process_sid: tracked_sid.clone(),
            pid: 5100,
            remote_ip: IpAddr::from_str("142.250.190.46").unwrap(),
            remote_port: 443,
            protocol: "tcp".to_string(),
            resolved_domain: "   ".to_string(),
            bytes_up: 1024,
            bytes_down: 4096,
            decision: "allowed".to_string(),
        };
        assert_eq!(
            etw.record_event(missing_domain_ev),
            Err(EtwError::MissingResolvedDomain)
        );

        let valid_ev = EtwNetworkEvent {
            event_id: Uuid::new_v4(),
            observed_at: Utc::now(),
            provider_name: "Microsoft-Windows-DNS-Client".to_string(),
            process_sid: tracked_sid.clone(),
            pid: 5100,
            remote_ip: IpAddr::from_str("142.250.190.46").unwrap(),
            remote_port: 443,
            protocol: "tcp".to_string(),
            resolved_domain: "secret-studio-host.youtube.com".to_string(),
            bytes_up: 2048,
            bytes_down: 8192,
            decision: "allowed".to_string(),
        };
        // R-SEC-16: Debug nunca exibe o domínio
        let dbg_ev = format!("{valid_ev:?}");
        assert!(!dbg_ev.contains("secret-studio-host.youtube.com"));
        assert!(dbg_ev.contains("REDACTED_R_SEC_16"));

        etw.record_event(valid_ev.clone()).expect("grava no spool");
        assert_eq!(etw.queued_len(), 1);

        // Falha de escrita não descarta o evento: permanece na fila e no disco para retentativa
        let flushed_err = etw
            .flush_with_retry(|_| Err("banco temporariamente indisponível".to_string()))
            .unwrap();
        assert_eq!(flushed_err, 0);
        assert_eq!(etw.queued_len(), 1);

        let flushed_ok = etw.flush_with_retry(|_| Ok(())).unwrap();
        assert_eq!(flushed_ok, 1);
        assert_eq!(etw.queued_len(), 0);
        let _ = std::fs::remove_file(&spool_file);

        // 2. BypassDetector: atribuição por SID + run_id (R-RN-20); processo fora do run gera alerta High (R-RN-21) e quarentena (R-RN-35)
        let mut detector = BypassDetector::new();
        detector.register_active_run(ActiveRunBinding {
            run_id,
            profile_id,
            process_sid: tracked_sid.clone(),
            pid: 5100,
            channel_id: Some("UC_CHANNEL_ALPHA".to_string()),
        });
        detector.register_profile_sid(bypass_profile_id, bypass_sid.clone());

        let attr_ok = detector.evaluate_etw_event(&valid_ev);
        assert_eq!(attr_ok.run_id, Some(run_id));
        assert!(!attr_ok.is_bypass);
        assert_eq!(attr_ok.alert_severity, None);
        assert_eq!(
            detector.profile_containment_status(profile_id),
            ProfileContainmentStatus::Normal
        );

        let rogue_ev = EtwNetworkEvent {
            event_id: Uuid::new_v4(),
            observed_at: Utc::now(),
            provider_name: "Microsoft-Windows-Kernel-Network".to_string(),
            process_sid: bypass_sid,
            pid: 9999,
            remote_ip: IpAddr::from_str("198.51.100.88").unwrap(),
            remote_port: 443,
            protocol: "tcp".to_string(),
            resolved_domain: "rogue-out-of-run.example.com".to_string(),
            bytes_up: 512,
            bytes_down: 512,
            decision: "blocked".to_string(),
        };
        let attr_bypass = detector.evaluate_etw_event(&rogue_ev);
        assert_eq!(attr_bypass.run_id, None);
        assert!(attr_bypass.is_bypass);
        assert_eq!(
            attr_bypass.alert_severity,
            Some(AlertSeverity::High),
            "R-RN-21: conexão sem run_id deve abrir alerta de severidade alta"
        );
        assert_eq!(
            detector.profile_containment_status(bypass_profile_id),
            ProfileContainmentStatus::Quarantined,
            "R-RN-35: bypass confirmado deve colocar o perfil em quarentena"
        );

        // 3. Retenção (R-RN-23), desvio 5x da mediana do cohort (R-RN-25) e limite de 200 conexões (R-RN-27)
        assert_eq!(retention_days_for_decision("allowed"), RETENTION_DAYS_ALLOWED);
        assert_eq!(
            retention_days_for_decision("blocked"),
            RETENTION_DAYS_BLOCKED_OR_OBSERVED
        );
        assert_eq!(
            retention_days_for_decision("observed"),
            RETENTION_DAYS_BLOCKED_OR_OBSERVED
        );

        let peer_bytes = [100_000_000u64, 110_000_000, 120_000_000, 90_000_000, 100_000_000]; // mediana = 100 MB
        assert!(evaluate_cohort_traffic_deviation(profile_id, 400_000_000, &peer_bytes).is_none());
        let alert_5x = evaluate_cohort_traffic_deviation(profile_id, 550_000_000, &peer_bytes)
            .expect("R-RN-25: >5x a mediana deve gerar alerta");
        assert_eq!(alert_5x.rule_id, "R-RN-25");

        assert!(evaluate_profile_connection_limit(profile_id, 200).is_none());
        let alert_conns = evaluate_profile_connection_limit(profile_id, 201)
            .expect("R-RN-27: >200 conexões deve gerar alerta");
        assert_eq!(alert_conns.rule_id, "R-RN-27");

        // 4. SP-09-R2 (ALT-002): Sonda TCP/IP passiva com SO divergente gera alerta sem bloquear (R-NX-03)
        let probe_res = evaluate_passive_tcpip_probe("net-c", "Windows", "Linux", 64, 1460);
        assert!(probe_res.os_mismatch);
        assert!(
            !probe_res.blocks_execution,
            "R-NX-03: sonda TCP/IP divergente gera alerta sem bloquear"
        );
        assert!(probe_res.alert_message.is_some());

        // 5. SP-09-R2 (ALT-002): Coerência de latência (R-NX-04), país do operador (D-11) e nota do proxy (R-NX-08)
        assert_eq!(
            evaluate_proxy_latency_and_country("BR", "US", 30, 80, 180),
            Err(ProxyAllocationError::CountryMismatch {
                operator_country: "BR".to_string(),
                proxy_country: "US".to_string(),
            })
        );
        assert_eq!(
            evaluate_proxy_latency_and_country("BR", "BR", 210, 80, 180),
            Err(ProxyAllocationError::LatencyAboveRejectThreshold {
                observed_rtt_ms: 210,
                reject_ms: 180,
            })
        );
        assert_eq!(
            evaluate_proxy_latency_and_country("BR", "BR", 110, 80, 180),
            Ok(ProxyAllocationVerdict::ApprovedWithLatencyAlert {
                observed_rtt_ms: 110,
                alert_ms: 80,
            })
        );
        let score = compute_proxy_group_score(true, 110, 80, 180, false);
        assert_eq!(score, 60.0);

        // 6. SP-09-R2 (ALT-002): Navegação para YouTube Studio de outro canal gera cross_channel e move para Cooling (R-ACC-02, R-LIF-04)
        assert!(detector
            .observe_studio_navigation(
                profile_id,
                "UC_CHANNEL_ALPHA",
                "https://studio.youtube.com/channel/UC_CHANNEL_ALPHA/videos"
            )
            .is_none());

        let cross_inc = detector
            .observe_studio_navigation(
                profile_id,
                "UC_CHANNEL_ALPHA",
                "https://studio.youtube.com/channel/UC_CHANNEL_BETA/analytics",
            )
            .expect("R-ACC-02: acesso a Studio alheio deve gerar incidente cross_channel");
        assert_eq!(cross_inc.trigger, "cross_channel");
        assert_eq!(cross_inc.target_phase, "resfriando");
        assert_eq!(
            detector.profile_containment_status(profile_id),
            ProfileContainmentStatus::Cooling
        );
    }

    #[test]
    fn test_sp13_proxied_exclusivity_ja4_killswitch_containment_15_profiles_and_circuit_breaker() {
        use std::net::SocketAddr;
        use antidetect_core::mode::GroupTransport;
        use crate::breaker::{
            ProxyBreakerError, ProxyBreakerState, ProxyCircuitBreaker,
            PROXY_QUARANTINE_DURATION_SECS,
        };
        use crate::health::{DedicatedProxyDescriptor, ProxyExclusivityRegistry, ProxyHealthError};
        use crate::killswitch::{EstablishedProfileConnection, LocalWfpKillSwitch};
        use crate::probe::{execute_tunnel_bound_probe, EstablishedTunnelHandle};
        use crate::proxied::{LiveTunnelConfig, ProxiedProvider};

        // 1. R-NET-02 & R-NET-10 (F17): Exclusividade por perfil e rejeição de proxy que altera handshake JA3/JA4
        let mut registry = ProxyExclusivityRegistry::new();
        let p1 = Uuid::new_v4();
        let p2 = Uuid::new_v4();
        let proxy_ok = DedicatedProxyDescriptor {
            endpoint_id: "proxy-ded-01".to_string(),
            egress_ip: IpAddr::from_str("177.54.144.10").unwrap(),
            is_rotating_shared_pool: false,
            baseline_ja3_ja4: "t13d1516h2_8daaf6152771_02713d6af862".to_string(),
            observed_ja3_ja4: "t13d1516h2_8daaf6152771_02713d6af862".to_string(),
        };
        registry
            .validate_and_assign_proxy(p1, &proxy_ok)
            .expect("1º perfil aloca proxy dedicado");

        // Segundo perfil tentando usar o mesmo proxy -> bloqueado (R-NET-02)
        assert_eq!(
            registry.validate_and_assign_proxy(p2, &proxy_ok),
            Err(ProxyHealthError::SharedProxyForbidden {
                endpoint_id: "proxy-ded-01".to_string(),
                existing_profile_id: p1,
            })
        );

        // Proxy que altera handshake JA3/JA4 -> rejeitado (R-NET-10 / F17)
        let mut proxy_mitm = proxy_ok.clone();
        proxy_mitm.endpoint_id = "proxy-mitm-02".to_string();
        proxy_mitm.egress_ip = IpAddr::from_str("177.54.144.20").unwrap();
        proxy_mitm.observed_ja3_ja4 = "t13d1516h2_MITM_ALTERED_HASH".to_string();
        assert!(matches!(
            registry.validate_and_assign_proxy(p2, &proxy_mitm),
            Err(ProxyHealthError::HandshakeAlteredByProxy { .. })
        ));

        // 2. R-NET-22: Probe atravessando o túnel (impossível sem EstablishedTunnelHandle)
        let handle = EstablishedTunnelHandle::establish_checked(
            p1,
            "proxy-ded-01",
            GroupTransport::Wireguard,
            21,
            true,
            proxy_ok.egress_ip,
        )
        .unwrap();
        let probe_ok = execute_tunnel_bound_probe(&handle, proxy_ok.egress_ip).unwrap();
        assert!(probe_ok.bypassed_host_route);

        // 3. R-NET-25: 3 falhas consecutivas colocam o proxy em quarentena por 15 min (900 s)
        let mut breaker = ProxyCircuitBreaker::new("proxy-ded-01");
        assert!(breaker.ensure_available().is_ok());
        breaker.record_failure();
        breaker.record_failure();
        assert!(breaker.ensure_available().is_ok());
        assert_eq!(
            breaker.record_failure(),
            ProxyBreakerState::Quarantined {
                remaining_secs: PROXY_QUARANTINE_DURATION_SECS
            }
        );
        assert_eq!(
            breaker.ensure_available(),
            Err(ProxyBreakerError::ProxyInQuarantine {
                endpoint_id: "proxy-ded-01".to_string(),
                remaining_secs: 900,
            })
        );

        // 4. R-NET-15 (F16) + R-NET-20 + ALT-002 §5: Kill switch local via WFP + TCP RST em conexões estabelecidas,
        //    cobrindo wireguard e socks5, zero pacotes na linha física e containment_ms p95 <= 3.000 ms sob 15 perfis
        let wfp = Arc::new(InMemoryWfpEngine::new());
        let ks = LocalWfpKillSwitch::new(wfp.clone());
        let mut reports = Vec::with_capacity(15);

        for idx in 0..15u64 {
            let prof_id = Uuid::new_v4();
            let sid = format!("S-1-5-21-8000-9000-{}", 1000 + idx);
            let transport = if idx.is_multiple_of(2) {
                GroupTransport::Wireguard
            } else {
                GroupTransport::Socks5
            };
            wfp.install_interface_binding(prof_id, &sid, 21).unwrap();

            let mut conns = vec![EstablishedProfileConnection {
                connection_id: Uuid::new_v4(),
                profile_id: prof_id,
                process_sid: sid.clone(),
                transport,
                local_addr: SocketAddr::from_str("10.66.1.2:51000").unwrap(),
                remote_addr: SocketAddr::from_str("142.250.190.46:443").unwrap(),
                reset_sent: false,
            }];

            let rep = ks
                .engage_for_profile(prof_id, &sid, transport, &mut conns, 150 + idx * 40)
                .unwrap();
            assert!(rep.wfp_hard_blocked);
            assert_eq!(rep.established_connections_reset, 1);
            assert!(conns[0].reset_sent, "§6.6: conexão estabelecida deve receber RST");
            assert_eq!(
                rep.direct_packets_leaked_on_physical_line, 0,
                "R-NET-15 / F16: zero pacotes diretos na linha física após queda do túnel"
            );
            reports.push(rep);
        }

        let p95 = ks
            .verify_15_profiles_containment_slo(&reports)
            .expect("containment_ms p95 sob 15 perfis deve ser <= 3000 ms");
        assert!(p95 <= 3_000);

        // 5. ProxiedProvider real (new_live) funciona ponta a ponta sem alterar DirectProvider nem NetworkProvider
        let iface_id = Uuid::new_v4();
        let live_provider = ProxiedProvider::new_live(
            wfp,
            LiveTunnelConfig {
                proxy: proxy_ok.clone(),
                transport: GroupTransport::Wireguard,
                tunnel_interface_index: 21,
                tunnel_link_up: true,
            },
        );
        let ctx = NetworkProfileContext {
            profile_id: p1,
            process_sid: "S-1-5-21-8000-9000-9999".to_string(),
            requested_interface_id: Some(iface_id),
            host_interfaces: vec![HostInterfaceDescriptor {
                interface_id: iface_id,
                interface_index: 21,
                name: "wg-proxy-01".to_string(),
                line_label: "tunnel-01".to_string(),
                link_up: true,
                local_ip: Some(IpAddr::from_str("10.66.1.2").unwrap()),
                expected_egress_ip: Some(proxy_ok.egress_ip),
            }],
            observed_egress_ip: Some(proxy_ok.egress_ip),
        };
        let plan = live_provider.prepare(&ctx).expect("prepare live ProxiedProvider");
        let health = live_provider
            .health_check(&plan)
            .expect("health_check live ProxiedProvider");
        assert!(health.healthy);
        assert_eq!(health.verified_egress_ip, proxy_ok.egress_ip);
        live_provider.teardown(&plan);
    }

    #[test]
    fn test_sp19_functional_verify_tcpip_stack_coherence_wireguard_vs_socks5_and_deployment_yaml() {
        use std::path::PathBuf;
        use antidetect_core::mode::{FullDeploymentFile, GroupTransport};
        use crate::probe::verify_tcpip_stack_coherence as probe_verify_coherence;
        use crate::traffic::{
            audit_deployment_groups_wireguard, verify_tcpip_stack_coherence,
            TcpIpStackCoherenceInput,
        };

        // 1. Valida que config/deployment.yaml possui net-a, net-b e net-c todos em wireguard (D-12 / SP-19)
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let deployment_path = manifest_dir.join("../../config/deployment.yaml");
        let deployment = FullDeploymentFile::from_config_file(&deployment_path)
            .expect("config/deployment.yaml deve ser carregado e validado com sucesso");
        let spec = deployment
            .deployment
            .as_ref()
            .expect("bloco deployment presente");
        assert_eq!(spec.network.groups.len(), 3);
        for expected_id in ["net-a", "net-b", "net-c"] {
            let grp = spec
                .network
                .groups
                .iter()
                .find(|g| g.id == expected_id)
                .unwrap_or_else(|| panic!("grupo {expected_id} deve existir em deployment.yaml"));
            assert_eq!(
                grp.transport,
                GroupTransport::Wireguard,
                "D-12 / SP-19: grupo {} deve usar wireguard para preservar pilha TCP/IP nativa do Windows 11",
                expected_id
            );
        }
        assert!(
            audit_deployment_groups_wireguard(&deployment).is_empty(),
            "nenhum alerta de socks5 deve existir quando todos os grupos usam wireguard"
        );

        // 2. Valida verify_tcpip_stack_coherence para WireGuard nativo Windows 11 (TTL=128, Window=64240, MSS=1380)
        let wg_input = TcpIpStackCoherenceInput {
            group_id: "net-b".to_string(),
            transport: GroupTransport::Wireguard,
            declared_os_class: "Windows".to_string(),
            observed_exit_os_class: "Windows".to_string(),
            observed_ttl: 128,
            observed_mss: 1380,
            observed_tcp_window: 64240,
        };
        let wg_rep = verify_tcpip_stack_coherence(&wg_input);
        assert_eq!(wg_rep, probe_verify_coherence(&wg_input));
        assert!(wg_rep.stack_coherent);
        assert!(wg_rep.host_tcp_stack_preserved);
        assert!(!wg_rep.os_mismatch);
        assert!(!wg_rep.ttl_mismatch);
        assert!(!wg_rep.window_mismatch);
        assert!(!wg_rep.pmtu_anomaly);
        assert!(!wg_rep.blocks_execution);
        assert_eq!(wg_rep.computed_proxy_score, 100.0);
        assert_eq!(wg_rep.residual_mss_bytes, Some(1380));
        assert_eq!(wg_rep.mss_reduction_from_ethernet, 80);
        assert!(
            wg_rep
                .residual_tunnel_mss_signal
                .as_deref()
                .unwrap_or("")
                .contains("R-NX-02"),
            "R-NX-02: sinal residual de redução de MSS deve ser registrado honestamente"
        );
        assert!(
            wg_rep
                .residual_tunnel_mss_signal
                .as_deref()
                .unwrap_or("")
                .contains("MSS=1380 vs 1460"),
            "R-NX-02: sinal residual deve registrar MSS=1380 vs 1460"
        );
        assert!(wg_rep.alerts.is_empty());
        assert!(wg_rep.recommendation.is_none());

        // 3. Valida verify_tcpip_stack_coherence para SOCKS5 em servidor Linux (TTL=64, Window=29200, MSS=1460)
        let socks_input = TcpIpStackCoherenceInput {
            group_id: "net-c-legacy-socks".to_string(),
            transport: GroupTransport::Socks5,
            declared_os_class: "Windows".to_string(),
            observed_exit_os_class: "Linux".to_string(),
            observed_ttl: 64,
            observed_mss: 1460,
            observed_tcp_window: 29200,
        };
        let socks_rep = verify_tcpip_stack_coherence(&socks_input);
        assert!(!socks_rep.stack_coherent);
        assert!(!socks_rep.host_tcp_stack_preserved);
        assert!(socks_rep.os_mismatch);
        assert!(socks_rep.ttl_mismatch);
        assert!(socks_rep.window_mismatch);
        assert!(!socks_rep.pmtu_anomaly);
        assert!(
            !socks_rep.blocks_execution,
            "R-NX-03: divergência na sonda passiva gera alerta e reduz score mas não bloqueia execução por padrão"
        );
        assert_eq!(socks_rep.computed_proxy_score, 75.0);
        assert!(socks_rep.residual_tunnel_mss_signal.is_none());
        assert!(!socks_rep.alerts.is_empty());
        assert!(socks_rep
            .recommendation
            .as_deref()
            .unwrap_or("")
            .contains("Use sempre wireguard em vez de socks5"));
    }

    #[test]
    fn test_sp19_security_spoofed_os_string_with_linux_ttl64_or_window_is_detected() {
        use antidetect_core::mode::GroupTransport;
        use crate::traffic::{verify_tcpip_stack_coherence, TcpIpStackCoherenceInput};

        // Caso A: Proxy tenta falsificar observed_exit_os_class = "Windows", mas entrega TTL=64 de kernel Linux
        let spoof_ttl = TcpIpStackCoherenceInput {
            group_id: "net-spoof-ttl".to_string(),
            transport: GroupTransport::Socks5,
            declared_os_class: "Windows".to_string(),
            observed_exit_os_class: "Windows".to_string(),
            observed_ttl: 64,
            observed_mss: 1460,
            observed_tcp_window: 64240,
        };
        let rep_ttl = verify_tcpip_stack_coherence(&spoof_ttl);
        assert!(!rep_ttl.os_mismatch);
        assert!(
            rep_ttl.ttl_mismatch,
            "TTL=64 deve ser detectado como assinatura Linux mesmo quando o proxy reporta string 'Windows'"
        );
        assert!(!rep_ttl.stack_coherent);
        assert!(!rep_ttl.host_tcp_stack_preserved);
        assert_eq!(rep_ttl.computed_proxy_score, 75.0);
        assert!(rep_ttl.recommendation.is_some());

        // Caso B: Endpoint reporta "Windows" e altera TTL para 120, mas mantém TCP Window Size Linux (29200)
        let spoof_win = TcpIpStackCoherenceInput {
            group_id: "net-spoof-win".to_string(),
            transport: GroupTransport::Wireguard,
            declared_os_class: "Windows".to_string(),
            observed_exit_os_class: "Windows".to_string(),
            observed_ttl: 120,
            observed_mss: 1380,
            observed_tcp_window: 29200,
        };
        let rep_win = verify_tcpip_stack_coherence(&spoof_win);
        assert!(!rep_win.os_mismatch);
        assert!(!rep_win.ttl_mismatch);
        assert!(
            rep_win.window_mismatch,
            "Janela TCP 29200 de kernel Linux deve ser detectada mesmo com TTL=120 e string 'Windows'"
        );
        assert!(!rep_win.stack_coherent);
        assert!(!rep_win.host_tcp_stack_preserved);
        assert_eq!(rep_win.computed_proxy_score, 75.0);
    }

    #[test]
    fn test_sp19_stress_1500_concurrent_tcpip_probes_across_15_channels() {
        use std::thread;
        use antidetect_core::mode::GroupTransport;
        use crate::interface::{
            GroupTransportDescriptor, GroupTransportRouter, GroupTunnelCredential,
        };
        use crate::traffic::{verify_tcpip_stack_coherence, TcpIpStackCoherenceInput};
        use vault::EnvelopeVault;

        let wfp = Arc::new(InMemoryWfpEngine::new());
        let vault = EnvelopeVault::new([0x59u8; 32]).expect("KEK válida");
        let mut router = GroupTransportRouter::new(wfp, vault.clone());

        for (idx, group_id) in ["net-a", "net-b", "net-c"].iter().enumerate() {
            let cred = GroupTunnelCredential::seal_for_group(
                &vault,
                group_id,
                format!("wg-secret-key-{group_id}").as_bytes(),
            )
            .unwrap();
            router.register_group(GroupTransportDescriptor {
                group_id: (*group_id).to_string(),
                transport: GroupTransport::Wireguard,
                adapter: HostInterfaceDescriptor {
                    interface_id: Uuid::new_v4(),
                    interface_index: 30 + idx as u32,
                    name: format!("wg-{group_id}"),
                    line_label: format!("line-{group_id}"),
                    link_up: true,
                    local_ip: Some(IpAddr::from_str(&format!("10.77.{}.2", idx + 1)).unwrap()),
                    expected_egress_ip: Some(
                        IpAddr::from_str(&format!("177.88.{}.10", idx + 1)).unwrap(),
                    ),
                },
                credential: cred,
                local_socks5_port: None,
                observed_mss: 1380,
            });
        }

        let shared_router = Arc::new(router);
        let mut handles = Vec::with_capacity(15);

        for ch_idx in 0..15usize {
            let router_ref = Arc::clone(&shared_router);
            handles.push(thread::spawn(move || {
                let groups = ["net-a", "net-b", "net-c"];
                let assigned_group = groups[ch_idx % 3];
                let sid = format!("S-1-5-21-7000-8000-{}", 2000 + ch_idx);
                for iter in 0..100u16 {
                    let profile_id = Uuid::new_v4();
                    let route = router_ref
                        .route_profile_to_group(profile_id, &sid, assigned_group)
                        .expect("roteamento WireGuard concorrente deve ter sucesso");
                    assert_eq!(route.transport, GroupTransport::Wireguard);
                    assert!(route.host_tcp_stack_preserved);

                    let input = TcpIpStackCoherenceInput {
                        group_id: assigned_group.to_string(),
                        transport: GroupTransport::Wireguard,
                        declared_os_class: "Windows".to_string(),
                        observed_exit_os_class: "Windows".to_string(),
                        observed_ttl: 128 - ((iter % 12) as u8),
                        observed_mss: 1380,
                        observed_tcp_window: if iter.is_multiple_of(2) { 64240 } else { 65535 },
                    };
                    let report = verify_tcpip_stack_coherence(&input);
                    assert!(report.stack_coherent);
                    assert!(report.host_tcp_stack_preserved);
                    assert_eq!(report.mss_reduction_from_ethernet, 80);
                    assert_eq!(report.computed_proxy_score, 100.0);
                }
            }));
        }

        for h in handles {
            h.join()
                .expect("nenhuma thread das 1.500 sondas concorrentes pode entrar em pânico");
        }
    }

    #[test]
    fn test_sp19_chaos_pmtu_degradation_and_probe_endpoint_outage_preserve_fail_closed_ip_check() {
        use antidetect_core::mode::GroupTransport;
        use crate::probe::{
            execute_tunnel_bound_probe, verify_tcpip_stack_coherence, EstablishedTunnelHandle,
            TcpIpStackCoherenceInput, TunnelProbeError,
        };

        // 1. Caos PMTU: degradação extrema de MTU no túnel (MSS=1100 < 1220) gera alerta de anomalia PMTU sem bloquear (R-NX-02, R-NX-03)
        let degraded_pmtu_input = TcpIpStackCoherenceInput {
            group_id: "net-a".to_string(),
            transport: GroupTransport::Wireguard,
            declared_os_class: "Windows".to_string(),
            observed_exit_os_class: "Windows".to_string(),
            observed_ttl: 124,
            observed_mss: 1100,
            observed_tcp_window: 64240,
        };
        let pmtu_rep = verify_tcpip_stack_coherence(&degraded_pmtu_input);
        assert!(pmtu_rep.pmtu_anomaly);
        assert!(!pmtu_rep.stack_coherent);
        assert!(pmtu_rep.host_tcp_stack_preserved);
        assert!(!pmtu_rep.blocks_execution);
        assert_eq!(pmtu_rep.mss_reduction_from_ethernet, 360);
        assert!(pmtu_rep
            .alerts
            .iter()
            .any(|a| a.contains("anomalia de PMTU/MSS")));
        assert!(pmtu_rep.recommendation.is_some());

        // 2. Caos no túnel: mesmo com sonda TCP/IP passiva não bloqueante, o probe de IP vinculado ao túnel (R-NET-22) permanece fail-closed
        let profile_id = Uuid::new_v4();
        let expected_ip = IpAddr::from_str("177.54.144.10").unwrap();
        let leaked_ip = IpAddr::from_str("200.150.10.99").unwrap();

        // Link do túnel caído -> bloqueado fail-closed
        assert_eq!(
            EstablishedTunnelHandle::establish_checked(
                profile_id,
                "wg-net-a",
                GroupTransport::Wireguard,
                21,
                false,
                expected_ip
            ),
            Err(TunnelProbeError::TunnelNotEstablished {
                endpoint_id: "wg-net-a".to_string(),
                tunnel_interface_index: 21,
            })
        );

        // Link ativo, mas IP de saída divergente -> bloqueado fail-closed
        let handle = EstablishedTunnelHandle::establish_checked(
            profile_id,
            "wg-net-a",
            GroupTransport::Wireguard,
            21,
            true,
            expected_ip,
        )
        .unwrap();
        assert_eq!(
            execute_tunnel_bound_probe(&handle, leaked_ip),
            Err(TunnelProbeError::TunnelEgressMismatch {
                expected: expected_ip,
                observed: leaked_ip,
            })
        );
    }

    #[test]
    fn test_sp20_functional_windows_system_wfp_engine_under_system_sid_enforces_interface_bind() {
        use crate::wfp::WfpLayer;

        let engine = WindowsSystemWfpEngine::with_sid_provider(Arc::new(|| {
            WINDOWS_SYSTEM_SID.to_string()
        }));
        let profile_id = Uuid::new_v4();
        let sid = "S-1-5-21-3000-4000-5000-2001";

        let rules = engine
            .install_interface_binding(profile_id, sid, 21)
            .expect("sob S-1-5-18 deve instalar filtros V4 e V6 no kernel");
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].layer, WfpLayer::AleAuthConnectV4);
        assert_eq!(rules[1].layer, WfpLayer::AleAuthConnectV6);
        assert_eq!(engine.active_filter_count().unwrap(), 2);

        // Na interface permitida (21) -> Permit
        assert_eq!(
            engine.evaluate_connect(sid, 21).unwrap(),
            WfpAction::Permit
        );
        // Na interface física errada (1) -> Block
        assert_eq!(
            engine.evaluate_connect(sid, 1).unwrap(),
            WfpAction::Block,
            "SP-20 / R-RN-02: WindowsSystemWfpEngine deve bloquear conexão fora da interface permitida"
        );

        let removed = engine.remove_profile_filters(profile_id).unwrap();
        assert_eq!(removed, 2);
        assert_eq!(engine.active_filter_count().unwrap(), 0);
    }

    #[test]
    fn test_sp20_security_fail_closed_windows_system_wfp_engine_under_common_user() {
        let common_user_sid = "S-1-5-21-9999-8888-7777-1001";
        let engine = WindowsSystemWfpEngine::with_sid_provider(Arc::new(move || {
            common_user_sid.to_string()
        }));

        let profile_id = Uuid::new_v4();
        let err_install = engine
            .install_interface_binding(profile_id, "S-1-5-21-3000-1001", 21)
            .expect_err("sem S-1-5-18 deve falhar fechado");
        assert_eq!(
            err_install,
            WfpError::SystemPrivilegeRequired {
                current_sid: common_user_sid.to_string()
            }
        );
        assert_eq!(engine.active_filter_count().unwrap(), 0);

        let err_eval = engine
            .evaluate_connect("S-1-5-21-3000-1001", 21)
            .expect_err("evaluate_connect sem S-1-5-18 deve falhar fechado");
        assert_eq!(
            err_eval,
            WfpError::SystemPrivilegeRequired {
                current_sid: common_user_sid.to_string()
            }
        );

        let err_remove = engine
            .remove_profile_filters(profile_id)
            .expect_err("remove_profile_filters sem S-1-5-18 deve falhar fechado");
        assert_eq!(
            err_remove,
            WfpError::SystemPrivilegeRequired {
                current_sid: common_user_sid.to_string()
            }
        );
    }

    #[test]
    fn test_sp20_stress_15_concurrent_profiles_3000_evaluations_and_killswitch_on_system_wfp() {
        use std::net::SocketAddr;
        use std::thread;
        use antidetect_core::mode::GroupTransport;
        use crate::killswitch::{EstablishedProfileConnection, LocalWfpKillSwitch};

        let engine = Arc::new(WindowsSystemWfpEngine::with_sid_provider(Arc::new(|| {
            WINDOWS_SYSTEM_SID.to_string()
        })));
        let ks = Arc::new(LocalWfpKillSwitch::new(engine.clone()));

        let mut handles = Vec::with_capacity(15);
        for idx in 0..15u32 {
            let eng = Arc::clone(&engine);
            let ks_ref = Arc::clone(&ks);
            handles.push(thread::spawn(move || {
                let profile_id = Uuid::new_v4();
                let sid = format!("S-1-5-21-6000-7000-{}", 1000 + idx);
                let allowed_if = 21 + (idx % 3);

                eng.install_interface_binding(profile_id, &sid, allowed_if)
                    .expect("instalação concorrente sob S-1-5-18 deve ter sucesso");

                // 200 avaliações por thread * 15 threads = 3.000 avaliações concorrentes
                for iter in 0..100u32 {
                    assert_eq!(
                        eng.evaluate_connect(&sid, allowed_if).unwrap(),
                        WfpAction::Permit
                    );
                    let wrong_if = if iter.is_multiple_of(2) { 1 } else { 50 };
                    assert_eq!(
                        eng.evaluate_connect(&sid, wrong_if).unwrap(),
                        WfpAction::Block
                    );
                }

                // Aciona kill switch (u32::MAX) no WindowsSystemWfpEngine
                let mut conns = vec![EstablishedProfileConnection {
                    connection_id: Uuid::new_v4(),
                    profile_id,
                    process_sid: sid.clone(),
                    transport: GroupTransport::Wireguard,
                    local_addr: SocketAddr::from_str("10.66.1.2:52000").unwrap(),
                    remote_addr: SocketAddr::from_str("142.250.190.46:443").unwrap(),
                    reset_sent: false,
                }];
                let rep = ks_ref
                    .engage_for_profile(profile_id, &sid, GroupTransport::Wireguard, &mut conns, 120)
                    .unwrap();
                assert!(rep.wfp_hard_blocked);
                assert_eq!(rep.direct_packets_leaked_on_physical_line, 0);
                assert_eq!(
                    eng.evaluate_connect(&sid, allowed_if).unwrap(),
                    WfpAction::Block
                );

                let removed = eng.remove_profile_filters(profile_id).unwrap();
                assert_eq!(removed, 2);
            }));
        }

        for h in handles {
            h.join()
                .expect("nenhuma das 15 threads de estresse WFP pode entrar em pânico");
        }
        assert_eq!(engine.active_filter_count().unwrap(), 0);
    }

    #[test]
    fn test_sp20_chaos_privilege_revocation_in_runtime_blocks_all_subsequent_wfp_operations() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let is_system = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&is_system);

        let engine = WindowsSystemWfpEngine::with_sid_provider(Arc::new(move || {
            if flag.load(Ordering::SeqCst) {
                WINDOWS_SYSTEM_SID.to_string()
            } else {
                "S-1-5-21-5555-6666-1005".to_string()
            }
        }));

        let p1 = Uuid::new_v4();
        let sid1 = "S-1-5-21-8000-1001";
        engine.install_interface_binding(p1, sid1, 21).unwrap();
        assert_eq!(engine.active_filter_count().unwrap(), 2);

        // Caos: revogação de token SYSTEM em tempo de execução
        is_system.store(false, Ordering::SeqCst);

        assert_eq!(
            engine.install_interface_binding(Uuid::new_v4(), "S-1-5-21-8000-1002", 21),
            Err(WfpError::SystemPrivilegeRequired {
                current_sid: "S-1-5-21-5555-6666-1005".to_string()
            })
        );
        assert_eq!(
            engine.evaluate_connect(sid1, 21),
            Err(WfpError::SystemPrivilegeRequired {
                current_sid: "S-1-5-21-5555-6666-1005".to_string()
            })
        );
        assert_eq!(
            engine.remove_profile_filters(p1),
            Err(WfpError::SystemPrivilegeRequired {
                current_sid: "S-1-5-21-5555-6666-1005".to_string()
            })
        );
        assert_eq!(engine.active_filter_count().unwrap(), 2);
    }
}
