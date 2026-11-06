use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use antidetect_core::mode::DeploymentMode;
use network::interface::{HostInterfaceDescriptor, InterfaceBindError};
use network::provider::{
    create_provider_for_mode, NetworkError, NetworkProfileContext, NetworkProvider,
};
use network::wfp::{InMemoryWfpEngine, WfpAction, WfpEngine};
use uuid::Uuid;

fn exercise_provider_contract(
    provider: &dyn NetworkProvider,
    wfp: &Arc<InMemoryWfpEngine>,
    expected_mode: DeploymentMode,
) {
    let iface_1 = Uuid::new_v4();
    let iface_2 = Uuid::new_v4();
    let profile_id = Uuid::new_v4();
    let sid = format!("S-1-5-21-9000-8000-{}", profile_id.as_u128() % 10000);

    let two_active_interfaces = vec![
        HostInterfaceDescriptor {
            interface_id: iface_1,
            interface_index: 10,
            name: "Ethernet0".to_string(),
            line_label: "line-a".to_string(),
            link_up: true,
            local_ip: Some(IpAddr::from_str("192.168.10.2").unwrap()),
            expected_egress_ip: Some(IpAddr::from_str("203.0.113.20").unwrap()),
        },
        HostInterfaceDescriptor {
            interface_id: iface_2,
            interface_index: 11,
            name: "Ethernet1".to_string(),
            line_label: "line-b".to_string(),
            link_up: true,
            local_ip: Some(IpAddr::from_str("192.168.20.2").unwrap()),
            expected_egress_ip: Some(IpAddr::from_str("198.51.100.30").unwrap()),
        },
    ];

    // R-RN-01: Quando o host tem >1 interface ativa, omitir interface_id é erro obrigatório
    let missing_iface_ctx = NetworkProfileContext {
        profile_id,
        process_sid: sid.clone(),
        requested_interface_id: None,
        host_interfaces: two_active_interfaces.clone(),
        observed_egress_ip: None,
    };
    assert_eq!(
        provider.prepare(&missing_iface_ctx),
        Err(NetworkError::InterfaceBind(
            InterfaceBindError::InterfaceIdRequiredForMultiInterfaceHost { active_count: 2 }
        ))
    );

    // Com interface_id atribuída -> prepare, health_check, egress_ip e bloqueio de interface errada funcionam
    let valid_ctx = NetworkProfileContext {
        profile_id,
        process_sid: sid.clone(),
        requested_interface_id: Some(iface_1),
        host_interfaces: two_active_interfaces,
        observed_egress_ip: Some(IpAddr::from_str("203.0.113.20").unwrap()),
    };

    let plan = provider.prepare(&valid_ctx).expect("prepare deve aprovar");
    assert_eq!(plan.mode, expected_mode);
    assert_eq!(plan.webrtc_policy, provider.webrtc_policy());
    assert_eq!(plan.dns_policy, provider.dns_policy());
    assert_eq!(plan.ipv6_policy, provider.ipv6_policy());

    // R-RN-02: Conexão pela interface 10 é permitida; interface 11 é bloqueada por SID
    assert_eq!(wfp.evaluate_connect(&sid, 10).unwrap(), WfpAction::Permit);
    assert_eq!(wfp.evaluate_connect(&sid, 11).unwrap(), WfpAction::Block);

    // R-RN-03 / R-RN-43: Health check confirma o IP de saída
    let health = provider
        .health_check(&plan)
        .expect("health_check deve aprovar");
    assert!(health.healthy);
    assert_eq!(
        health.verified_egress_ip,
        IpAddr::from_str("203.0.113.20").unwrap()
    );
    assert_eq!(
        provider.egress_ip(&plan).unwrap(),
        IpAddr::from_str("203.0.113.20").unwrap()
    );

    provider.teardown(&plan);
}

#[test]
fn test_r_rn_40_41_42_both_direct_and_proxied_providers_pass_contract_suite_via_config() {
    let wfp_direct = Arc::new(InMemoryWfpEngine::new());
    let direct_provider = create_provider_for_mode(DeploymentMode::Direct, wfp_direct.clone());
    exercise_provider_contract(direct_provider.as_ref(), &wfp_direct, DeploymentMode::Direct);

    let wfp_proxied = Arc::new(InMemoryWfpEngine::new());
    let proxied_provider = create_provider_for_mode(DeploymentMode::Proxied, wfp_proxied.clone());
    exercise_provider_contract(
        proxied_provider.as_ref(),
        &wfp_proxied,
        DeploymentMode::Proxied,
    );
}
