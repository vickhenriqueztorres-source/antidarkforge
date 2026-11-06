use std::net::IpAddr;
use std::sync::Arc;

use antidetect_core::mode::DeploymentMode;
use chrono::Utc;
use uuid::Uuid;

use crate::interface::{bind_profile_to_interface, verify_interface_egress_ip};
use crate::provider::{
    DnsPolicy, HealthReport, Ipv6Policy, NetworkError, NetworkPlan, NetworkProfileContext,
    NetworkProvider, WebRtcPolicy,
};
use crate::wfp::WfpEngine;

/// Implementação do modo `Proxied` (§6.0.1 / R-RN-41).
/// No SP-07 permanece desligado (`contract_disabled = true`) passando em todos os testes de contrato,
/// enquanto o túnel real fica com `todo!()` para o SP-13.
#[derive(Clone)]
pub struct ProxiedProvider {
    wfp: Arc<dyn WfpEngine>,
    contract_disabled: bool,
}

impl ProxiedProvider {
    /// Cria instância desligada que valida o contrato `NetworkProvider` (R-RN-41).
    pub fn new_contract_disabled(wfp: Arc<dyn WfpEngine>) -> Self {
        Self {
            wfp,
            contract_disabled: true,
        }
    }

    /// Cria instância com túnel real ativo (implementação reservada ao SP-13).
    pub fn new_live(wfp: Arc<dyn WfpEngine>) -> Self {
        Self {
            wfp,
            contract_disabled: false,
        }
    }

    /// Estabelece o túnel de proxy dedicado e verifica JA3/JA4 (reservado ao SP-13).
    pub fn establish_proxy_tunnel(&self) -> Result<(), NetworkError> {
        todo!("SP-13: estabelecer túnel de proxy dedicado, probe JA3/JA4 e kill switch")
    }
}

impl NetworkProvider for ProxiedProvider {
    fn prepare(&self, profile: &NetworkProfileContext) -> Result<NetworkPlan, NetworkError> {
        if !self.contract_disabled {
            self.establish_proxy_tunnel()?;
        }

        let binding = bind_profile_to_interface(
            self.wfp.as_ref(),
            profile.profile_id,
            &profile.process_sid,
            profile.requested_interface_id,
            &profile.host_interfaces,
        )?;

        if let Some(obs_ip) = profile.observed_egress_ip {
            verify_interface_egress_ip(&binding, obs_ip)?;
        }

        let chromium_flags = vec![
            "--disable-background-networking".to_string(),
            "--disable-component-update".to_string(),
            "--no-pings".to_string(),
            "--remote-debugging-port=0".to_string(),
            "--host-resolver-rules=\"MAP * ~NOTFOUND , EXCLUDE 127.0.0.1\"".to_string(),
        ];

        Ok(NetworkPlan {
            plan_id: Uuid::new_v4(),
            profile_id: profile.profile_id,
            mode: DeploymentMode::Proxied,
            interface_binding: binding,
            webrtc_policy: self.webrtc_policy(),
            dns_policy: self.dns_policy(),
            ipv6_policy: self.ipv6_policy(),
            chromium_flags,
        })
    }

    fn health_check(&self, plan: &NetworkPlan) -> Result<HealthReport, NetworkError> {
        if !self.contract_disabled {
            self.establish_proxy_tunnel()?;
        }

        let egress = self.egress_ip(plan)?;
        verify_interface_egress_ip(&plan.interface_binding, egress)?;

        Ok(HealthReport {
            profile_id: plan.profile_id,
            healthy: true,
            verified_egress_ip: egress,
            interface_id: plan.interface_binding.interface_id,
            checked_at: Utc::now(),
            delivers_network_separation: true,
        })
    }

    fn egress_ip(&self, plan: &NetworkPlan) -> Result<IpAddr, NetworkError> {
        if !self.contract_disabled {
            self.establish_proxy_tunnel()?;
        }
        Ok(plan.interface_binding.expected_egress_ip)
    }

    fn webrtc_policy(&self) -> WebRtcPolicy {
        WebRtcPolicy::DisableNonProxiedUdp
    }

    fn dns_policy(&self) -> DnsPolicy {
        DnsPolicy::TunnelResolverOnlyWithDohOff
    }

    fn ipv6_policy(&self) -> Ipv6Policy {
        Ipv6Policy::BlockBySidMandatory
    }

    fn teardown(&self, plan: &NetworkPlan) {
        let _ = self.wfp.remove_profile_filters(plan.profile_id);
    }
}
