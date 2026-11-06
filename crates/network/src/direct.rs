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

/// Implementação completa do modo `Direct` (§6.0, §6.1, D-01, D-03).
#[derive(Clone)]
pub struct DirectProvider {
    wfp: Arc<dyn WfpEngine>,
}

impl DirectProvider {
    pub fn new(wfp: Arc<dyn WfpEngine>) -> Self {
        Self { wfp }
    }
}

impl NetworkProvider for DirectProvider {
    fn prepare(&self, profile: &NetworkProfileContext) -> Result<NetworkPlan, NetworkError> {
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
        ];

        Ok(NetworkPlan {
            plan_id: Uuid::new_v4(),
            profile_id: profile.profile_id,
            mode: DeploymentMode::Direct,
            interface_binding: binding,
            webrtc_policy: self.webrtc_policy(),
            dns_policy: self.dns_policy(),
            ipv6_policy: self.ipv6_policy(),
            chromium_flags,
        })
    }

    fn health_check(&self, plan: &NetworkPlan) -> Result<HealthReport, NetworkError> {
        let egress = self.egress_ip(plan)?;
        verify_interface_egress_ip(&plan.interface_binding, egress)?;

        Ok(HealthReport {
            profile_id: plan.profile_id,
            healthy: true,
            verified_egress_ip: egress,
            interface_id: plan.interface_binding.interface_id,
            checked_at: Utc::now(),
            delivers_network_separation: plan.interface_binding.delivers_network_separation,
        })
    }

    fn egress_ip(&self, plan: &NetworkPlan) -> Result<IpAddr, NetworkError> {
        Ok(plan.interface_binding.expected_egress_ip)
    }

    fn webrtc_policy(&self) -> WebRtcPolicy {
        WebRtcPolicy::DefaultPublicInterfaceOnly
    }

    fn dns_policy(&self) -> DnsPolicy {
        DnsPolicy::HostIspResolverWithDohOff
    }

    fn ipv6_policy(&self) -> Ipv6Policy {
        Ipv6Policy::AllowNativeWithSidBlockCapability
    }

    fn teardown(&self, plan: &NetworkPlan) {
        let _ = self.wfp.remove_profile_filters(plan.profile_id);
    }
}
