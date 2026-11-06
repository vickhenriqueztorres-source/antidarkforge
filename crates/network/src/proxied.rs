use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use antidetect_core::mode::{DeploymentMode, GroupTransport};
use chrono::Utc;
use uuid::Uuid;

use crate::breaker::ProxyCircuitBreaker;
use crate::health::{verify_proxy_tls_handshake, DedicatedProxyDescriptor, ProxyExclusivityRegistry};
use crate::interface::{bind_profile_to_interface, verify_interface_egress_ip};
use crate::probe::{execute_tunnel_bound_probe, EstablishedTunnelHandle};
use crate::provider::{
    DnsPolicy, HealthReport, Ipv6Policy, NetworkError, NetworkPlan, NetworkProfileContext,
    NetworkProvider, WebRtcPolicy,
};
use crate::wfp::WfpEngine;

/// Estado interno de túnel do `ProxiedProvider` (SP-13).
#[derive(Debug, Clone)]
pub struct LiveTunnelConfig {
    pub proxy: DedicatedProxyDescriptor,
    pub transport: GroupTransport,
    pub tunnel_interface_index: u32,
    pub tunnel_link_up: bool,
}

/// Implementação real do modo `Proxied` (§6.0.1 / R-RN-41 / SP-13).
#[derive(Clone)]
pub struct ProxiedProvider {
    wfp: Arc<dyn WfpEngine>,
    contract_disabled: bool,
    live_tunnel: Option<LiveTunnelConfig>,
    exclusivity: Arc<Mutex<ProxyExclusivityRegistry>>,
    breaker: Arc<Mutex<ProxyCircuitBreaker>>,
}

impl ProxiedProvider {
    /// Cria instância para testes de contrato do `NetworkProvider` (R-RN-41).
    pub fn new_contract_disabled(wfp: Arc<dyn WfpEngine>) -> Self {
        Self {
            wfp,
            contract_disabled: true,
            live_tunnel: None,
            exclusivity: Arc::new(Mutex::new(ProxyExclusivityRegistry::new())),
            breaker: Arc::new(Mutex::new(ProxyCircuitBreaker::new("contract-proxy"))),
        }
    }

    /// Cria instância com túnel real ativo e dedicado (`SP-13`).
    pub fn new_live(wfp: Arc<dyn WfpEngine>, tunnel: LiveTunnelConfig) -> Self {
        let ep_id = tunnel.proxy.endpoint_id.clone();
        Self {
            wfp,
            contract_disabled: false,
            live_tunnel: Some(tunnel),
            exclusivity: Arc::new(Mutex::new(ProxyExclusivityRegistry::new())),
            breaker: Arc::new(Mutex::new(ProxyCircuitBreaker::new(&ep_id))),
        }
    }

    /// Estabelece o túnel de proxy dedicado, verifica o circuit breaker (`R-NET-25`),
    /// exclusividade (`R-NET-02`), JA3/JA4 (`R-NET-10` / `F17`) e probe pelo túnel (`R-NET-22`).
    pub fn establish_proxy_tunnel(&self, profile_id: Uuid) -> Result<(), NetworkError> {
        let Some(cfg) = &self.live_tunnel else {
            return Err(NetworkError::HealthProbeFailed {
                profile_id,
                reason: "configuração de túnel dedicada ausente no ProxiedProvider".to_string(),
            });
        };

        {
            let brk = self.breaker.lock().expect("lock do circuit breaker");
            brk.ensure_available()
                .map_err(|e| NetworkError::HealthProbeFailed {
                    profile_id,
                    reason: e.to_string(),
                })?;
        }

        {
            let mut excl = self.exclusivity.lock().expect("lock de exclusividade");
            if let Err(err) = excl.validate_and_assign_proxy(profile_id, &cfg.proxy) {
                self.breaker
                    .lock()
                    .expect("lock do circuit breaker")
                    .record_failure();
                return Err(NetworkError::HealthProbeFailed {
                    profile_id,
                    reason: err.to_string(),
                });
            }
        }

        verify_proxy_tls_handshake(
            &cfg.proxy.endpoint_id,
            &cfg.proxy.baseline_ja3_ja4,
            &cfg.proxy.observed_ja3_ja4,
        )
        .map_err(|err| {
            self.breaker
                .lock()
                .expect("lock do circuit breaker")
                .record_failure();
            NetworkError::HealthProbeFailed {
                profile_id,
                reason: err.to_string(),
            }
        })?;

        let handle = EstablishedTunnelHandle::establish_checked(
            profile_id,
            &cfg.proxy.endpoint_id,
            cfg.transport,
            cfg.tunnel_interface_index,
            cfg.tunnel_link_up,
            cfg.proxy.egress_ip,
        )
        .map_err(|err| {
            self.breaker
                .lock()
                .expect("lock do circuit breaker")
                .record_failure();
            NetworkError::HealthProbeFailed {
                profile_id,
                reason: err.to_string(),
            }
        })?;

        execute_tunnel_bound_probe(&handle, cfg.proxy.egress_ip).map_err(|err| {
            self.breaker
                .lock()
                .expect("lock do circuit breaker")
                .record_failure();
            NetworkError::HealthProbeFailed {
                profile_id,
                reason: err.to_string(),
            }
        })?;

        self.breaker
            .lock()
            .expect("lock do circuit breaker")
            .record_success();
        Ok(())
    }
}

impl NetworkProvider for ProxiedProvider {
    fn prepare(&self, profile: &NetworkProfileContext) -> Result<NetworkPlan, NetworkError> {
        if !self.contract_disabled {
            self.establish_proxy_tunnel(profile.profile_id)?;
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
            self.establish_proxy_tunnel(plan.profile_id)?;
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
            self.establish_proxy_tunnel(plan.profile_id)?;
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
