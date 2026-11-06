//! Subsistema de Serviço do Windows (`SCM`) do `agent` sob `NT AUTHORITY\SYSTEM` (`S-1-5-18`)
//! e pré-voo fail-closed de isolamento WFP por perfil (`SP-20`, `R-RN-02`, `R-SEC-08`, `R-RES-06`).

use network::wfp::{
    WfpEngine, WfpError, WfpInterfaceBindRule, WindowsSystemWfpEngine, WINDOWS_SYSTEM_SID,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::pull::{AgentPullError, AgentPullWorker};

/// Configuração auditada do Serviço Windows (`SCM`) para o binário `agent` (`SP-20`, `R-SEC-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsServiceConfig {
    pub service_name: String,
    pub display_name: String,
    pub binary_path: String,
    pub account_name: String,
    pub expected_sid: String,
    pub start_type: String,
    pub failure_reset_sec: u32,
    pub inbound_ports: u16,
}

impl Default for WindowsServiceConfig {
    fn default() -> Self {
        Self::default_system_service("C:\\Program Files\\Antidetect\\agent.exe")
    }
}

impl WindowsServiceConfig {
    /// Cria a configuração canônica do serviço `AntidetectAgent` rodando sob `LocalSystem` (`S-1-5-18`),
    /// inicialização automática (`auto`) e zero portas de escuta (`R-SEC-08`).
    pub fn default_system_service(binary_path: &str) -> Self {
        Self {
            service_name: "AntidetectAgent".to_string(),
            display_name: "Antidetect YouTube Host Agent (WFP SYSTEM)".to_string(),
            binary_path: binary_path.to_string(),
            account_name: "LocalSystem".to_string(),
            expected_sid: WINDOWS_SYSTEM_SID.to_string(),
            start_type: "auto".to_string(),
            failure_reset_sec: 60,
            inbound_ports: 0,
        }
    }
}

/// Erros do runtime de Serviço do Windows do `agent` (`SP-20`, `R-RN-02`, `R-SEC-08`).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AgentServiceError {
    #[error("SP-20 / R-RN-02: o serviço agent exige execução sob NT AUTHORITY\\SYSTEM (S-1-5-18) para instalar filtros WFP no kernel, mas roda sob SID '{current_sid}' — abertura de perfil recusada (fail-closed)")]
    SystemPrivilegeRequired { current_sid: String },

    #[error("SP-20: conta de serviço SCM inválida '{account_name}' — o serviço deve rodar sob 'LocalSystem' ou 'NT AUTHORITY\\SYSTEM'")]
    InvalidServiceAccount { account_name: String },

    #[error("SP-20: SID esperado inválido '{expected_sid}' na configuração do serviço — deve ser 'S-1-5-18'")]
    InvalidExpectedSid { expected_sid: String },

    #[error("SP-20: tipo de inicialização SCM inválido '{start_type}' — deve ser 'auto'")]
    InvalidStartType { start_type: String },

    #[error("R-SEC-08: configuração do serviço declarou {inbound_ports} porta(s) de entrada, mas o agente é pull-only (0 portas)")]
    InboundPortsForbidden { inbound_ports: u16 },

    #[error("SP-20: configuração de serviço SCM inválida: {0}")]
    InvalidServiceConfig(String),

    #[error(transparent)]
    Pull(#[from] AgentPullError),

    #[error(transparent)]
    Wfp(#[from] WfpError),
}

fn map_wfp_error(err: WfpError) -> AgentServiceError {
    match err {
        WfpError::SystemPrivilegeRequired { current_sid } => {
            AgentServiceError::SystemPrivilegeRequired { current_sid }
        }
        other => AgentServiceError::Wfp(other),
    }
}

/// Valida o manifesto/configuração do Serviço do Windows (`SCM`) garantindo:
/// - Conta `LocalSystem` ou `NT AUTHORITY\SYSTEM`;
/// - `expected_sid == "S-1-5-18"`;
/// - `start_type == "auto"`;
/// - Zero portas de entrada (`R-SEC-08`).
pub fn validate_windows_service_config(
    config: &WindowsServiceConfig,
) -> Result<(), AgentServiceError> {
    if config.service_name.trim().is_empty() {
        return Err(AgentServiceError::InvalidServiceConfig(
            "service_name não pode ser vazio".to_string(),
        ));
    }
    if config.binary_path.trim().is_empty() {
        return Err(AgentServiceError::InvalidServiceConfig(
            "binary_path não pode ser vazio".to_string(),
        ));
    }
    if !matches!(
        config.account_name.as_str(),
        "LocalSystem" | "NT AUTHORITY\\SYSTEM"
    ) {
        return Err(AgentServiceError::InvalidServiceAccount {
            account_name: config.account_name.clone(),
        });
    }
    if config.expected_sid != WINDOWS_SYSTEM_SID {
        return Err(AgentServiceError::InvalidExpectedSid {
            expected_sid: config.expected_sid.clone(),
        });
    }
    if config.start_type != "auto" {
        return Err(AgentServiceError::InvalidStartType {
            start_type: config.start_type.clone(),
        });
    }
    if config.inbound_ports != 0 {
        return Err(AgentServiceError::InboundPortsForbidden {
            inbound_ports: config.inbound_ports,
        });
    }
    if config.failure_reset_sec == 0 {
        return Err(AgentServiceError::InvalidServiceConfig(
            "failure_reset_sec deve ser maior que zero".to_string(),
        ));
    }
    Ok(())
}

/// Alias para validação de manifesto SCM do serviço Windows (`SP-20`).
pub fn validate_windows_service_manifest(
    config: &WindowsServiceConfig,
) -> Result<(), AgentServiceError> {
    validate_windows_service_config(config)
}

/// Alias para validação da configuração de serviço Windows (`SP-20`).
pub fn validate_service_config(config: &WindowsServiceConfig) -> Result<(), AgentServiceError> {
    validate_windows_service_config(config)
}

/// Gera a sequência auditada de comandos `sc.exe` para registrar o serviço Windows sob `LocalSystem` (`S-1-5-18`),
/// configurar recuperação automática (`R-RES-06`) e aplicar DACL restrita a `SY` e `BA`.
pub fn generate_windows_service_install_commands(
    config: &WindowsServiceConfig,
) -> Result<Vec<String>, AgentServiceError> {
    validate_windows_service_config(config)?;

    let create_cmd = format!(
        "sc.exe create {} binPath= \"{}\" obj= LocalSystem start= auto DisplayName= \"{}\"",
        config.service_name, config.binary_path, config.display_name
    );
    let failure_cmd = format!(
        "sc.exe failure {} reset= {} actions= restart/5000/restart/5000/restart/5000",
        config.service_name, config.failure_reset_sec
    );
    let sdset_cmd = format!(
        "sc.exe sdset {} D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)",
        config.service_name
    );

    Ok(vec![create_cmd, failure_cmd, sdset_cmd])
}

/// Gera o script consolidado de instalação do serviço Windows (`sc.exe`).
pub fn generate_windows_service_install_script(
    config: &WindowsServiceConfig,
) -> Result<String, AgentServiceError> {
    let cmds = generate_windows_service_install_commands(config)?;
    Ok(cmds.join("\n"))
}

/// Verifica se o motor WFP do agente está rodando sob privilégio `NT AUTHORITY\SYSTEM` (`S-1-5-18`).
pub fn verify_agent_system_privilege(
    wfp_engine: &WindowsSystemWfpEngine,
) -> Result<(), AgentServiceError> {
    wfp_engine.verify_system_privilege().map_err(map_wfp_error)
}

/// Relatório auditável do pré-voo de isolamento de rede antes da abertura de um perfil (`SP-20`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightProfileIsolationReport {
    pub profile_id: Uuid,
    pub process_sid: String,
    pub allowed_interface_index: u32,
    pub agent_service_sid: String,
    pub installed_rules: Vec<WfpInterfaceBindRule>,
    pub zero_inbound_ports_verified: bool,
}

/// Runtime de execução do serviço `agent` sob `NT AUTHORITY\SYSTEM` (`S-1-5-18`) (`SP-20`).
#[derive(Debug, Clone)]
pub struct AgentServiceRuntime {
    pub config: WindowsServiceConfig,
    pub pull_worker: AgentPullWorker,
    pub wfp_engine: WindowsSystemWfpEngine,
}

impl AgentServiceRuntime {
    /// Inicializa o runtime validando a configuração SCM (`LocalSystem` / `S-1-5-18`, `start=auto`)
    /// e a ausência de portas de escuta (`R-SEC-08`).
    pub fn new(
        config: WindowsServiceConfig,
        pull_worker: AgentPullWorker,
        wfp_engine: WindowsSystemWfpEngine,
    ) -> Result<Self, AgentServiceError> {
        validate_windows_service_config(&config)?;
        pull_worker.verify_zero_inbound_ports()?;
        Ok(Self {
            config,
            pull_worker,
            wfp_engine,
        })
    }

    /// Verifica se o processo atual do serviço detém privilégio `SYSTEM` (`S-1-5-18`).
    pub fn verify_agent_system_privilege(&self) -> Result<(), AgentServiceError> {
        verify_agent_system_privilege(&self.wfp_engine)
    }

    /// Executa o pré-voo obrigatório antes de abrir qualquer perfil:
    /// 1. Valida a configuração do serviço e `verify_zero_inbound_ports()` (`R-SEC-08`);
    /// 2. Verifica se o serviço roda sob `NT AUTHORITY\SYSTEM` (`S-1-5-18`);
    /// 3. Instala os filtros WFP de vinculação de interface por SID no `WindowsSystemWfpEngine`.
    ///
    /// Caso o processo não detenha `S-1-5-18`, aborta de forma **fail-closed** com
    /// `AgentServiceError::SystemPrivilegeRequired` sem jamais iniciar o navegador.
    pub fn preflight_open_profile_with_wfp(
        &self,
        profile_id: Uuid,
        process_sid: &str,
        allowed_interface_index: u32,
    ) -> Result<PreflightProfileIsolationReport, AgentServiceError> {
        validate_windows_service_config(&self.config)?;
        self.pull_worker.verify_zero_inbound_ports()?;
        self.verify_agent_system_privilege()?;

        let installed_rules = self
            .wfp_engine
            .install_interface_binding(profile_id, process_sid, allowed_interface_index)
            .map_err(map_wfp_error)?;

        Ok(PreflightProfileIsolationReport {
            profile_id,
            process_sid: process_sid.to_string(),
            allowed_interface_index,
            agent_service_sid: self.wfp_engine.current_sid(),
            installed_rules,
            zero_inbound_ports_verified: true,
        })
    }

    /// Alias de `preflight_open_profile_with_wfp` (`SP-20`).
    pub fn preflight_profile_network_isolation(
        &self,
        profile_id: Uuid,
        process_sid: &str,
        allowed_interface_index: u32,
    ) -> Result<PreflightProfileIsolationReport, AgentServiceError> {
        self.preflight_open_profile_with_wfp(profile_id, process_sid, allowed_interface_index)
    }

    /// Remove os filtros WFP de um perfil ao encerrar sua sessão.
    pub fn teardown_profile_wfp(&self, profile_id: Uuid) -> Result<usize, AgentServiceError> {
        self.wfp_engine
            .remove_profile_filters(profile_id)
            .map_err(map_wfp_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    use std::thread;
    use network::wfp::WfpAction;

    #[test]
    fn test_sp20_functional_agent_service_under_system_sid_installs_and_enforces_wfp() {
        let cfg = WindowsServiceConfig::default();
        validate_windows_service_config(&cfg).expect("configuração padrão LocalSystem válida");

        let cmds = generate_windows_service_install_commands(&cfg).unwrap();
        assert_eq!(cmds.len(), 3);
        assert!(cmds[0].contains("obj= LocalSystem"));
        assert!(cmds[0].contains("start= auto"));
        assert!(cmds[2].contains("sc.exe sdset AntidetectAgent"));

        let worker = AgentPullWorker::new_outbound_only("host-pc-01", "https://cp.internal.local");
        let wfp = WindowsSystemWfpEngine::with_sid_provider(Arc::new(|| {
            WINDOWS_SYSTEM_SID.to_string()
        }));
        let runtime = AgentServiceRuntime::new(cfg, worker, wfp.clone()).unwrap();

        let profile_id = Uuid::new_v4();
        let profile_sid = "S-1-5-21-3000-4000-5000-1001";
        let report = runtime
            .preflight_open_profile_with_wfp(profile_id, profile_sid, 21)
            .expect("sob S-1-5-18 o pré-voo WFP deve instalar filtros com sucesso");

        assert_eq!(report.agent_service_sid, WINDOWS_SYSTEM_SID);
        assert_eq!(report.installed_rules.len(), 2);
        assert!(report.zero_inbound_ports_verified);
        assert_eq!(wfp.active_filter_count().unwrap(), 2);

        // Tráfego na interface permitida (21) -> Permit; tráfego na interface física (1) -> Block
        assert_eq!(
            wfp.evaluate_connect(profile_sid, 21).unwrap(),
            WfpAction::Permit
        );
        assert_eq!(
            wfp.evaluate_connect(profile_sid, 1).unwrap(),
            WfpAction::Block
        );

        let removed = runtime.teardown_profile_wfp(profile_id).unwrap();
        assert_eq!(removed, 2);
        assert_eq!(wfp.active_filter_count().unwrap(), 0);
    }

    #[test]
    fn test_sp20_security_fail_closed_under_common_user_and_invalid_scm_manifest() {
        // 1. Execução por usuário comum (S-1-5-21-...) -> falha fechado com SystemPrivilegeRequired e zero filtros instalados
        let user_sid = "S-1-5-21-1111-2222-3333-1001";
        let cfg = WindowsServiceConfig::default();
        let worker = AgentPullWorker::new_outbound_only("host-pc-01", "https://cp.internal.local");
        let wfp = WindowsSystemWfpEngine::with_sid_provider(Arc::new(move || user_sid.to_string()));
        let runtime = AgentServiceRuntime::new(cfg.clone(), worker, wfp.clone()).unwrap();

        let err = runtime
            .preflight_open_profile_with_wfp(Uuid::new_v4(), "S-1-5-21-9000-1001", 21)
            .expect_err("execução fora de NT AUTHORITY\\SYSTEM deve recusar fail-closed");
        assert_eq!(
            err,
            AgentServiceError::SystemPrivilegeRequired {
                current_sid: user_sid.to_string()
            }
        );
        assert_eq!(
            wfp.active_filter_count().unwrap(),
            0,
            "zero filtros podem ser dados como instalados quando falta privilégio SYSTEM"
        );

        // 2. Manifesto SCM com conta de usuário comum (.\Operador) é rejeitado
        let mut bad_account_cfg = cfg.clone();
        bad_account_cfg.account_name = ".\\Operador".to_string();
        assert_eq!(
            validate_windows_service_config(&bad_account_cfg),
            Err(AgentServiceError::InvalidServiceAccount {
                account_name: ".\\Operador".to_string()
            })
        );

        // 3. Manifesto SCM com portas de entrada > 0 viola R-SEC-08
        let mut bad_ports_cfg = cfg;
        bad_ports_cfg.inbound_ports = 8080;
        assert_eq!(
            validate_windows_service_config(&bad_ports_cfg),
            Err(AgentServiceError::InboundPortsForbidden {
                inbound_ports: 8080
            })
        );
    }

    #[test]
    fn test_sp20_stress_15_concurrent_profiles_and_3000_wfp_evaluations_in_service() {
        let cfg = WindowsServiceConfig::default();
        let worker = AgentPullWorker::new_outbound_only("host-pc-01", "https://cp.internal.local");
        let wfp = WindowsSystemWfpEngine::with_sid_provider(Arc::new(|| {
            WINDOWS_SYSTEM_SID.to_string()
        }));
        let runtime = Arc::new(AgentServiceRuntime::new(cfg, worker, wfp.clone()).unwrap());

        let mut handles = Vec::with_capacity(15);
        for idx in 0..15u32 {
            let rt = Arc::clone(&runtime);
            handles.push(thread::spawn(move || {
                let profile_id = Uuid::new_v4();
                let sid = format!("S-1-5-21-4444-5555-{}", 1000 + idx);
                let allowed_if = 20 + (idx % 3);

                let rep = rt
                    .preflight_open_profile_with_wfp(profile_id, &sid, allowed_if)
                    .expect("pré-voo concorrente sob SYSTEM deve ter sucesso");
                assert_eq!(rep.installed_rules.len(), 2);

                // 200 avaliações por perfil = 3.000 avaliações concorrentes no total (100 permitidas + 100 bloqueadas)
                for step in 0..100u32 {
                    assert_eq!(
                        rt.wfp_engine.evaluate_connect(&sid, allowed_if).unwrap(),
                        WfpAction::Permit
                    );
                    let wrong_if = if step.is_multiple_of(2) { 1 } else { 99 };
                    assert_eq!(
                        rt.wfp_engine.evaluate_connect(&sid, wrong_if).unwrap(),
                        WfpAction::Block
                    );
                }

                // Aciona kill switch (u32::MAX) e verifica bloqueio total inclusive na interface anterior
                rt.wfp_engine
                    .install_interface_binding(profile_id, &sid, u32::MAX)
                    .unwrap();
                assert_eq!(
                    rt.wfp_engine.evaluate_connect(&sid, allowed_if).unwrap(),
                    WfpAction::Block
                );

                let removed = rt.teardown_profile_wfp(profile_id).unwrap();
                assert_eq!(removed, 2);
            }));
        }

        for h in handles {
            h.join()
                .expect("nenhuma das 15 threads concorrentes pode entrar em pânico");
        }
        assert_eq!(wfp.active_filter_count().unwrap(), 0);
    }

    #[test]
    fn test_sp20_chaos_runtime_system_token_revocation_triggers_immediate_fail_closed() {
        let has_system_token = Arc::new(AtomicBool::new(true));
        let token_flag = Arc::clone(&has_system_token);

        let wfp = WindowsSystemWfpEngine::with_sid_provider(Arc::new(move || {
            if token_flag.load(Ordering::SeqCst) {
                WINDOWS_SYSTEM_SID.to_string()
            } else {
                "S-1-5-21-7777-8888-9999-1002".to_string()
            }
        }));
        let cfg = WindowsServiceConfig::default();
        let worker = AgentPullWorker::new_outbound_only("host-pc-01", "https://cp.internal.local");
        let runtime = AgentServiceRuntime::new(cfg, worker, wfp.clone()).unwrap();

        // 1. Enquanto o token SYSTEM está íntegro, o perfil 1 abre normalmente
        let p1 = Uuid::new_v4();
        let sid1 = "S-1-5-21-7000-1001";
        assert!(runtime.preflight_open_profile_with_wfp(p1, sid1, 21).is_ok());
        assert_eq!(wfp.active_filter_count().unwrap(), 2);

        // 2. Caos: revogação/degradação inesperada do token SYSTEM em runtime
        has_system_token.store(false, Ordering::SeqCst);

        // 3. Qualquer nova abertura de perfil, avaliação ou remoção falha fechado imediatamente
        let p2 = Uuid::new_v4();
        let sid2 = "S-1-5-21-7000-1002";
        assert_eq!(
            runtime.preflight_open_profile_with_wfp(p2, sid2, 21),
            Err(AgentServiceError::SystemPrivilegeRequired {
                current_sid: "S-1-5-21-7777-8888-9999-1002".to_string()
            })
        );
        assert_eq!(
            wfp.evaluate_connect(sid1, 21),
            Err(WfpError::SystemPrivilegeRequired {
                current_sid: "S-1-5-21-7777-8888-9999-1002".to_string()
            })
        );
        assert_eq!(
            runtime.teardown_profile_wfp(p1),
            Err(AgentServiceError::SystemPrivilegeRequired {
                current_sid: "S-1-5-21-7777-8888-9999-1002".to_string()
            })
        );
        // Os filtros já instalados permanecem intactos (2 filtros do p1, zero filtros do p2)
        assert_eq!(wfp.active_filter_count().unwrap(), 2);
    }
}
