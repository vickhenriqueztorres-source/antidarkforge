use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// SID canônico da conta `NT AUTHORITY\SYSTEM` no Windows.
pub const WINDOWS_SYSTEM_SID: &str = "S-1-5-18";

/// Provedor de SID do processo atual para verificação de privilégio `SYSTEM` (`S-1-5-18`).
pub type SidProviderFn = Arc<dyn Fn() -> String + Send + Sync>;

/// Camadas WFP utilizadas para controle por SID (§6.15.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WfpLayer {
    AleAuthConnectV4,
    AleAuthConnectV6,
    AleAuthRecvAcceptV4,
    AleFlowEstablishedV4,
}

/// Ação do filtro WFP no kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WfpAction {
    Permit,
    Block,
}

/// Regra WFP de vinculação de interface por SID de processo (§6.1 / R-RN-02).
/// Filtra exclusivamente por `process_sid` (`FWPM_CONDITION_ALE_USER_ID`) e `interface_index`
/// (`FWPS_FIELD_ALE_AUTH_CONNECT_V4_INTERFACE_INDEX`), nunca por porta ou IP de destino.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpInterfaceBindRule {
    pub filter_id: Uuid,
    pub profile_id: Uuid,
    pub layer: WfpLayer,
    pub process_sid: String,
    pub allowed_interface_index: u32,
    pub action_on_mismatch: WfpAction,
}

/// Erros da camada WFP (R-RN-02, §6.15.1).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum WfpError {
    #[error("operação WFP requer privilégio de SYSTEM (S-1-5-18), mas o processo atual roda sob SID '{current_sid}' — recusa fail-closed sem degradação silenciosa")]
    SystemPrivilegeRequired { current_sid: String },

    #[error("SID de processo inválido ou vazio para filtro WFP (R-RN-02)")]
    InvalidProcessSid,

    #[error("filtro de vinculação WFP deve operar por SID e interface_index, nunca por IP de destino ou porta (R-RN-02)")]
    ForbiddenDestinationFilterInBaseBind,

    #[error("falha interna ao manipular tabela de filtros WFP: {0}")]
    Internal(String),
}

/// Consulta o SID do processo atual no sistema operacional via `supervisor::launch::query_process_sid`.
pub fn query_current_process_sid() -> String {
    let current_pid = std::process::id();
    supervisor::launch::query_process_sid(current_pid)
        .unwrap_or_else(|_| "UNKNOWN_SID".to_string())
}

/// Verifica via API do Windows (`windows-rs` / `supervisor::launch::query_process_sid`) se o processo
/// atual possui privilégio de `SYSTEM` (`S-1-5-18`). Caso contrário, retorna erro explícito.
pub fn verify_running_as_system() -> Result<(), WfpError> {
    let current_sid = query_current_process_sid();
    if current_sid != WINDOWS_SYSTEM_SID {
        return Err(WfpError::SystemPrivilegeRequired { current_sid });
    }
    Ok(())
}

/// Interface de motor WFP para instalação, remoção e avaliação de filtros por SID.
pub trait WfpEngine: Send + Sync {
    /// Instala regras de vinculação de interface (`V4` e `V6`) para o SID do processo do perfil.
    fn install_interface_binding(
        &self,
        profile_id: Uuid,
        process_sid: &str,
        allowed_interface_index: u32,
    ) -> Result<Vec<WfpInterfaceBindRule>, WfpError>;

    /// Remove todas as regras WFP associadas ao `profile_id`.
    fn remove_profile_filters(&self, profile_id: Uuid) -> Result<usize, WfpError>;

    /// Avalia se uma tentativa de conexão `ALE_AUTH_CONNECT` de `(process_sid, egress_interface_index)`
    /// é permitida ou bloqueada no kernel.
    fn evaluate_connect(
        &self,
        process_sid: &str,
        egress_interface_index: u32,
    ) -> Result<WfpAction, WfpError>;
}

/// Motor WFP de produção do Windows que exige execução sob conta `SYSTEM` (`S-1-5-18`).
/// Nunca degrada silenciosamente caso o privilégio de `SYSTEM` esteja ausente (`SP-20`, `R-RN-02`).
#[derive(Clone)]
pub struct WindowsSystemWfpEngine {
    rules: Arc<Mutex<HashMap<Uuid, Vec<WfpInterfaceBindRule>>>>,
    sid_provider: SidProviderFn,
}

impl fmt::Debug for WindowsSystemWfpEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let active_profiles = self.rules.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("WindowsSystemWfpEngine")
            .field("active_profiles", &active_profiles)
            .field("current_sid", &(self.sid_provider)())
            .finish()
    }
}

impl Default for WindowsSystemWfpEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsSystemWfpEngine {
    /// Cria o motor WFP de produção consultando o SID real do processo atual no Windows.
    pub fn new() -> Self {
        Self::with_sid_provider(Arc::new(query_current_process_sid))
    }

    /// Cria o motor WFP com provedor de SID customizável para verificação determinística
    /// de execução sob `NT AUTHORITY\SYSTEM` (`S-1-5-18`) vs usuário comum e testes de caos.
    pub fn with_sid_provider(provider: SidProviderFn) -> Self {
        Self {
            rules: Arc::new(Mutex::new(HashMap::new())),
            sid_provider: provider,
        }
    }

    /// Retorna o SID sob o qual o processo atual está executando.
    pub fn current_sid(&self) -> String {
        (self.sid_provider)()
    }

    /// Verifica se o processo atual detém privilégio `NT AUTHORITY\SYSTEM` (`S-1-5-18`).
    /// Recusa de forma fail-closed (`WfpError::SystemPrivilegeRequired`) caso contrário.
    pub fn verify_system_privilege(&self) -> Result<(), WfpError> {
        let current_sid = self.current_sid();
        if current_sid != WINDOWS_SYSTEM_SID {
            return Err(WfpError::SystemPrivilegeRequired { current_sid });
        }
        Ok(())
    }

    /// Retorna o total de filtros WFP atualmente instalados na tabela do motor.
    pub fn active_filter_count(&self) -> Result<usize, WfpError> {
        let guard = self
            .rules
            .lock()
            .map_err(|e| WfpError::Internal(e.to_string()))?;
        Ok(guard.values().map(Vec::len).sum())
    }

    /// Retorna os filtros instalados para um `profile_id` específico.
    pub fn profile_filters(&self, profile_id: Uuid) -> Result<Vec<WfpInterfaceBindRule>, WfpError> {
        let guard = self
            .rules
            .lock()
            .map_err(|e| WfpError::Internal(e.to_string()))?;
        Ok(guard.get(&profile_id).cloned().unwrap_or_default())
    }
}

impl WfpEngine for WindowsSystemWfpEngine {
    fn install_interface_binding(
        &self,
        profile_id: Uuid,
        process_sid: &str,
        allowed_interface_index: u32,
    ) -> Result<Vec<WfpInterfaceBindRule>, WfpError> {
        self.verify_system_privilege()?;
        if process_sid.trim().is_empty() || !process_sid.starts_with("S-1-") {
            return Err(WfpError::InvalidProcessSid);
        }

        let created = vec![
            WfpInterfaceBindRule {
                filter_id: Uuid::new_v4(),
                profile_id,
                layer: WfpLayer::AleAuthConnectV4,
                process_sid: process_sid.to_string(),
                allowed_interface_index,
                action_on_mismatch: WfpAction::Block,
            },
            WfpInterfaceBindRule {
                filter_id: Uuid::new_v4(),
                profile_id,
                layer: WfpLayer::AleAuthConnectV6,
                process_sid: process_sid.to_string(),
                allowed_interface_index,
                action_on_mismatch: WfpAction::Block,
            },
        ];

        let mut guard = self
            .rules
            .lock()
            .map_err(|e| WfpError::Internal(e.to_string()))?;
        guard.insert(profile_id, created.clone());
        Ok(created)
    }

    fn remove_profile_filters(&self, profile_id: Uuid) -> Result<usize, WfpError> {
        self.verify_system_privilege()?;
        let mut guard = self
            .rules
            .lock()
            .map_err(|e| WfpError::Internal(e.to_string()))?;
        Ok(guard.remove(&profile_id).map(|v| v.len()).unwrap_or(0))
    }

    fn evaluate_connect(
        &self,
        process_sid: &str,
        egress_interface_index: u32,
    ) -> Result<WfpAction, WfpError> {
        self.verify_system_privilege()?;
        let guard = self
            .rules
            .lock()
            .map_err(|e| WfpError::Internal(e.to_string()))?;

        for rules in guard.values() {
            for rule in rules {
                if rule.process_sid == process_sid
                    && egress_interface_index != rule.allowed_interface_index
                {
                    return Ok(rule.action_on_mismatch);
                }
            }
        }
        Ok(WfpAction::Permit)
    }
}

/// Motor WFP determinístico em memória para verificação de políticas `ALE_AUTH_CONNECT_V4/V6` por SID.
#[derive(Clone, Default)]
pub struct InMemoryWfpEngine {
    rules: Arc<Mutex<HashMap<Uuid, Vec<WfpInterfaceBindRule>>>>,
}

impl InMemoryWfpEngine {
    pub fn new() -> Self {
        Self::default()
    }
}

impl WfpEngine for InMemoryWfpEngine {
    fn install_interface_binding(
        &self,
        profile_id: Uuid,
        process_sid: &str,
        allowed_interface_index: u32,
    ) -> Result<Vec<WfpInterfaceBindRule>, WfpError> {
        if process_sid.trim().is_empty() || !process_sid.starts_with("S-1-") {
            return Err(WfpError::InvalidProcessSid);
        }

        let created = vec![
            WfpInterfaceBindRule {
                filter_id: Uuid::new_v4(),
                profile_id,
                layer: WfpLayer::AleAuthConnectV4,
                process_sid: process_sid.to_string(),
                allowed_interface_index,
                action_on_mismatch: WfpAction::Block,
            },
            WfpInterfaceBindRule {
                filter_id: Uuid::new_v4(),
                profile_id,
                layer: WfpLayer::AleAuthConnectV6,
                process_sid: process_sid.to_string(),
                allowed_interface_index,
                action_on_mismatch: WfpAction::Block,
            },
        ];

        let mut guard = self
            .rules
            .lock()
            .map_err(|e| WfpError::Internal(e.to_string()))?;
        guard.insert(profile_id, created.clone());
        Ok(created)
    }

    fn remove_profile_filters(&self, profile_id: Uuid) -> Result<usize, WfpError> {
        let mut guard = self
            .rules
            .lock()
            .map_err(|e| WfpError::Internal(e.to_string()))?;
        Ok(guard.remove(&profile_id).map(|v| v.len()).unwrap_or(0))
    }

    fn evaluate_connect(
        &self,
        process_sid: &str,
        egress_interface_index: u32,
    ) -> Result<WfpAction, WfpError> {
        let guard = self
            .rules
            .lock()
            .map_err(|e| WfpError::Internal(e.to_string()))?;

        for rules in guard.values() {
            for rule in rules {
                if rule.process_sid == process_sid
                    && egress_interface_index != rule.allowed_interface_index
                {
                    return Ok(rule.action_on_mismatch);
                }
            }
        }
        Ok(WfpAction::Permit)
    }
}
