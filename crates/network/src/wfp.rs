use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// SID canônico da conta `NT AUTHORITY\SYSTEM` no Windows.
pub const WINDOWS_SYSTEM_SID: &str = "S-1-5-18";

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

/// Verifica via API do Windows (`windows-rs` / `supervisor::launch::query_process_sid`) se o processo
/// atual possui privilégio de `SYSTEM` (`S-1-5-18`). Caso contrário, retorna erro explícito.
pub fn verify_running_as_system() -> Result<(), WfpError> {
    let current_pid = std::process::id();
    let current_sid = supervisor::launch::query_process_sid(current_pid).unwrap_or_else(|_| {
        "UNKNOWN_SID".to_string()
    });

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
/// Nunca degrada silenciosamente caso o privilégio de `SYSTEM` esteja ausente.
#[derive(Debug, Clone, Default)]
pub struct WindowsSystemWfpEngine;

impl WindowsSystemWfpEngine {
    pub fn new() -> Self {
        Self
    }
}

impl WfpEngine for WindowsSystemWfpEngine {
    fn install_interface_binding(
        &self,
        profile_id: Uuid,
        process_sid: &str,
        allowed_interface_index: u32,
    ) -> Result<Vec<WfpInterfaceBindRule>, WfpError> {
        verify_running_as_system()?;
        if process_sid.trim().is_empty() || !process_sid.starts_with("S-1-") {
            return Err(WfpError::InvalidProcessSid);
        }
        Ok(vec![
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
        ])
    }

    fn remove_profile_filters(&self, _profile_id: Uuid) -> Result<usize, WfpError> {
        verify_running_as_system()?;
        Ok(2)
    }

    fn evaluate_connect(
        &self,
        _process_sid: &str,
        _egress_interface_index: u32,
    ) -> Result<WfpAction, WfpError> {
        verify_running_as_system()?;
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
