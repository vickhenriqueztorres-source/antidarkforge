//! Cruzamento ETW × tabela `runs` por `process_sid` + `run_id`, detecção de bypass com quarentena (`R-RN-20`, `R-RN-21`, `R-RN-35`)
//! e observador de `cross_channel` em navegações ao YouTube Studio (`SP-09-R2` / `ALT-002`, `R-ACC-01`, `R-ACC-02`).

use std::collections::HashMap;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::etw::EtwNetworkEvent;

/// Severidade de um alerta de auditoria de rede (§6.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertSeverity {
    Low,
    Medium,
    High,
    Critical,
}

/// Estado resultante do perfil após avaliação de bypass (`R-RN-35`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileContainmentStatus {
    Normal,
    Quarantined,
    Cooling,
}

/// Vínculo ativo de execução registrado na tabela `runs` indexado exclusivamente por `process_sid` (§6.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveRunBinding {
    pub run_id: Uuid,
    pub profile_id: Uuid,
    pub process_sid: String,
    pub pid: u32,
    pub channel_id: Option<String>,
}

/// Resultado da atribuição de uma conexão de saída a um `run_id` (`R-RN-20`, `R-RN-21`, `R-RN-35`).
/// Redige `resolved_domain` em `Debug` para preservar `R-SEC-16`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributedNetworkRecord {
    pub event_id: Uuid,
    pub observed_at: DateTime<Utc>,
    pub run_id: Option<Uuid>,
    pub profile_id: Option<Uuid>,
    pub pid: u32,
    pub resolved_domain: String,
    pub is_bypass: bool,
    pub alert_severity: Option<AlertSeverity>,
    pub profile_status_transition: ProfileContainmentStatus,
}

impl fmt::Debug for AttributedNetworkRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttributedNetworkRecord")
            .field("event_id", &self.event_id)
            .field("observed_at", &self.observed_at)
            .field("run_id", &self.run_id)
            .field("profile_id", &self.profile_id)
            .field("pid", &self.pid)
            .field("resolved_domain", &"[REDACTED_R_SEC_16]")
            .field("is_bypass", &self.is_bypass)
            .field("alert_severity", &self.alert_severity)
            .field("profile_status_transition", &self.profile_status_transition)
            .finish()
    }
}

/// Incidente `cross_channel` detectado quando um perfil acessa o YouTube Studio de outro canal (`R-ACC-02`, `R-LIF-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossChannelIncident {
    pub profile_id: Uuid,
    pub assigned_channel_id: String,
    pub observed_studio_channel_id: String,
    pub trigger: String,
    pub target_phase: String,
    pub severity: AlertSeverity,
}

/// Motor de detecção de bypass cruzando eventos ETW com a tabela `runs` exclusivamente por `process_sid` + `run_id` (§6.12).
#[derive(Default)]
pub struct BypassDetector {
    /// Mapa `process_sid -> ActiveRunBinding` para os `runs` ativos.
    active_runs_by_sid: HashMap<String, ActiveRunBinding>,
    /// Mapa `process_sid -> profile_id` conhecido no host para colocar o perfil em quarentena mesmo quando o processo abriu fora de um `run` (`R-RN-35`).
    known_profile_sids: HashMap<String, Uuid>,
    /// Status de contenção por `profile_id`.
    profile_status: HashMap<Uuid, ProfileContainmentStatus>,
}

impl BypassDetector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registra o SID de um perfil conhecido no host.
    pub fn register_profile_sid(&mut self, profile_id: Uuid, process_sid: impl Into<String>) {
        let sid = process_sid.into();
        self.known_profile_sids.insert(sid, profile_id);
        self.profile_status
            .entry(profile_id)
            .or_insert(ProfileContainmentStatus::Normal);
    }

    /// Registra um `run` ativo para cruzamento com a sessão ETW (`R-RN-20`).
    pub fn register_active_run(&mut self, binding: ActiveRunBinding) {
        self.known_profile_sids
            .insert(binding.process_sid.clone(), binding.profile_id);
        self.profile_status
            .entry(binding.profile_id)
            .or_insert(ProfileContainmentStatus::Normal);
        self.active_runs_by_sid
            .insert(binding.process_sid.clone(), binding);
    }

    /// Remove um `run` encerrado.
    pub fn unregister_run_by_sid(&mut self, process_sid: &str) {
        self.active_runs_by_sid.remove(process_sid);
    }

    /// Retorna o estado atual de contenção de um perfil.
    pub fn profile_containment_status(&self, profile_id: Uuid) -> ProfileContainmentStatus {
        self.profile_status
            .get(&profile_id)
            .copied()
            .unwrap_or(ProfileContainmentStatus::Normal)
    }

    /// Avalia um evento ETW atribuindo-o por `process_sid` + `run_id` (`R-RN-20`).
    /// Se não houver `run_id` ativo para o `process_sid`, marca `run_id = None` (bypass por definição — `R-SEC-03`),
    /// abre alerta de severidade alta (`R-RN-21`) e coloca o perfil correspondente em quarentena (`R-RN-35`).
    pub fn evaluate_etw_event(&mut self, ev: &EtwNetworkEvent) -> AttributedNetworkRecord {
        if let Some(active) = self.active_runs_by_sid.get(&ev.process_sid) {
            AttributedNetworkRecord {
                event_id: ev.event_id,
                observed_at: ev.observed_at,
                run_id: Some(active.run_id),
                profile_id: Some(active.profile_id),
                pid: ev.pid,
                resolved_domain: ev.resolved_domain.clone(),
                is_bypass: false,
                alert_severity: None,
                profile_status_transition: self.profile_containment_status(active.profile_id),
            }
        } else {
            let profile_id = self.known_profile_sids.get(&ev.process_sid).copied();
            if let Some(pid_uuid) = profile_id {
                self.profile_status
                    .insert(pid_uuid, ProfileContainmentStatus::Quarantined);
            }
            AttributedNetworkRecord {
                event_id: ev.event_id,
                observed_at: ev.observed_at,
                run_id: None,
                profile_id,
                pid: ev.pid,
                resolved_domain: ev.resolved_domain.clone(),
                is_bypass: true,
                alert_severity: Some(AlertSeverity::High),
                profile_status_transition: ProfileContainmentStatus::Quarantined,
            }
        }
    }

    /// Observador `SP-09-R2` (`ALT-002`, `R-ACC-02`): verifica se uma navegação ao YouTube Studio
    /// acessa um `channel_id` (`UC...`) diferente do `channel_id` exclusivo vinculado ao perfil.
    /// Caso afirmativo, emite incidente `cross_channel` e move o perfil para `Cooling` (`resfriando`, `R-LIF-04`).
    pub fn observe_studio_navigation(
        &mut self,
        profile_id: Uuid,
        assigned_channel_id: &str,
        navigation_url_or_path: &str,
    ) -> Option<CrossChannelIncident> {
        let observed_uc = extract_studio_channel_id(navigation_url_or_path)?;
        if observed_uc != assigned_channel_id {
            self.profile_status
                .insert(profile_id, ProfileContainmentStatus::Cooling);
            Some(CrossChannelIncident {
                profile_id,
                assigned_channel_id: assigned_channel_id.to_string(),
                observed_studio_channel_id: observed_uc,
                trigger: "cross_channel".to_string(),
                target_phase: "resfriando".to_string(),
                severity: AlertSeverity::Critical,
            })
        } else {
            None
        }
    }
}

/// Extrai o identificador de canal `UC...` de uma URL do YouTube Studio (ex.: `https://studio.youtube.com/channel/UC_OTHER/videos`).
pub fn extract_studio_channel_id(url: &str) -> Option<String> {
    let lower = url.to_ascii_lowercase();
    if !lower.contains("studio.youtube.com") {
        return None;
    }
    let marker = "/channel/";
    let idx = lower.find(marker)?;
    let after = &url[idx + marker.len()..];
    let token = after
        .split(['/', '?', '#', '&'])
        .next()
        .unwrap_or("")
        .trim();
    if token.starts_with("UC") && token.len() >= 4 {
        Some(token.to_string())
    } else {
        None
    }
}
