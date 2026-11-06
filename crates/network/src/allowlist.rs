//! Allowlist de destinos por cohort com modos `observe` e `enforce` (§6.7 / R-RN-16..19, D-05).

use std::collections::HashSet;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Modo de operação da allowlist de destinos (R-RN-16..19, D-05).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AllowlistMode {
    /// Registra destinos sem bloquear (padrão inicial obrigatório — D-05, R-RN-19).
    Observe,
    /// Bloqueia e registra qualquer destino fora da lista; exige `approved_by` (R-RN-18, R-RN-19).
    Enforce,
    /// Desligada apenas em ambiente de laboratório com aviso explícito (R-RN-19).
    LabDisabledWithWarning,
}

/// Decisão registrada para uma tentativa de conexão avaliada pela allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AllowlistDecision {
    Allowed,
    Observed,
    Blocked,
}

/// Registro auditável de avaliação de destino pela allowlist (R-RN-18).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowlistEvaluationRecord {
    pub cohort_id: Uuid,
    pub profile_id: Uuid,
    pub domain: String,
    pub remote_ip: IpAddr,
    pub evaluated_at: DateTime<Utc>,
    pub decision: AllowlistDecision,
    pub allowed_to_proceed: bool,
    pub lab_warning: Option<String>,
}

/// Erros da política de allowlist (§6.7).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AllowlistError {
    #[error("R-RN-19 / R-SEC-02: ativar allowlist em modo 'enforce' exige 'approved_by' não vazio")]
    EnforceRequiresApproval,

    #[error("R-RN-19: desligar allowlist só é permitido em modo de laboratório com aviso explícito")]
    LabWarningRequired,
}

/// Motor de allowlist de destino derivado do cohort (R-RN-16..19).
#[derive(Debug, Clone)]
pub struct CohortDestinationAllowlist {
    pub cohort_id: Uuid,
    pub mode: AllowlistMode,
    pub approved_by: Option<String>,
    pub approved_at: Option<DateTime<Utc>>,
    allowed_domains: HashSet<String>,
    audit_log: Vec<AllowlistEvaluationRecord>,
}

impl CohortDestinationAllowlist {
    /// Cria uma allowlist para o cohort começando obrigatoriamente em modo `observe` (D-05, R-RN-19).
    pub fn new_observe(cohort_id: Uuid, initial_domains: impl IntoIterator<Item = String>) -> Self {
        let allowed_domains = initial_domains
            .into_iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        Self {
            cohort_id,
            mode: AllowlistMode::Observe,
            approved_by: None,
            approved_at: None,
            allowed_domains,
            audit_log: Vec::new(),
        }
    }

    /// Promove a allowlist de `observe` para `enforce`, exigindo `approved_by` não nulo (R-RN-19, R-SEC-02).
    pub fn promote_to_enforce(&mut self, approved_by: &str) -> Result<(), AllowlistError> {
        let trimmed = approved_by.trim();
        if trimmed.is_empty() {
            return Err(AllowlistError::EnforceRequiresApproval);
        }
        self.mode = AllowlistMode::Enforce;
        self.approved_by = Some(trimmed.to_string());
        self.approved_at = Some(Utc::now());
        Ok(())
    }

    /// Verifica se um domínio corresponde a uma entrada da allowlist (exata ou subdomínio).
    pub fn is_domain_matched(&self, domain: &str) -> bool {
        let norm = domain.trim().to_ascii_lowercase();
        if self.allowed_domains.contains(&norm) {
            return true;
        }
        for entry in &self.allowed_domains {
            let suffix = format!(".{entry}");
            if norm.ends_with(&suffix) {
                return true;
            }
        }
        false
    }

    /// Avalia uma tentativa de saída para `(domain, remote_ip)` e grava o registro (R-RN-16..18).
    pub fn evaluate_destination(
        &mut self,
        profile_id: Uuid,
        domain: &str,
        remote_ip: IpAddr,
    ) -> AllowlistEvaluationRecord {
        let matched = self.is_domain_matched(domain);
        let (decision, allowed_to_proceed, lab_warning) = match self.mode {
            AllowlistMode::Observe => {
                if matched {
                    (AllowlistDecision::Allowed, true, None)
                } else {
                    // Em observe, registra tentativa fora da lista sem bloquear (R-RN-16..18, D-05)
                    self.allowed_domains.insert(domain.trim().to_ascii_lowercase());
                    (AllowlistDecision::Observed, true, None)
                }
            }
            AllowlistMode::Enforce => {
                if matched {
                    (AllowlistDecision::Allowed, true, None)
                } else {
                    // Em enforce, bloqueia e registra com domínio, IP e horário (R-RN-18)
                    (AllowlistDecision::Blocked, false, None)
                }
            }
            AllowlistMode::LabDisabledWithWarning => (
                AllowlistDecision::Observed,
                true,
                Some("AVISO EXPLÍCITO (R-RN-19): allowlist desligada apenas para laboratório".to_string()),
            ),
        };

        let record = AllowlistEvaluationRecord {
            cohort_id: self.cohort_id,
            profile_id,
            domain: domain.to_string(),
            remote_ip,
            evaluated_at: Utc::now(),
            decision,
            allowed_to_proceed,
            lab_warning,
        };
        self.audit_log.push(record.clone());
        record
    }

    pub fn recorded_events(&self) -> &[AllowlistEvaluationRecord] {
        &self.audit_log
    }
}
