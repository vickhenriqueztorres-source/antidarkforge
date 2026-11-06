use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use thiserror::Error;
use uuid::Uuid;

use crate::auth::hmac_sha256;

/// Checkpoint imutável registrado na âncora externa (R-SEC-12).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnchorCheckpoint {
    pub event_id: i64,
    pub hash: String,
    pub hmac_tag: Vec<u8>,
    pub anchored_at: DateTime<Utc>,
}

/// Erros do subsistema de auditoria ancorada.
#[derive(Debug, Error)]
pub enum AuditError {
    #[error("falha ao registrar evento de auditoria no banco: {0}")]
    Database(String),

    #[error("falha ao acessar âncora externa de auditoria: {0}")]
    ExternalAnchor(String),
}

/// Interface para armazenamento externo de âncoras de auditoria (R-SEC-12).
pub trait ExternalAuditAnchor: Send + Sync {
    fn record_checkpoint(&self, checkpoint: AnchorCheckpoint) -> Result<(), AuditError>;
    fn list_checkpoints(&self) -> Result<Vec<AnchorCheckpoint>, AuditError>;
}

/// Implementação thread-safe de âncora externa isolada da tabela PostgreSQL `audit_events`.
#[derive(Clone, Default)]
pub struct MemoryAuditAnchor {
    checkpoints: Arc<Mutex<Vec<AnchorCheckpoint>>>,
}

impl MemoryAuditAnchor {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ExternalAuditAnchor for MemoryAuditAnchor {
    fn record_checkpoint(&self, checkpoint: AnchorCheckpoint) -> Result<(), AuditError> {
        let mut guard = self
            .checkpoints
            .lock()
            .map_err(|e| AuditError::ExternalAnchor(e.to_string()))?;
        guard.push(checkpoint);
        Ok(())
    }

    fn list_checkpoints(&self) -> Result<Vec<AnchorCheckpoint>, AuditError> {
        let guard = self
            .checkpoints
            .lock()
            .map_err(|e| AuditError::ExternalAnchor(e.to_string()))?;
        Ok(guard.clone())
    }
}

/// Resultado detalhado da verificação de auditoria interna + âncora externa (R-SEC-12).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditVerificationReport {
    pub valid: bool,
    pub internal_chain_valid: bool,
    pub external_anchor_valid: bool,
    pub anchored_count: usize,
    pub reason: Option<String>,
}

/// Calcula o HMAC-SHA256 de um checkpoint `(event_id, hash)`.
fn compute_checkpoint_hmac(anchor_secret: &[u8], event_id: i64, hash: &str) -> Vec<u8> {
    let mut msg = Vec::with_capacity(8 + hash.len());
    msg.extend_from_slice(&event_id.to_be_bytes());
    msg.extend_from_slice(hash.as_bytes());
    hmac_sha256(anchor_secret, &msg).to_vec()
}

/// Registra um evento em `audit_events` (R-SEC-11) e publica o checkpoint assinado na âncora externa (R-SEC-12).
pub async fn record_write_audit(
    pool: &PgPool,
    anchor: &dyn ExternalAuditAnchor,
    anchor_secret: &[u8],
    actor: &str,
    action: &str,
    profile_id: Option<Uuid>,
    detail: Value,
) -> Result<(i64, String), AuditError> {
    let (event_id, hash) =
        antidetect_core::db::append_audit_event(pool, actor, action, profile_id, &detail)
            .await
            .map_err(|e| AuditError::Database(e.to_string()))?;

    let hmac_tag = compute_checkpoint_hmac(anchor_secret, event_id, &hash);
    anchor.record_checkpoint(AnchorCheckpoint {
        event_id,
        hash: hash.clone(),
        hmac_tag,
        anchored_at: Utc::now(),
    })?;

    Ok((event_id, hash))
}

/// Verifica a integridade da cadeia interna no banco E compara contra a âncora externa (R-SEC-12).
pub async fn verify_audit_with_external_anchor(
    pool: &PgPool,
    anchor: &dyn ExternalAuditAnchor,
    anchor_secret: &[u8],
) -> Result<AuditVerificationReport, AuditError> {
    let internal_chain_valid = antidetect_core::db::verify_audit_chain(pool).await.is_ok();

    let checkpoints = anchor.list_checkpoints()?;
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT id, hash FROM audit_events ORDER BY id ASC",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| AuditError::Database(e.to_string()))?;

    let db_map: HashMap<i64, String> = rows.into_iter().collect();

    for cp in &checkpoints {
        let expected_hmac = compute_checkpoint_hmac(anchor_secret, cp.event_id, &cp.hash);
        if expected_hmac != cp.hmac_tag {
            return Ok(AuditVerificationReport {
                valid: false,
                internal_chain_valid,
                external_anchor_valid: false,
                anchored_count: checkpoints.len(),
                reason: Some(format!(
                    "assinatura HMAC inválida na âncora externa para id={}",
                    cp.event_id
                )),
            });
        }

        match db_map.get(&cp.event_id) {
            None => {
                return Ok(AuditVerificationReport {
                    valid: false,
                    internal_chain_valid,
                    external_anchor_valid: false,
                    anchored_count: checkpoints.len(),
                    reason: Some(format!(
                        "evento ancorado id={} foi removido de audit_events (R-SEC-12)",
                        cp.event_id
                    )),
                });
            }
            Some(db_hash) if db_hash != &cp.hash => {
                return Ok(AuditVerificationReport {
                    valid: false,
                    internal_chain_valid,
                    external_anchor_valid: false,
                    anchored_count: checkpoints.len(),
                    reason: Some(format!(
                        "hash de id={} no banco diverge da âncora externa (R-SEC-12)",
                        cp.event_id
                    )),
                });
            }
            Some(_) => {}
        }
    }

    if !internal_chain_valid {
        return Ok(AuditVerificationReport {
            valid: false,
            internal_chain_valid: false,
            external_anchor_valid: true,
            anchored_count: checkpoints.len(),
            reason: Some("cadeia interna de hashes inválida em audit_events (R-SEC-04)".to_string()),
        });
    }

    Ok(AuditVerificationReport {
        valid: true,
        internal_chain_valid: true,
        external_anchor_valid: true,
        anchored_count: checkpoints.len(),
        reason: None,
    })
}
