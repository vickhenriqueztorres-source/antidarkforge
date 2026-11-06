//! Backup completo cifrado com chave de backup separada da chave de dados e manifesto SHA-256 (R-SEC-14, R-RES-08).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::{EnvelopeVault, VaultError};

/// Erros do subsistema de backup cifrado (`R-SEC-14`, `R-RES-08`).
#[derive(Debug, Error)]
pub enum BackupError {
    #[error("R-SEC-14: chave de backup inválida ou zerada")]
    InvalidBackupKey,

    #[error("R-SEC-14: a chave de backup deve ser estritamente distinta da chave de dados (KEK)")]
    BackupKeyMatchesDataKey,

    #[error("R-SEC-14: falha de decifração ou autenticação do backup: {0}")]
    DecryptionFailed(#[from] VaultError),

    #[error("backup corrompido ou formato inválido: {0}")]
    MalformedArchive(String),

    #[error("R-RES-08: falha de checksum na restauração do item '{entry}': esperado {expected}, obtido {actual}")]
    ChecksumMismatch {
        entry: String,
        expected: String,
        actual: String,
    },
}

/// Entrada individual do manifesto do backup completo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifestEntry {
    pub key: String,
    pub size_bytes: u64,
    pub sha256_hex: String,
}

/// Manifesto completo do backup (`R-RES-08`). Não há backup incremental.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FullBackupManifest {
    pub backup_id: Uuid,
    pub entries: Vec<BackupManifestEntry>,
    pub manifest_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PlaintextBackupArchive {
    pub manifest: FullBackupManifest,
    pub items: BTreeMap<String, Vec<u8>>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn compute_manifest_sha256(entries: &[BackupManifestEntry]) -> String {
    let mut hasher = Sha256::new();
    for e in entries {
        hasher.update(e.key.as_bytes());
        hasher.update(b":");
        hasher.update(e.size_bytes.to_le_bytes());
        hasher.update(b":");
        hasher.update(e.sha256_hex.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

/// Gerenciador de backup completo cifrado com chave de backup dedicada (`R-SEC-14`).
pub struct EncryptedBackupManager {
    backup_vault: EnvelopeVault,
}

impl EncryptedBackupManager {
    /// Inicializa o gerenciador exigindo que `backup_kek` seja não-nula e diferente de `data_kek` (`R-SEC-14`).
    pub fn new(backup_kek: [u8; 32], data_kek: [u8; 32]) -> Result<Self, BackupError> {
        if backup_kek == [0u8; 32] {
            return Err(BackupError::InvalidBackupKey);
        }
        if backup_kek == data_kek {
            return Err(BackupError::BackupKeyMatchesDataKey);
        }
        let backup_vault = EnvelopeVault::new(backup_kek)?;
        Ok(Self { backup_vault })
    }

    /// Cria um backup completo cifrado e autenticado com manifesto SHA-256 (`R-SEC-14`, `R-RES-08`).
    pub fn create_full_backup(
        &self,
        items: BTreeMap<String, Vec<u8>>,
    ) -> Result<Vec<u8>, BackupError> {
        let mut entries = Vec::with_capacity(items.len());
        for (k, v) in &items {
            entries.push(BackupManifestEntry {
                key: k.clone(),
                size_bytes: v.len() as u64,
                sha256_hex: sha256_hex(v),
            });
        }
        let manifest_sha256 = compute_manifest_sha256(&entries);
        let archive = PlaintextBackupArchive {
            manifest: FullBackupManifest {
                backup_id: Uuid::new_v4(),
                entries,
                manifest_sha256,
            },
            items,
        };
        let serialized = serde_json::to_vec(&archive)
            .map_err(|e| BackupError::MalformedArchive(e.to_string()))?;
        let sealed = self
            .backup_vault
            .seal_bytes(&serialized, b"antidetect-full-backup-v1")?;
        Ok(sealed)
    }

    /// Restaura um backup completo cifrado, verificando o MAC criptográfico e o checksum SHA-256 de cada entrada (`R-RES-08`).
    pub fn restore_full_backup(
        &self,
        encrypted_archive: &[u8],
    ) -> Result<(FullBackupManifest, BTreeMap<String, Vec<u8>>), BackupError> {
        let plaintext = self
            .backup_vault
            .unseal_bytes(encrypted_archive, b"antidetect-full-backup-v1")?;
        let archive: PlaintextBackupArchive = serde_json::from_slice(&plaintext)
            .map_err(|e| BackupError::MalformedArchive(e.to_string()))?;

        let expected_manifest_sha256 = compute_manifest_sha256(&archive.manifest.entries);
        if expected_manifest_sha256 != archive.manifest.manifest_sha256 {
            return Err(BackupError::ChecksumMismatch {
                entry: "MANIFEST".to_string(),
                expected: archive.manifest.manifest_sha256,
                actual: expected_manifest_sha256,
            });
        }

        for entry in &archive.manifest.entries {
            let payload = archive.items.get(&entry.key).ok_or_else(|| {
                BackupError::MalformedArchive(format!("item '{}' ausente no arquivo", entry.key))
            })?;
            let actual_sha = sha256_hex(payload);
            if actual_sha != entry.sha256_hex || payload.len() as u64 != entry.size_bytes {
                return Err(BackupError::ChecksumMismatch {
                    entry: entry.key.clone(),
                    expected: entry.sha256_hex.clone(),
                    actual: actual_sha,
                });
            }
        }

        Ok((archive.manifest, archive.items))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_r_sec_14_and_r_res_08_backup_requires_separate_key_and_verifies_checksum() {
        let data_kek = [0x11u8; 32];
        let backup_kek = [0x22u8; 32];
        let wrong_kek = [0x33u8; 32];

        // R-SEC-14: Chave de backup igual à de dados é rejeitada
        assert!(matches!(
            EncryptedBackupManager::new(data_kek, data_kek),
            Err(BackupError::BackupKeyMatchesDataKey)
        ));

        let mgr = EncryptedBackupManager::new(backup_kek, data_kek).unwrap();
        let mut items = BTreeMap::new();
        items.insert(
            "profiles/p1/Preferences".to_string(),
            b"{\"account\":\"yt_channel_01\"}".to_vec(),
        );
        items.insert(
            "vault/seeds_dump.bin".to_string(),
            b"SEALED_SEED_MATERIAL_BYTES".to_vec(),
        );

        let encrypted = mgr.create_full_backup(items.clone()).unwrap();
        let encrypted_str = String::from_utf8_lossy(&encrypted);
        assert!(
            !encrypted_str.contains("yt_channel_01"),
            "R-SEC-14: backup deve ser ilegível em texto claro"
        );

        // Sem a chave de backup correta (inclusive usando a chave de dados!), o backup é ilegível
        let wrong_mgr = EncryptedBackupManager::new(wrong_kek, data_kek).unwrap();
        assert!(matches!(
            wrong_mgr.restore_full_backup(&encrypted),
            Err(BackupError::DecryptionFailed(_))
        ));

        // Com a chave de backup correta, restaura e verifica todos os checksums do manifesto (R-RES-08)
        let (manifest, restored) = mgr.restore_full_backup(&encrypted).unwrap();
        assert_eq!(manifest.entries.len(), 2);
        assert_eq!(restored, items);
    }
}
