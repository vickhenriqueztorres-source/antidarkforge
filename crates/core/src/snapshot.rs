//! Snapshot consistente de diretório de perfil fechado com manifesto SHA-256 (R-SNP-01..05, R-RES-08).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

/// Erros de snapshot e restauração de perfil.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SnapshotError {
    #[error("R-SNP-01: snapshot de perfil aberto ou com lock ativo é proibido (profile_id={0})")]
    ProfileCurrentlyOpen(Uuid),

    #[error("diretório de perfil ausente ou inválido: {0}")]
    InvalidProfileDirectory(String),

    #[error("falha de I/O durante operação de snapshot/restore: {0}")]
    IoError(String),

    #[error("R-RES-08: falha de integridade no manifesto para '{file}': esperado {expected}, obtido {actual}")]
    ChecksumMismatch {
        file: String,
        expected: String,
        actual: String,
    },

    #[error("R-RES-08: arquivo listado no manifesto está ausente no snapshot: {0}")]
    MissingSnapshotFile(String),
}

/// Entrada de arquivo individual no manifesto do snapshot (`R-SNP-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotFileEntry {
    pub relative_path: String,
    pub size_bytes: u64,
    pub sha256_hex: String,
}

/// Manifesto completo do snapshot (`R-SNP-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub snapshot_id: Uuid,
    pub profile_id: Uuid,
    pub files: Vec<SnapshotFileEntry>,
    pub manifest_sha256: String,
}

/// Pacote de snapshot em memória/disco contendo o manifesto e os conteúdos verificados.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSnapshotBundle {
    pub manifest: SnapshotManifest,
    pub payloads: BTreeMap<String, Vec<u8>>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn compute_manifest_digest(profile_id: Uuid, entries: &[SnapshotFileEntry]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(profile_id.as_bytes());
    for entry in entries {
        hasher.update(entry.relative_path.as_bytes());
        hasher.update(b":");
        hasher.update(entry.size_bytes.to_le_bytes());
        hasher.update(b":");
        hasher.update(entry.sha256_hex.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

fn collect_files_recursive(
    root: &Path,
    current: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), SnapshotError> {
    let read_dir =
        fs::read_dir(current).map_err(|e| SnapshotError::IoError(format!("{current:?}: {e}")))?;
    for entry_res in read_dir {
        let entry = entry_res.map_err(|e| SnapshotError::IoError(e.to_string()))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|e| SnapshotError::IoError(e.to_string()))?;
        if file_type.is_dir() {
            collect_files_recursive(root, &path, out)?;
        } else if file_type.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| SnapshotError::InvalidProfileDirectory(e.to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            let bytes =
                fs::read(&path).map_err(|e| SnapshotError::IoError(format!("{path:?}: {e}")))?;
            out.insert(rel, bytes);
        }
    }
    Ok(())
}

/// Cria um snapshot consistente de um diretório de perfil (`R-SNP-01`, `R-SNP-02`).
/// Rejeita imediatamente se `is_profile_open_or_locked` for `true` ou se houver arquivo `.lock` vivo.
pub fn create_profile_snapshot(
    profile_id: Uuid,
    profile_dir: &Path,
    is_profile_open_or_locked: bool,
) -> Result<ProfileSnapshotBundle, SnapshotError> {
    if is_profile_open_or_locked {
        return Err(SnapshotError::ProfileCurrentlyOpen(profile_id));
    }

    if !profile_dir.exists() || !profile_dir.is_dir() {
        return Err(SnapshotError::InvalidProfileDirectory(
            profile_dir.display().to_string(),
        ));
    }

    // Também rejeita se existir sentinela de diretório vivo do Chromium (SingletonLock / lockfile)
    if profile_dir.join("SingletonLock").exists() || profile_dir.join("lockfile").exists() {
        return Err(SnapshotError::ProfileCurrentlyOpen(profile_id));
    }

    let mut payloads = BTreeMap::new();
    collect_files_recursive(profile_dir, profile_dir, &mut payloads)?;

    let mut files = Vec::with_capacity(payloads.len());
    for (rel_path, bytes) in &payloads {
        files.push(SnapshotFileEntry {
            relative_path: rel_path.clone(),
            size_bytes: bytes.len() as u64,
            sha256_hex: sha256_hex(bytes),
        });
    }

    let manifest_sha256 = compute_manifest_digest(profile_id, &files);
    let manifest = SnapshotManifest {
        snapshot_id: Uuid::new_v4(),
        profile_id,
        files,
        manifest_sha256,
    };

    Ok(ProfileSnapshotBundle { manifest, payloads })
}

/// Restaura um snapshot em `target_dir` verificando o checksum SHA-256 de cada arquivo e do manifesto (`R-RES-08`).
pub fn restore_profile_snapshot(
    bundle: &ProfileSnapshotBundle,
    target_dir: &Path,
    is_profile_open_or_locked: bool,
) -> Result<Vec<PathBuf>, SnapshotError> {
    if is_profile_open_or_locked {
        return Err(SnapshotError::ProfileCurrentlyOpen(
            bundle.manifest.profile_id,
        ));
    }

    // 1. Verifica integridade do próprio manifesto
    let expected_manifest_hash =
        compute_manifest_digest(bundle.manifest.profile_id, &bundle.manifest.files);
    if expected_manifest_hash != bundle.manifest.manifest_sha256 {
        return Err(SnapshotError::ChecksumMismatch {
            file: "MANIFEST".to_string(),
            expected: bundle.manifest.manifest_sha256.clone(),
            actual: expected_manifest_hash,
        });
    }

    // 2. Verifica cada arquivo antes de gravar no destino (fail-closed)
    for entry in &bundle.manifest.files {
        let bytes = bundle
            .payloads
            .get(&entry.relative_path)
            .ok_or_else(|| SnapshotError::MissingSnapshotFile(entry.relative_path.clone()))?;
        let actual_hash = sha256_hex(bytes);
        if actual_hash != entry.sha256_hex || bytes.len() as u64 != entry.size_bytes {
            return Err(SnapshotError::ChecksumMismatch {
                file: entry.relative_path.clone(),
                expected: entry.sha256_hex.clone(),
                actual: actual_hash,
            });
        }
    }

    // 3. Grava os arquivos e re-verifica no disco pós-escrita
    fs::create_dir_all(target_dir)
        .map_err(|e| SnapshotError::IoError(format!("{target_dir:?}: {e}")))?;
    let mut restored_paths = Vec::with_capacity(bundle.manifest.files.len());

    for entry in &bundle.manifest.files {
        let bytes = &bundle.payloads[&entry.relative_path];
        let dest_path = target_dir.join(&entry.relative_path);
        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| SnapshotError::IoError(format!("{parent:?}: {e}")))?;
        }
        fs::write(&dest_path, bytes)
            .map_err(|e| SnapshotError::IoError(format!("{dest_path:?}: {e}")))?;

        let disk_bytes = fs::read(&dest_path)
            .map_err(|e| SnapshotError::IoError(format!("{dest_path:?}: {e}")))?;
        let disk_hash = sha256_hex(&disk_bytes);
        if disk_hash != entry.sha256_hex {
            return Err(SnapshotError::ChecksumMismatch {
                file: entry.relative_path.clone(),
                expected: entry.sha256_hex.clone(),
                actual: disk_hash,
            });
        }
        restored_paths.push(dest_path);
    }

    Ok(restored_paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_r_snp_01_live_directory_snapshot_is_rejected() {
        let profile_id = Uuid::new_v4();
        let temp_dir = std::env::temp_dir().join(format!("antidetect-snp-live-{profile_id}"));
        fs::create_dir_all(&temp_dir).unwrap();
        fs::write(temp_dir.join("Preferences"), b"{\"profile\":\"ok\"}").unwrap();

        // Perfil marcado como aberto/locked é rejeitado
        assert_eq!(
            create_profile_snapshot(profile_id, &temp_dir, true),
            Err(SnapshotError::ProfileCurrentlyOpen(profile_id))
        );

        // Perfil com arquivo SingletonLock do Chromium também é rejeitado mesmo se flag=false
        fs::write(temp_dir.join("SingletonLock"), b"locked").unwrap();
        assert_eq!(
            create_profile_snapshot(profile_id, &temp_dir, false),
            Err(SnapshotError::ProfileCurrentlyOpen(profile_id))
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_r_snp_02_and_r_res_08_snapshot_manifest_and_restore_checksum_verification() {
        let profile_id = Uuid::new_v4();
        let src_dir = std::env::temp_dir().join(format!("antidetect-snp-src-{profile_id}"));
        let dst_dir = std::env::temp_dir().join(format!("antidetect-snp-dst-{profile_id}"));
        fs::create_dir_all(src_dir.join("Default")).unwrap();
        fs::write(src_dir.join("Local State"), b"{\"os_crypt\":{}}").unwrap();
        fs::write(src_dir.join("Default/Preferences"), b"{\"intl\":\"pt-BR\"}").unwrap();

        let bundle =
            create_profile_snapshot(profile_id, &src_dir, false).expect("snapshot fechado ok");
        assert_eq!(bundle.manifest.files.len(), 2);

        // Adulterar 1 byte de um arquivo no bundle faz o restore falhar no checksum (R-RES-08)
        let mut corrupted = bundle.clone();
        corrupted
            .payloads
            .get_mut("Default/Preferences")
            .unwrap()
            .push(b'X');
        assert!(matches!(
            restore_profile_snapshot(&corrupted, &dst_dir, false),
            Err(SnapshotError::ChecksumMismatch { .. })
        ));

        // Restore íntegro sucede e verifica os arquivos gravados em disco
        let restored = restore_profile_snapshot(&bundle, &dst_dir, false)
            .expect("restore com checksum válido deve suceder");
        assert_eq!(restored.len(), 2);
        assert_eq!(
            fs::read(dst_dir.join("Default/Preferences")).unwrap(),
            b"{\"intl\":\"pt-BR\"}"
        );

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&dst_dir);
    }
}
