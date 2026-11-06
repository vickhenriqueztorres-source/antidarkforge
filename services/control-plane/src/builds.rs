use std::collections::HashMap;
use std::path::Path;

use antidetect_core::cohort::{is_patch_path_allowed, load_allowed_patch_modules_from_appendix_b};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

/// Entrada de uma build registrada no catálogo oficial (§5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogBuild {
    pub id: Uuid,
    pub channel: String,
    pub chromium_version: String,
    pub patch_set: String,
    pub modified_modules: Vec<String>,
    pub binary_sha256: String,
    pub status: String,
}

/// Erros do registro e verificação de builds (R-BLD-01..03).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BuildRegistryError {
    #[error("build {0} não consta no catálogo oficial e não pode abrir (R-BLD-01)")]
    BuildNotInCatalog(Uuid),

    #[error("build {0} está com status '{1}' e não está apta para abertura (R-BLD-01)")]
    BuildStatusNotAllowed(Uuid, String),

    #[error("checksum SHA-256 inválido para build {build_id}: esperado {expected}, calculado {actual} (R-BLD-02)")]
    ChecksumMismatch {
        build_id: Uuid,
        expected: String,
        actual: String,
    },

    #[error("build {build_id} contém patch fora da lista do Apêndice B no módulo '{forbidden_module}' (R-BLD-03 / F18)")]
    UnauthorizedPatchModule {
        build_id: Uuid,
        forbidden_module: String,
    },

    #[error("erro ao carregar orçamento de integridade do Apêndice B: {0}")]
    AppendixBError(String),
}

/// Catálogo de builds verificadas com validação de orçamento de patch (Apêndice B) e checksum SHA-256.
#[derive(Debug, Clone)]
pub struct BuildCatalog {
    allowed_patch_patterns: Vec<String>,
    builds: HashMap<Uuid, CatalogBuild>,
}

impl BuildCatalog {
    /// Inicializa o catálogo carregando a lista de módulos permitidos do Apêndice B da arquitetura.
    pub fn from_appendix_b(architecture_doc_path: &Path) -> Result<Self, BuildRegistryError> {
        let allowed_patch_patterns =
            load_allowed_patch_modules_from_appendix_b(architecture_doc_path)
                .map_err(|e| BuildRegistryError::AppendixBError(e.to_string()))?;

        Ok(Self {
            allowed_patch_patterns,
            builds: HashMap::new(),
        })
    }

    /// Registra uma build no catálogo após validar que todos os seus módulos modificados
    /// pertencem à superfície permitida no Apêndice B (R-BLD-03 / F18).
    pub fn register_build(&mut self, build: CatalogBuild) -> Result<(), BuildRegistryError> {
        for module in &build.modified_modules {
            if !is_patch_path_allowed(module, &self.allowed_patch_patterns) {
                return Err(BuildRegistryError::UnauthorizedPatchModule {
                    build_id: build.id,
                    forbidden_module: module.clone(),
                });
            }
        }
        self.builds.insert(build.id, build);
        Ok(())
    }

    /// Verifica se uma build pertence ao catálogo (R-BLD-01), está ativa e se o binário em disco/memória
    /// possui exatamente o checksum SHA-256 registrado (R-BLD-02) antes do uso.
    pub fn verify_build_before_launch(
        &self,
        build_id: Uuid,
        binary_bytes: &[u8],
    ) -> Result<&CatalogBuild, BuildRegistryError> {
        let build = self
            .builds
            .get(&build_id)
            .ok_or(BuildRegistryError::BuildNotInCatalog(build_id))?;

        if build.status != "stable" && build.status != "canary" && build.status != "reference" {
            return Err(BuildRegistryError::BuildStatusNotAllowed(
                build_id,
                build.status.clone(),
            ));
        }

        let actual_sha256 = hex::encode(Sha256::digest(binary_bytes));
        if !actual_sha256.eq_ignore_ascii_case(&build.binary_sha256) {
            return Err(BuildRegistryError::ChecksumMismatch {
                build_id,
                expected: build.binary_sha256.clone(),
                actual: actual_sha256,
            });
        }

        Ok(build)
    }
}
