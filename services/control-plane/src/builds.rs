use std::collections::HashMap;
use std::path::Path;

use antidetect_core::cohort::{
    contains_forbidden_x_client_data_forgery, is_patch_path_allowed,
    load_allowed_patch_modules_from_appendix_b,
};
use antidetect_core::mode::BrowserIdentityPath;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

/// Status de paridade da build contra o Google Chrome oficial (`R-PAR-01`, `R-PAR-04`, `R-PAR-07`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BuildParityStatus {
    #[default]
    Pending,
    Green,
    Red,
}

fn default_identity_path() -> BrowserIdentityPath {
    BrowserIdentityPath::ForkA
}

/// Entrada de uma build registrada no catálogo oficial (§5 e ALT-003 SP-05-R3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogBuild {
    pub id: Uuid,
    pub channel: String,
    pub chromium_version: String,
    pub patch_set: String,
    pub modified_modules: Vec<String>,
    pub binary_sha256: String,
    pub status: String,
    #[serde(default)]
    pub parity_status: BuildParityStatus,
    #[serde(default = "default_identity_path")]
    pub identity_path: BrowserIdentityPath,
}

/// Erros do registro e verificação de builds (R-BLD-01..03, R-PAR-03..07, D-19, D-20).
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

    #[error("D-20 / R-PAR-03: build {build_id} tenta forjar/injetar X-Client-Data ('{detail}') — proibido no gate de integridade")]
    SyntheticXClientDataPatchForbidden { build_id: Uuid, detail: String },

    #[error("R-PAR-07: perfil real bloqueado pela trava de paridade — build {build_id} está com parity_status={parity_status:?} (exige Green)")]
    ParityGateClosedForRealProfile {
        build_id: Uuid,
        parity_status: BuildParityStatus,
    },

    #[error("D-19 / R-PAR-05: troca autônoma de caminho de identidade para Caminho B proibida na build {0}")]
    AutonomousSwitchToPathBForbidden(Uuid),

    #[error("erro ao carregar orçamento de integridade do Apêndice B: {0}")]
    AppendixBError(String),
}

/// Catálogo de builds verificadas com validação de orçamento de patch (Apêndice B),
/// checksum SHA-256 e trava de paridade `R-PAR-07` (`ALT-003`).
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

    /// Registra uma build no catálogo após validar que:
    /// 1. Não há tentativa de forjar `X-Client-Data` (`D-20` / `R-PAR-03`);
    /// 2. Todos os módulos modificados pertencem à superfície permitida no Apêndice B (`R-BLD-03` / `F18`).
    pub fn register_build(&mut self, build: CatalogBuild) -> Result<(), BuildRegistryError> {
        if contains_forbidden_x_client_data_forgery(&build.patch_set) {
            return Err(BuildRegistryError::SyntheticXClientDataPatchForbidden {
                build_id: build.id,
                detail: build.patch_set.clone(),
            });
        }
        for module in &build.modified_modules {
            if contains_forbidden_x_client_data_forgery(module) {
                return Err(BuildRegistryError::SyntheticXClientDataPatchForbidden {
                    build_id: build.id,
                    detail: module.clone(),
                });
            }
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

    /// Atualiza o status de paridade de uma build registrada após avaliação do arnês (SP-17).
    pub fn update_build_parity_status(
        &mut self,
        build_id: Uuid,
        parity_status: BuildParityStatus,
    ) -> Result<(), BuildRegistryError> {
        let build = self
            .builds
            .get_mut(&build_id)
            .ok_or(BuildRegistryError::BuildNotInCatalog(build_id))?;
        build.parity_status = parity_status;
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

    /// Verifica integridade da build e aplica a trava fail-closed `R-PAR-07` (`ALT-003`):
    /// perfis reais (`!is_synthetic`) só abrem se `parity_status == BuildParityStatus::Green`;
    /// perfis sintéticos (`is_synthetic == true`) podem abrir para diagnóstico (`R-PAR-06`).
    pub fn verify_build_for_profile_open(
        &self,
        build_id: Uuid,
        binary_bytes: &[u8],
        is_synthetic: bool,
    ) -> Result<&CatalogBuild, BuildRegistryError> {
        let build = self.verify_build_before_launch(build_id, binary_bytes)?;
        if !is_synthetic && build.parity_status != BuildParityStatus::Green {
            return Err(BuildRegistryError::ParityGateClosedForRealProfile {
                build_id,
                parity_status: build.parity_status,
            });
        }
        Ok(build)
    }
}
