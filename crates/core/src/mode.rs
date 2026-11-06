//! Modo de implantação e modo de rede (R-MODE-01..05).

use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Modo de operação de rede declarado no boot (R-MODE-01, R-MODE-04).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeploymentMode {
    /// Rede única sem proxy: foco em controle, política e auditoria.
    Direct,
    /// Rede separada por perfil via proxy dedicado.
    Proxied,
}

/// Modo de implantação do navegador (§1.5, D-02).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImplantationMode {
    /// Modo A: Fork próprio de 2 módulos (`navigator.*`, `screen.*`).
    ForkA,
    /// Modo B: Produto delegado de terceiro.
    DelegatedB,
}

/// Erros de carregamento e validação do modo de operação.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ModeError {
    #[error("Arquivo de configuração de implantação ausente em '{0}' (R-MODE-01)")]
    MissingConfigFile(String),

    #[error("Falha ao ler arquivo de configuração '{path}': {reason}")]
    ReadError { path: String, reason: String },

    #[error("Campo obrigatório 'mode' ausente em '{0}' (R-MODE-01)")]
    MissingModeField(String),

    #[error("Valor inválido para 'mode': '{0}'. Esperado: 'direct' ou 'proxied' (R-MODE-01)")]
    InvalidModeValue(String),

    #[error("No modo A, consumo de conteúdo exige canal 'reference', recebido '{0}' (R-MODE-02)")]
    PatchedBuildForConsumptionForbidden(String),

    #[error("No modo Direct, é proibido afirmar redução de correlação de rede entre perfis (R-MODE-05)")]
    FalseNetworkDecorrelationClaim,
}

static BOOT_MODE: OnceLock<DeploymentMode> = OnceLock::new();

impl DeploymentMode {
    /// Faz o parse do conteúdo YAML de `config/deployment.yaml`.
    pub fn parse_yaml(content: &str, source_name: &str) -> Result<Self, ModeError> {
        for raw_line in content.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if let Some((key, val)) = line.split_once(':') {
                if key.trim() == "mode" {
                    let cleaned = val.trim().trim_matches('"').trim_matches('\'');
                    return match cleaned {
                        "direct" => Ok(Self::Direct),
                        "proxied" => Ok(Self::Proxied),
                        other => Err(ModeError::InvalidModeValue(other.to_string())),
                    };
                }
            }
        }
        Err(ModeError::MissingModeField(source_name.to_string()))
    }

    /// Lê `config/deployment.yaml` do disco sem alterar o singleton global.
    pub fn from_config_file(path: &Path) -> Result<Self, ModeError> {
        if !path.exists() {
            return Err(ModeError::MissingConfigFile(path.display().to_string()));
        }
        let content = fs::read_to_string(path).map_err(|err| ModeError::ReadError {
            path: path.display().to_string(),
            reason: err.to_string(),
        })?;
        Self::parse_yaml(&content, &path.display().to_string())
    }

    /// Inicializa o modo no boot exatamente uma vez (R-MODE-01, R-MODE-02).
    /// Chamadas subsequentes retornam o valor lido no boot sem reler o arquivo em runtime.
    pub fn init_once(path: &Path) -> Result<Self, ModeError> {
        if let Some(existing) = BOOT_MODE.get() {
            return Ok(*existing);
        }
        let parsed = Self::from_config_file(path)?;
        let _ = BOOT_MODE.set(parsed);
        Ok(*BOOT_MODE.get().unwrap_or(&parsed))
    }

    /// Retorna o modo carregado no boot, se já inicializado.
    pub fn current() -> Option<Self> {
        BOOT_MODE.get().copied()
    }

    /// Carrega o modo de uma célula isolada (útil para testar R-MODE-02 sem interferir no processo).
    pub fn load_once_into(
        cell: &OnceLock<Self>,
        path: &Path,
    ) -> Result<Self, ModeError> {
        if let Some(existing) = cell.get() {
            return Ok(*existing);
        }
        let parsed = Self::from_config_file(path)?;
        let _ = cell.set(parsed);
        Ok(*cell.get().unwrap_or(&parsed))
    }

    /// Valida o uso de canal para consumo de conteúdo no modo A (§1.5 R-MODE-02).
    pub fn validate_consumption_channel(
        implantation: ImplantationMode,
        channel: &str,
    ) -> Result<(), ModeError> {
        if implantation == ImplantationMode::ForkA && channel != "reference" {
            return Err(ModeError::PatchedBuildForConsumptionForbidden(
                channel.to_string(),
            ));
        }
        Ok(())
    }

    /// Valida que relatórios no modo Direct não afirmem descorrelação de rede (R-MODE-05).
    pub fn validate_network_correlation_claim(
        self,
        claims_network_decorrelation: bool,
    ) -> Result<(), ModeError> {
        if self == Self::Direct && claims_network_decorrelation {
            return Err(ModeError::FalseNetworkDecorrelationClaim);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use uuid::Uuid;

    #[test]
    fn test_r_mode_01_missing_file_returns_clear_error() {
        let missing = env::temp_dir().join(format!("missing-{}.yaml", Uuid::new_v4()));
        let err = DeploymentMode::from_config_file(&missing).unwrap_err();
        assert!(matches!(err, ModeError::MissingConfigFile(_)));
        assert!(err.to_string().contains("R-MODE-01"));
    }

    #[test]
    fn test_r_mode_01_invalid_mode_rejected() {
        let err = DeploymentMode::parse_yaml("mode: invalid_mode\n", "test.yaml").unwrap_err();
        assert_eq!(err, ModeError::InvalidModeValue("invalid_mode".to_string()));
    }

    #[test]
    fn test_r_mode_02_read_once_at_boot_not_reread_in_runtime() {
        let temp_file = env::temp_dir().join(format!("deployment-{}.yaml", Uuid::new_v4()));
        fs::write(&temp_file, "mode: direct\n").unwrap();

        let cell = OnceLock::new();
        let first = DeploymentMode::load_once_into(&cell, &temp_file).unwrap();
        assert_eq!(first, DeploymentMode::Direct);

        // Altera o arquivo em disco para proxied após o boot; R-MODE-02 exige que não seja relido.
        fs::write(&temp_file, "mode: proxied\n").unwrap();
        let second = DeploymentMode::load_once_into(&cell, &temp_file).unwrap();
        assert_eq!(second, DeploymentMode::Direct);

        let _ = fs::remove_file(&temp_file);
    }

    #[test]
    fn test_r_mode_02_consumption_requires_reference_channel_in_fork_a() {
        assert!(DeploymentMode::validate_consumption_channel(
            ImplantationMode::ForkA,
            "stable-N"
        )
        .is_err());
        assert!(DeploymentMode::validate_consumption_channel(
            ImplantationMode::ForkA,
            "reference"
        )
        .is_ok());
    }

    #[test]
    fn test_r_mode_05_direct_mode_forbids_network_decorrelation_claim() {
        assert_eq!(
            DeploymentMode::Direct.validate_network_correlation_claim(true),
            Err(ModeError::FalseNetworkDecorrelationClaim)
        );
        assert!(DeploymentMode::Direct
            .validate_network_correlation_claim(false)
            .is_ok());
    }
}
