//! Modo de implantação, configuração expandida da ALT-002 e guarda contra placeholders `<...>` (R-MODE-01..05, R-HW-03, D-11..14).

use std::collections::HashSet;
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

/// Transporte de rede configurado por grupo (ALT-002 D-12 / R-NX-01).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GroupTransport {
    Wireguard,
    Socks5,
}

/// Configuração de sonda TCP/IP e coerência de latência de um grupo (R-NX-03, R-NX-04).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupProbeConfig {
    pub tcpip_endpoint: String,
    pub latency_alert_ms: u32,
    pub latency_reject_ms: u32,
}

/// Grupo de rede híbrida (ex.: `net-a`, `net-b`, `net-c`) associado a um host (R-HW-03, R-NX-01, R-NX-06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkGroupConfig {
    pub id: String,
    pub host: String,
    pub city: String,
    pub asn: String,
    pub transport: GroupTransport,
    pub probe: Option<GroupProbeConfig>,
}

/// Host declarado em `deployment.yaml` (R-HW-03).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostConfigEntry {
    pub id: String,
}

/// Seção `network` de `deployment.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentNetworkSection {
    pub groups: Vec<NetworkGroupConfig>,
}

/// Seção `media` de `deployment.yaml` (SP-16 / D-13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentMediaSection {
    pub ffmpeg_path: String,
    pub fpcalc_path: String,
    pub reuse_policy: String,
    pub max_concurrent_jobs: u32,
}

/// Seção `lifecycle` de `deployment.yaml` (D-15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentLifecycleSection {
    pub phases_config: String,
}

/// Seção `automation` de `deployment.yaml` (D-14 / R-MAN-01..03).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentAutomationSection {
    pub real_profiles_default: String,
    #[serde(default)]
    pub low_risk_surfaces: Vec<String>,
}

/// Caminho de identidade do navegador (ALT-003 D-19 / R-PAR-05).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BrowserIdentityPath {
    #[serde(rename = "fork_a")]
    ForkA,
    #[serde(rename = "third_party_b")]
    ThirdPartyB,
}

fn default_widevine_vmp_source() -> String {
    "reference_chrome_bundle".to_string()
}

fn default_variations_seed_source() -> String {
    "chromium_native_finch_seed".to_string()
}

/// Seção `browser_identity` de `deployment.yaml` (ALT-003 §4 / D-19, D-20, R-PAR-05..07).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentBrowserIdentitySection {
    pub path: BrowserIdentityPath,
    pub allow_autonomous_path_switch: bool,
    pub forbid_synthetic_x_client_data: bool,
    pub require_green_parity_for_real_profiles: bool,
    #[serde(default = "default_widevine_vmp_source")]
    pub widevine_vmp_source: String,
    #[serde(default = "default_variations_seed_source")]
    pub variations_seed_source: String,
}

impl Default for DeploymentBrowserIdentitySection {
    fn default() -> Self {
        Self {
            path: BrowserIdentityPath::ForkA,
            allow_autonomous_path_switch: false,
            forbid_synthetic_x_client_data: true,
            require_green_parity_for_real_profiles: true,
            widevine_vmp_source: default_widevine_vmp_source(),
            variations_seed_source: default_variations_seed_source(),
        }
    }
}

/// Bloco `deployment` da ALT-002 / ALT-003 (§4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alt002DeploymentSpec {
    pub operator_country: String,
    pub hosts: Vec<HostConfigEntry>,
    pub network: DeploymentNetworkSection,
    pub media: Option<DeploymentMediaSection>,
    pub lifecycle: Option<DeploymentLifecycleSection>,
    pub automation: Option<DeploymentAutomationSection>,
    pub browser_identity: Option<DeploymentBrowserIdentitySection>,
}

/// Documento completo de `config/deployment.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FullDeploymentFile {
    pub mode: DeploymentMode,
    pub deployment: Option<Alt002DeploymentSpec>,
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

    #[error("Configuração recusada: placeholder literal não substituído '{placeholder}' encontrado em '{source_name}' (ALT-001 / ALT-002 §4)")]
    UnresolvedTemplatePlaceholder {
        source_name: String,
        placeholder: String,
    },

    #[error("Erro na configuração ALT-002 em '{source_name}': {reason}")]
    InvalidAlt002Config { source_name: String, reason: String },

    #[error("No modo A, consumo de conteúdo exige canal 'reference', recebido '{0}' (R-MODE-02)")]
    PatchedBuildForConsumptionForbidden(String),

    #[error("No modo Direct, é proibido afirmar redução de correlação de rede entre perfis (R-MODE-05)")]
    FalseNetworkDecorrelationClaim,

    #[error("D-19 / R-PAR-05: troca autônoma para o Caminho B (produto de terceiro) é proibida; a decisão cabe exclusivamente ao operador")]
    AutonomousSwitchToPathBForbidden,

    #[error("D-20 / R-PAR-03: é proibido desativar a guarda contra X-Client-Data inventado")]
    SyntheticXClientDataForbidden,

    #[error("R-PAR-07: trava de paridade fechada — perfil real não pode abrir sem paridade verde da build ('{build_status}')")]
    RealProfileBlockedByParityGate { build_status: String },
}

static BOOT_MODE: OnceLock<DeploymentMode> = OnceLock::new();

/// Verifica se o conteúdo YAML contém qualquer placeholder literal `<...>` não preenchido (ALT-002 §4).
pub fn reject_unresolved_placeholders(content: &str, source_name: &str) -> Result<(), ModeError> {
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if let (Some(start), Some(end)) = (line.find('<'), line.find('>')) {
            if start + 1 < end {
                let token = &line[start..=end];
                return Err(ModeError::UnresolvedTemplatePlaceholder {
                    source_name: source_name.to_string(),
                    placeholder: token.to_string(),
                });
            }
        }
    }
    Ok(())
}

impl FullDeploymentFile {
    /// Carrega e valida `config/deployment.yaml` completo, incluindo lista de hosts, grupos e guarda contra `<...>`.
    pub fn parse_and_validate(content: &str, source_name: &str) -> Result<Self, ModeError> {
        reject_unresolved_placeholders(content, source_name)?;
        let _mode = DeploymentMode::parse_yaml(content, source_name)?;

        let parsed: Self =
            serde_yaml::from_str(content).map_err(|e| ModeError::InvalidAlt002Config {
                source_name: source_name.to_string(),
                reason: e.to_string(),
            })?;

        if let Some(ref spec) = parsed.deployment {
            if spec.operator_country.trim().is_empty() {
                return Err(ModeError::InvalidAlt002Config {
                    source_name: source_name.to_string(),
                    reason: "operator_country não pode ser vazio (D-11)".to_string(),
                });
            }
            if spec.hosts.is_empty() {
                return Err(ModeError::InvalidAlt002Config {
                    source_name: source_name.to_string(),
                    reason: "lista 'hosts' não pode ser vazia (R-HW-03)".to_string(),
                });
            }
            let declared_hosts: HashSet<&str> =
                spec.hosts.iter().map(|h| h.id.as_str()).collect();
            let mut seen_cities = HashSet::new();
            let mut seen_asns = HashSet::new();

            for grp in &spec.network.groups {
                if !declared_hosts.contains(grp.host.as_str()) {
                    return Err(ModeError::InvalidAlt002Config {
                        source_name: source_name.to_string(),
                        reason: format!(
                            "R-HW-03: grupo '{}' aponta para host inexistente '{}'",
                            grp.id, grp.host
                        ),
                    });
                }
                if !seen_cities.insert(grp.city.to_ascii_lowercase()) {
                    return Err(ModeError::InvalidAlt002Config {
                        source_name: source_name.to_string(),
                        reason: format!(
                            "R-NX-06: cidade '{}' repetida entre grupos de rede",
                            grp.city
                        ),
                    });
                }
                if !seen_asns.insert(grp.asn.to_ascii_uppercase()) {
                    return Err(ModeError::InvalidAlt002Config {
                        source_name: source_name.to_string(),
                        reason: format!(
                            "R-NX-06: ASN '{}' repetido entre grupos de rede",
                            grp.asn
                        ),
                    });
                }
            }

            if let Some(ref bi) = spec.browser_identity {
                if bi.allow_autonomous_path_switch {
                    return Err(ModeError::AutonomousSwitchToPathBForbidden);
                }
                if !bi.forbid_synthetic_x_client_data {
                    return Err(ModeError::SyntheticXClientDataForbidden);
                }
                if !bi.require_green_parity_for_real_profiles {
                    return Err(ModeError::RealProfileBlockedByParityGate {
                        build_status: "require_green_parity_for_real_profiles=false".to_string(),
                    });
                }
            }
        }

        Ok(parsed)
    }

    /// Valida se a troca de caminho de identidade do navegador foi solicitada autonomamente ou pelo operador (D-19 / R-PAR-05).
    pub fn validate_identity_path_transition(
        target: BrowserIdentityPath,
        is_autonomous_agent: bool,
        operator_approved_by: Option<&str>,
    ) -> Result<BrowserIdentityPath, ModeError> {
        if target == BrowserIdentityPath::ThirdPartyB {
            if is_autonomous_agent {
                return Err(ModeError::AutonomousSwitchToPathBForbidden);
            }
            match operator_approved_by {
                Some(op) if !op.trim().is_empty() => Ok(BrowserIdentityPath::ThirdPartyB),
                _ => Err(ModeError::AutonomousSwitchToPathBForbidden),
            }
        } else {
            Ok(BrowserIdentityPath::ForkA)
        }
    }

    /// Trava fail-closed de paridade da build (R-PAR-06, R-PAR-07):
    /// Nenhum perfil real (`is_synthetic == false`) abre sem paridade verde (`parity_status == "green"`).
    pub fn enforce_real_profile_parity_gate(
        is_synthetic: bool,
        build_parity_status: &str,
    ) -> Result<(), ModeError> {
        if !is_synthetic && build_parity_status != "green" {
            return Err(ModeError::RealProfileBlockedByParityGate {
                build_status: build_parity_status.to_string(),
            });
        }
        Ok(())
    }

    pub fn from_config_file(path: &Path) -> Result<Self, ModeError> {
        if !path.exists() {
            return Err(ModeError::MissingConfigFile(path.display().to_string()));
        }
        let content = fs::read_to_string(path).map_err(|err| ModeError::ReadError {
            path: path.display().to_string(),
            reason: err.to_string(),
        })?;
        Self::parse_and_validate(&content, &path.display().to_string())
    }
}

impl DeploymentMode {
    /// Faz o parse do conteúdo YAML de `config/deployment.yaml`.
    pub fn parse_yaml(content: &str, source_name: &str) -> Result<Self, ModeError> {
        reject_unresolved_placeholders(content, source_name)?;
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
    fn test_alt002_placeholder_guard_rejects_literal_angle_brackets() {
        let yaml_with_placeholder = r#"
mode: direct
deployment:
  operator_country: "<PAIS>"
"#;
        let err = FullDeploymentFile::parse_and_validate(yaml_with_placeholder, "deployment.yaml")
            .expect_err("placeholder literal <PAIS> deve ser recusado");
        assert_eq!(
            err,
            ModeError::UnresolvedTemplatePlaceholder {
                source_name: "deployment.yaml".to_string(),
                placeholder: "<PAIS>".to_string(),
            }
        );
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

    #[test]
    fn test_sp01_r3_alt003_browser_identity_d19_d20_and_r_par_07_parity_gate() {
        // 1. D-19: Caminho A (fork_a) é padrão; troca autônoma para Caminho B é recusada
        assert_eq!(
            FullDeploymentFile::validate_identity_path_transition(
                BrowserIdentityPath::ThirdPartyB,
                true,
                Some("agent")
            ),
            Err(ModeError::AutonomousSwitchToPathBForbidden)
        );
        assert_eq!(
            FullDeploymentFile::validate_identity_path_transition(
                BrowserIdentityPath::ThirdPartyB,
                false,
                None
            ),
            Err(ModeError::AutonomousSwitchToPathBForbidden)
        );
        assert_eq!(
            FullDeploymentFile::validate_identity_path_transition(
                BrowserIdentityPath::ThirdPartyB,
                false,
                Some("operator-admin")
            ),
            Ok(BrowserIdentityPath::ThirdPartyB)
        );

        // 2. R-PAR-07: Perfil real nunca abre sem paridade verde; perfil sintético abre para diagnóstico
        assert_eq!(
            FullDeploymentFile::enforce_real_profile_parity_gate(false, "red"),
            Err(ModeError::RealProfileBlockedByParityGate {
                build_status: "red".to_string()
            })
        );
        assert_eq!(
            FullDeploymentFile::enforce_real_profile_parity_gate(false, "pending"),
            Err(ModeError::RealProfileBlockedByParityGate {
                build_status: "pending".to_string()
            })
        );
        assert!(FullDeploymentFile::enforce_real_profile_parity_gate(true, "red").is_ok());
        assert!(FullDeploymentFile::enforce_real_profile_parity_gate(false, "green").is_ok());

        // 3. D-20: Desativar forbid_synthetic_x_client_data em deployment.yaml é recusado
        let invalid_yaml = r#"
mode: direct
deployment:
  operator_country: "BR"
  hosts:
    - id: host-01
  network:
    groups: []
  browser_identity:
    path: fork_a
    allow_autonomous_path_switch: false
    forbid_synthetic_x_client_data: false
    require_green_parity_for_real_profiles: true
"#;
        assert_eq!(
            FullDeploymentFile::parse_and_validate(invalid_yaml, "deployment.yaml"),
            Err(ModeError::SyntheticXClientDataForbidden)
        );
    }
}
