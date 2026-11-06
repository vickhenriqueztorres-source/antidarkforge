use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

fn default_host_id() -> String {
    "host-01".to_string()
}

/// Status de validação de um cohort conforme §4 e R-COH-01 (F19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CohortStatus {
    Active,
    Invalid,
}

impl CohortStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CohortStatus::Active => "active",
            CohortStatus::Invalid => "invalid",
        }
    }
}

/// Definição normativa de cohort carregada de `cohorts/*.json` (SP-05 e SP-05-R2 / ALT-002).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CohortDefinition {
    pub cohort_key: String,
    #[serde(default = "default_host_id")]
    pub host_id: String,
    pub os_template: String,
    pub gpu_renderer: String,
    pub driver_version: String,
    pub fonts_profile: String,
    pub required_fonts: Vec<String>,
    pub timezone: String,
    pub locale: String,
    pub display_scale: f64,
    pub build_channel: String,
    pub max_profiles: i32,
}

/// Vínculo de um cohort a um host físico para cálculo de `hardware_shared` (R-HW-01..04).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CohortHostBinding {
    pub cohort_key: String,
    pub host_id: String,
}

/// Relatório de compartilhamento de hardware de um cohort em relação a todos os hosts (R-HW-04).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CohortHardwareShareReport {
    pub cohort_key: String,
    pub host_id: String,
    /// `true` quando outro cohort reside no mesmo host físico; `false` quando isolado no host.
    pub hardware_shared_on_host: bool,
    /// Mapa `other_cohort_key -> bool` indicando se este cohort compartilha hardware com cada outro cohort.
    pub shared_by_peer_cohort: HashMap<String, bool>,
}

/// Resultado da verificação de migração de host de um perfil (R-HW-01, R-HW-02, D-17).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostMigrationDecision {
    /// Criação inicial ou abertura no mesmo host original.
    AllowedSameHost { host_id: String },
    /// Migração forçada explícita: equivale a trocar de computador, exige evento e fase `resfriando` (R-HW-02).
    ForcedMigrationRequiresCooling {
        from_host_id: String,
        to_host_id: String,
        required_event: String,
        target_phase: String,
    },
}

/// Inventário real observado no host para validação contra a definição do cohort.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostObservedInventory {
    pub os_template: String,
    pub gpu_renderer: String,
    pub driver_version: String,
    pub fonts_profile: String,
    pub installed_fonts: Vec<String>,
    pub timezone: String,
    pub locale: String,
    pub display_scale: f64,
}

/// Resultado da validação de inventário do cohort (R-COH-01 / F19).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CohortValidationReport {
    pub cohort_key: String,
    pub status: CohortStatus,
    pub discrepancies: Vec<String>,
}

/// Vinculação obrigatória e exclusiva de perfil a um único cohort (R-COH-02).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileCohortAssignment {
    pub profile_id: Uuid,
    pub cohort_id: Uuid,
    pub cohort_key: String,
    pub host_id: String,
}

/// Política de isolamento físico de hardware entre grupos de rede (SP-18 / R-HW-04..06).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardwareIsolationPolicy {
    /// Permite que mais de um grupo de rede opere no mesmo host físico, mas marca
    /// `hardware_shared_with_other_group = true` e emite alerta explícito de correlação.
    WarnOnSharedHost,
    /// Exige isolamento físico estrito 1:1 (cada grupo de rede em um host físico distinto);
    /// bloqueia fail-closed qualquer compartilhamento de `host_id` entre grupos.
    RequireZeroHardwareShareAcrossGroups,
}

/// Vínculo entre um grupo de rede (`net-a`, `net-b`, `net-c`), seu cohort e o host físico (SP-18 / R-HW-03..05).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkGroupHostBinding {
    pub group_id: String,
    pub cohort_key: String,
    pub host_id: String,
    pub max_channels: usize,
}

/// Relatório auditável de isolamento de hardware por grupo de rede (SP-18 / R-HW-04).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupHardwareIsolationReport {
    pub group_id: String,
    pub cohort_key: String,
    pub host_id: String,
    /// `true` quando outro grupo de rede compartilha o mesmo `host_id` físico.
    pub hardware_shared_with_other_group: bool,
    /// Alias semântico para auditoria de superfície (`hardware_shared` entre grupos).
    pub hardware_shared_across_groups: bool,
    /// Mapa `peer_group_id -> bool` indicando se há compartilhamento de host físico com cada outro grupo.
    pub shared_by_peer_group: HashMap<String, bool>,
    /// Alertas explícitos gerados quando `WarnOnSharedHost` detecta compartilhamento de máquina física.
    pub warnings: Vec<String>,
}

/// Erros de carregamento e validação de cohort e orçamento de integridade.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CohortError {
    #[error("definição de cohort '{cohort_key}' não encontrada em {path}: cohort sem cohorts/*.json não é permitido")]
    DefinitionFileMissing { cohort_key: String, path: String },

    #[error("erro ao ler ou parsear definição de cohort '{cohort_key}': {reason}")]
    InvalidDefinitionFormat { cohort_key: String, reason: String },

    #[error("perfil {0} deve pertencer a exatamente um cohort válido (R-COH-02)")]
    MissingOrInvalidCohortAssignment(Uuid),

    #[error("R-HW-01 / R-HW-02 / D-17: perfil existente no host '{from_host_id}' não pode migrar para '{to_host_id}' (segundo host recebe apenas cohorts e canais novos)")]
    ProfileHostMigrationForbidden {
        from_host_id: String,
        to_host_id: String,
    },

    #[error("SP-18 / R-HW-04 / R-FP-02: compartilhamento de hardware proibido entre os grupos '{group_a}' e '{group_b}' no mesmo host físico '{shared_host_id}'")]
    HardwareSharingAcrossGroupsForbidden {
        group_a: String,
        group_b: String,
        shared_host_id: String,
    },

    #[error("SP-18 / R-HW-03: grupo '{group_id}' declara host '{group_host_id}', mas o cohort '{cohort_key}' pertence ao host '{cohort_host_id}'")]
    CohortHostMismatchWithGroup {
        group_id: String,
        group_host_id: String,
        cohort_key: String,
        cohort_host_id: String,
    },

    #[error("erro ao ler Apêndice B da arquitetura em {path}: {reason}")]
    AppendixBReadError { path: String, reason: String },
}

/// Calcula se dois cohorts compartilham o mesmo hardware físico (`hardware_shared` por host — R-HW-04).
/// Com dois hosts, cohorts em hosts diferentes aparecem como `false`; no mesmo host aparecem como `true`.
pub fn are_cohorts_hardware_shared(a: &CohortHostBinding, b: &CohortHostBinding) -> bool {
    a.host_id == b.host_id
}

/// Avalia o mapa completo de `hardware_shared` por host para uma lista de cohorts (R-HW-04).
pub fn evaluate_hardware_shared_by_host(
    cohorts: &[CohortHostBinding],
) -> HashMap<String, CohortHardwareShareReport> {
    let mut reports = HashMap::new();
    for c in cohorts {
        let mut peer_map = HashMap::new();
        let mut shared_on_host = false;
        for other in cohorts {
            if other.cohort_key == c.cohort_key {
                continue;
            }
            let same_host = are_cohorts_hardware_shared(c, other);
            if same_host {
                shared_on_host = true;
            }
            peer_map.insert(other.cohort_key.clone(), same_host);
        }
        reports.insert(
            c.cohort_key.clone(),
            CohortHardwareShareReport {
                cohort_key: c.cohort_key.clone(),
                host_id: c.host_id.clone(),
                hardware_shared_on_host: shared_on_host,
                shared_by_peer_cohort: peer_map,
            },
        );
    }
    reports
}

/// Avalia o isolamento físico de hardware entre grupos de rede (`net-a`, `net-b`, `net-c`)
/// segundo a política `HardwareIsolationPolicy` (SP-18 / R-HW-04..06 / R-FP-02).
pub fn evaluate_network_group_hardware_isolation(
    bindings: &[NetworkGroupHostBinding],
    policy: HardwareIsolationPolicy,
) -> Result<HashMap<String, GroupHardwareIsolationReport>, CohortError> {
    if policy == HardwareIsolationPolicy::RequireZeroHardwareShareAcrossGroups {
        for (idx, a) in bindings.iter().enumerate() {
            for b in bindings.iter().skip(idx + 1) {
                if a.group_id != b.group_id && a.host_id == b.host_id {
                    return Err(CohortError::HardwareSharingAcrossGroupsForbidden {
                        group_a: a.group_id.clone(),
                        group_b: b.group_id.clone(),
                        shared_host_id: a.host_id.clone(),
                    });
                }
            }
        }
    }

    let mut reports = HashMap::new();
    for g in bindings {
        let mut peer_map = HashMap::new();
        let mut shared_with_other = false;
        let mut warnings = Vec::new();

        for other in bindings {
            if other.group_id == g.group_id {
                continue;
            }
            let same_host = g.host_id == other.host_id;
            if same_host {
                shared_with_other = true;
                warnings.push(format!(
                    "WARN [SP-18 / R-HW-04]: grupo '{}' compartilha host físico '{}' com o grupo '{}' (hardware_shared=true)",
                    g.group_id, g.host_id, other.group_id
                ));
            }
            peer_map.insert(other.group_id.clone(), same_host);
        }

        reports.insert(
            g.group_id.clone(),
            GroupHardwareIsolationReport {
                group_id: g.group_id.clone(),
                cohort_key: g.cohort_key.clone(),
                host_id: g.host_id.clone(),
                hardware_shared_with_other_group: shared_with_other,
                hardware_shared_across_groups: shared_with_other,
                shared_by_peer_group: peer_map,
                warnings,
            },
        );
    }

    Ok(reports)
}

/// Valida que cada grupo de rede aponta para um cohort existente cujo `host_id` coincide com o
/// host físico do grupo em `deployment.yaml`, aplicando em seguida a política Multi-Host (SP-18).
pub fn validate_deployment_multi_host_isolation(
    cohorts_dir: &Path,
    bindings: &[NetworkGroupHostBinding],
    policy: HardwareIsolationPolicy,
) -> Result<HashMap<String, GroupHardwareIsolationReport>, CohortError> {
    for b in bindings {
        let def = load_cohort_definition(cohorts_dir, &b.cohort_key)?;
        if def.host_id != b.host_id {
            return Err(CohortError::CohortHostMismatchWithGroup {
                group_id: b.group_id.clone(),
                group_host_id: b.host_id.clone(),
                cohort_key: b.cohort_key.clone(),
                cohort_host_id: def.host_id,
            });
        }
    }
    evaluate_network_group_hardware_isolation(bindings, policy)
}

/// Alias normativo de `validate_deployment_multi_host_isolation` (SP-18 §2).
pub fn validate_multi_host_group_allocation(
    cohorts_dir: &Path,
    bindings: &[NetworkGroupHostBinding],
    policy: HardwareIsolationPolicy,
) -> Result<HashMap<String, GroupHardwareIsolationReport>, CohortError> {
    validate_deployment_multi_host_isolation(cohorts_dir, bindings, policy)
}

/// Valida a política de imutabilidade de hardware por perfil (D-17, R-HW-01, R-HW-02).
pub fn validate_profile_host_assignment(
    existing_host_id: Option<&str>,
    target_host_id: &str,
    force_migration: bool,
) -> Result<HostMigrationDecision, CohortError> {
    match existing_host_id {
        None => Ok(HostMigrationDecision::AllowedSameHost {
            host_id: target_host_id.to_string(),
        }),
        Some(prev) if prev == target_host_id => Ok(HostMigrationDecision::AllowedSameHost {
            host_id: target_host_id.to_string(),
        }),
        Some(prev) => {
            if !force_migration {
                Err(CohortError::ProfileHostMigrationForbidden {
                    from_host_id: prev.to_string(),
                    to_host_id: target_host_id.to_string(),
                })
            } else {
                Ok(HostMigrationDecision::ForcedMigrationRequiresCooling {
                    from_host_id: prev.to_string(),
                    to_host_id: target_host_id.to_string(),
                    required_event: "hardware_changed".to_string(),
                    target_phase: "resfriando".to_string(),
                })
            }
        }
    }
}

/// Carrega a definição de um cohort a partir do diretório `cohorts_dir` (`cohorts/<cohort_key>.json`).
/// Rejeita qualquer cohort que não possua arquivo `.json` correspondente.
pub fn load_cohort_definition(
    cohorts_dir: &Path,
    cohort_key: &str,
) -> Result<CohortDefinition, CohortError> {
    if cohort_key.trim().is_empty()
        || cohort_key.contains("..")
        || cohort_key.contains('/')
        || cohort_key.contains('\\')
    {
        return Err(CohortError::DefinitionFileMissing {
            cohort_key: cohort_key.to_string(),
            path: cohorts_dir.display().to_string(),
        });
    }

    let file_path = cohorts_dir.join(format!("{cohort_key}.json"));
    if !file_path.is_file() {
        return Err(CohortError::DefinitionFileMissing {
            cohort_key: cohort_key.to_string(),
            path: file_path.display().to_string(),
        });
    }

    let content =
        std::fs::read_to_string(&file_path).map_err(|e| CohortError::InvalidDefinitionFormat {
            cohort_key: cohort_key.to_string(),
            reason: e.to_string(),
        })?;

    let def: CohortDefinition =
        serde_json::from_str(&content).map_err(|e| CohortError::InvalidDefinitionFormat {
            cohort_key: cohort_key.to_string(),
            reason: e.to_string(),
        })?;

    if def.cohort_key != cohort_key {
        return Err(CohortError::InvalidDefinitionFormat {
            cohort_key: cohort_key.to_string(),
            reason: format!(
                "cohort_key interno '{}' difere do nome do arquivo '{cohort_key}.json'",
                def.cohort_key
            ),
        });
    }

    Ok(def)
}

/// Verifica se o renderer de GPU indica GPU de datacenter ou software renderer proibido (§4).
fn is_forbidden_gpu(gpu: &str) -> bool {
    let lower = gpu.to_ascii_lowercase();
    [
        "swiftshader",
        "basic render driver",
        "llvmpipe",
        "tesla",
        "a100",
        "h100",
        "datacenter",
        "grid ",
    ]
    .iter()
    .any(|pat| lower.contains(pat))
}

/// Valida o inventário real do host contra a definição do cohort (R-COH-01 / F19).
/// Qualquer divergência em SO, GPU, driver, fontes, fuso ou locale marca o cohort como `invalid`.
pub fn validate_cohort_inventory(
    def: &CohortDefinition,
    observed: &HostObservedInventory,
) -> CohortValidationReport {
    let mut discrepancies = Vec::new();

    if def.os_template != observed.os_template {
        discrepancies.push(format!(
            "SO divergente: esperado '{}', observado '{}'",
            def.os_template, observed.os_template
        ));
    }

    if is_forbidden_gpu(&observed.gpu_renderer) {
        discrepancies.push(format!(
            "GPU de datacenter ou renderizador por software proibido: '{}'",
            observed.gpu_renderer
        ));
    }

    if def.gpu_renderer != observed.gpu_renderer {
        discrepancies.push(format!(
            "GPU divergente: esperado '{}', observado '{}'",
            def.gpu_renderer, observed.gpu_renderer
        ));
    }

    if def.driver_version != observed.driver_version {
        discrepancies.push(format!(
            "driver GPU divergente: esperado '{}', observado '{}'",
            def.driver_version, observed.driver_version
        ));
    }

    if def.fonts_profile != observed.fonts_profile {
        discrepancies.push(format!(
            "perfil de fontes divergente: esperado '{}', observado '{}'",
            def.fonts_profile, observed.fonts_profile
        ));
    }

    let installed_set: HashSet<&str> = observed.installed_fonts.iter().map(String::as_str).collect();
    for req_font in &def.required_fonts {
        if !installed_set.contains(req_font.as_str()) {
            discrepancies.push(format!("fonte obrigatória ausente no host: '{req_font}'"));
        }
    }

    if def.timezone != observed.timezone {
        discrepancies.push(format!(
            "fuso horário divergente: esperado '{}', observado '{}'",
            def.timezone, observed.timezone
        ));
    }

    if def.locale != observed.locale {
        discrepancies.push(format!(
            "locale divergente: esperado '{}', observado '{}'",
            def.locale, observed.locale
        ));
    }

    if (def.display_scale - observed.display_scale).abs() > 0.001 {
        discrepancies.push(format!(
            "escala de display divergente: esperado {}, observado {}",
            def.display_scale, observed.display_scale
        ));
    }

    let status = if discrepancies.is_empty() {
        CohortStatus::Active
    } else {
        CohortStatus::Invalid
    };

    CohortValidationReport {
        cohort_key: def.cohort_key.clone(),
        status,
        discrepancies,
    }
}

/// Garante que um perfil pertence a exatamente um cohort válido com definição em `cohorts/*.json` (R-COH-02).
pub fn assign_profile_to_cohort(
    cohorts_dir: &Path,
    profile_id: Uuid,
    cohort_ids: &[Uuid],
    cohort_key: &str,
) -> Result<ProfileCohortAssignment, CohortError> {
    if cohort_ids.len() != 1 {
        return Err(CohortError::MissingOrInvalidCohortAssignment(profile_id));
    }
    let def = load_cohort_definition(cohorts_dir, cohort_key)?;
    Ok(ProfileCohortAssignment {
        profile_id,
        cohort_id: cohort_ids[0],
        cohort_key: cohort_key.to_string(),
        host_id: def.host_id,
    })
}

/// Lê a lista de padrões de módulos permitidos para patch diretamente da tabela do Apêndice B
/// de `docs/ARQUITETURA-ANTIDETECT-YOUTUBE.md` (linhas marcadas com `**Patch**`).
pub fn load_allowed_patch_modules_from_appendix_b(
    architecture_doc_path: &Path,
) -> Result<Vec<String>, CohortError> {
    let content = std::fs::read_to_string(architecture_doc_path).map_err(|e| {
        CohortError::AppendixBReadError {
            path: architecture_doc_path.display().to_string(),
            reason: e.to_string(),
        }
    })?;

    let mut in_appendix_b = false;
    let mut allowed = Vec::new();

    for line in content.lines() {
        if line.starts_with("## Apêndice B") {
            in_appendix_b = true;
            continue;
        }
        if in_appendix_b && line.starts_with("## Apêndice C") {
            break;
        }
        if in_appendix_b && line.starts_with('|') && line.contains("**Patch**") {
            let cols: Vec<&str> = line.split('|').map(str::trim).collect();
            if cols.len() >= 6 {
                let module_col = cols[2].trim_matches('`').to_string();
                if !module_col.is_empty() && !allowed.contains(&module_col) {
                    allowed.push(module_col);
                }
            }
        }
    }

    if allowed.is_empty() {
        return Err(CohortError::AppendixBReadError {
            path: architecture_doc_path.display().to_string(),
            reason: "nenhum módulo com status **Patch** encontrado no Apêndice B".to_string(),
        });
    }

    Ok(allowed)
}

/// Detecta se um identificador de patch, flag ou caminho de módulo tenta forjar, fixar ou injetar
/// o cabeçalho `X-Client-Data` ou interceptar `variations_http_headers` (`D-20`, `R-PAR-03`).
pub fn contains_forbidden_x_client_data_forgery(patch_or_module_ref: &str) -> bool {
    let lower = patch_or_module_ref.to_ascii_lowercase();
    [
        "x-client-data",
        "x_client_data",
        "xclientdata",
        "variations_http_headers",
        "variations_ids_provider",
        "forge_variations",
    ]
    .iter()
    .any(|forbidden| lower.contains(forbidden))
}

/// Verifica se um caminho de arquivo modificado em um patch do Chromium é permitido
/// pelos padrões extraídos do Apêndice B (R-BLD-03 / F18) e não viola D-20 / R-PAR-03.
pub fn is_patch_path_allowed(file_path: &str, allowed_patterns: &[String]) -> bool {
    if contains_forbidden_x_client_data_forgery(file_path) {
        return false;
    }
    let normalized = file_path.replace('\\', "/");
    for pattern in allowed_patterns {
        if let Some(prefix) = pattern.strip_suffix('*') {
            if normalized.starts_with(prefix) {
                return true;
            }
        } else if normalized == *pattern {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mode::FullDeploymentFile;
    use std::path::PathBuf;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf()
    }

    #[test]
    fn test_r_coh_01_f19_divergent_so_gpu_font_timezone_marks_cohort_invalid() {
        let cohorts_dir = repo_root().join("cohorts");
        let def = load_cohort_definition(&cohorts_dir, "win11-rtx3060-br")
            .expect("definição win11-rtx3060-br deve carregar");

        let valid_obs = HostObservedInventory {
            os_template: def.os_template.clone(),
            gpu_renderer: def.gpu_renderer.clone(),
            driver_version: def.driver_version.clone(),
            fonts_profile: def.fonts_profile.clone(),
            installed_fonts: def.required_fonts.clone(),
            timezone: def.timezone.clone(),
            locale: def.locale.clone(),
            display_scale: def.display_scale,
        };
        let report_ok = validate_cohort_inventory(&def, &valid_obs);
        assert_eq!(report_ok.status, CohortStatus::Active);
        assert!(report_ok.discrepancies.is_empty());

        // Divergência de GPU (datacenter Tesla) + fuso de Tóquio + fonte ausente -> INVALID (F19)
        let mut divergent = valid_obs.clone();
        divergent.gpu_renderer = "NVIDIA Tesla T4".to_string();
        divergent.timezone = "Asia/Tokyo".to_string();
        divergent.installed_fonts.retain(|f| f != "Segoe UI");

        let report_bad = validate_cohort_inventory(&def, &divergent);
        assert_eq!(report_bad.status, CohortStatus::Invalid);
        assert!(report_bad.discrepancies.len() >= 3);
    }

    #[test]
    fn test_cohort_without_json_file_is_rejected_and_r_coh_02_single_cohort() {
        let cohorts_dir = repo_root().join("cohorts");
        let missing = load_cohort_definition(&cohorts_dir, "nonexistent-cohort-999");
        assert!(matches!(
            missing,
            Err(CohortError::DefinitionFileMissing { .. })
        ));

        let profile_id = Uuid::new_v4();
        let c1 = Uuid::new_v4();
        let c2 = Uuid::new_v4();

        // 0 cohorts -> erro
        assert!(assign_profile_to_cohort(&cohorts_dir, profile_id, &[], "win11-rtx3060-br").is_err());
        // 2 cohorts -> erro
        assert!(
            assign_profile_to_cohort(&cohorts_dir, profile_id, &[c1, c2], "win11-rtx3060-br")
                .is_err()
        );
        // Exatamente 1 cohort com .json existente -> OK
        let assigned =
            assign_profile_to_cohort(&cohorts_dir, profile_id, &[c1], "win11-rtx3060-br")
                .expect("atribuição única válida");
        assert_eq!(assigned.cohort_id, c1);
        assert_eq!(assigned.host_id, "host-01");
    }

    #[test]
    fn test_sp05_r2_two_simulated_hosts_hardware_shared_false_across_hosts_and_true_within_host() {
        let deploy_path = repo_root().join("config").join("deployment.yaml");
        let full_cfg = FullDeploymentFile::from_config_file(&deploy_path)
            .expect("config/deployment.yaml deve ser válido sem placeholders");
        let spec = full_cfg.deployment.expect("seção deployment deve existir");
        assert_eq!(spec.operator_country, "BR");
        assert!(!spec.hosts.is_empty());

        // Simula 2 hosts (host-01 com coh-a e coh-b; host-02 com coh-d) conforme R-HW-02 e R-HW-04
        let coh_a = CohortHostBinding {
            cohort_key: "coh-a".to_string(),
            host_id: "host-01".to_string(),
        };
        let coh_b = CohortHostBinding {
            cohort_key: "coh-b".to_string(),
            host_id: "host-01".to_string(),
        };
        let coh_d = CohortHostBinding {
            cohort_key: "coh-d".to_string(),
            host_id: "host-02".to_string(),
        };

        // Entre coh-a (host-01) e coh-d (host-02), hardware_shared DEVE ser false (R-HW-04)
        assert!(!are_cohorts_hardware_shared(&coh_a, &coh_d));
        assert!(!are_cohorts_hardware_shared(&coh_b, &coh_d));
        // Entre coh-a e coh-b no mesmo host-01, hardware_shared é true
        assert!(are_cohorts_hardware_shared(&coh_a, &coh_b));

        let map = evaluate_hardware_shared_by_host(&[coh_a, coh_b, coh_d]);
        assert!(map["coh-a"].hardware_shared_on_host);
        assert!(map["coh-a"].shared_by_peer_cohort["coh-b"]);
        assert!(!map["coh-a"].shared_by_peer_cohort["coh-d"]);

        // coh-d está sozinho no host-02 -> hardware_shared_on_host = false e false para todos os peers
        assert!(!map["coh-d"].hardware_shared_on_host);
        assert!(!map["coh-d"].shared_by_peer_cohort["coh-a"]);
        assert!(!map["coh-d"].shared_by_peer_cohort["coh-b"]);

        // D-17 / R-HW-02: Perfil existente em host-01 não migra para host-02 por padrão
        assert!(matches!(
            validate_profile_host_assignment(Some("host-01"), "host-02", false),
            Err(CohortError::ProfileHostMigrationForbidden { .. })
        ));

        // Migração forçada exige evento 'hardware_changed' e fase 'resfriando' (R-HW-02)
        assert_eq!(
            validate_profile_host_assignment(Some("host-01"), "host-02", true).unwrap(),
            HostMigrationDecision::ForcedMigrationRequiresCooling {
                from_host_id: "host-01".to_string(),
                to_host_id: "host-02".to_string(),
                required_event: "hardware_changed".to_string(),
                target_phase: "resfriando".to_string(),
            }
        );
    }

    #[test]
    fn test_sp18_functional_three_hosts_three_br_cohorts_zero_hardware_sharing() {
        let root = repo_root();
        let deploy_path = root.join("config").join("deployment.yaml");
        let cohorts_dir = root.join("cohorts");

        let full_cfg = FullDeploymentFile::from_config_file(&deploy_path)
            .expect("config/deployment.yaml deve carregar");
        let spec = full_cfg.deployment.expect("bloco deployment deve existir");

        let host_ids: Vec<&str> = spec.hosts.iter().map(|h| h.id.as_str()).collect();
        assert_eq!(host_ids, vec!["host-01", "host-02", "host-03"]);
        assert_eq!(spec.network.groups.len(), 3);

        // Verifica que cada cohort BR carrega e valida seu inventário físico distinto
        let cohort_for_group = |group_id: &str| -> &'static str {
            match group_id {
                "net-a" => "win11-rtx3060-br",
                "net-b" => "win11-rtx4060-br",
                "net-c" => "win11-rx7600-br",
                other => panic!("grupo inesperado: {other}"),
            }
        };

        let mut bindings = Vec::new();
        let mut gpus_seen = HashSet::new();

        for grp in &spec.network.groups {
            let cohort_key = cohort_for_group(&grp.id);
            let def = load_cohort_definition(&cohorts_dir, cohort_key)
                .expect("definição de cohort BR deve existir");
            assert_eq!(def.host_id, grp.host);
            assert_eq!(def.timezone, "America/Sao_Paulo");
            assert_eq!(def.locale, "pt-BR");
            assert!(
                gpus_seen.insert(def.gpu_renderer.clone()),
                "cada host BR deve ter uma GPU física distinta"
            );

            let obs = HostObservedInventory {
                os_template: def.os_template.clone(),
                gpu_renderer: def.gpu_renderer.clone(),
                driver_version: def.driver_version.clone(),
                fonts_profile: def.fonts_profile.clone(),
                installed_fonts: def.required_fonts.clone(),
                timezone: def.timezone.clone(),
                locale: def.locale.clone(),
                display_scale: def.display_scale,
            };
            let inv_report = validate_cohort_inventory(&def, &obs);
            assert_eq!(inv_report.status, CohortStatus::Active);

            bindings.push(NetworkGroupHostBinding {
                group_id: grp.id.clone(),
                cohort_key: cohort_key.to_string(),
                host_id: grp.host.clone(),
                max_channels: def.max_profiles as usize,
            });
        }

        let report_map = validate_deployment_multi_host_isolation(
            &cohorts_dir,
            &bindings,
            HardwareIsolationPolicy::RequireZeroHardwareShareAcrossGroups,
        )
        .expect("topologia de 3 hosts dedicados deve passar com zero hardware sharing");

        for group_id in ["net-a", "net-b", "net-c"] {
            let rep = &report_map[group_id];
            assert!(!rep.hardware_shared_with_other_group);
            assert!(!rep.hardware_shared_across_groups);
            assert!(rep.warnings.is_empty());
            for shared in rep.shared_by_peer_group.values() {
                assert!(!*shared);
            }
        }
    }

    #[test]
    fn test_sp18_security_policy_enforces_zero_hardware_sharing_and_warns_on_single_host() {
        let cohorts_dir = repo_root().join("cohorts");

        let shared_bindings = vec![
            NetworkGroupHostBinding {
                group_id: "net-a".to_string(),
                cohort_key: "win11-rtx3060-br".to_string(),
                host_id: "host-01".to_string(),
                max_channels: 5,
            },
            NetworkGroupHostBinding {
                group_id: "net-b".to_string(),
                cohort_key: "win11-rtx3060-br".to_string(),
                host_id: "host-01".to_string(),
                max_channels: 5,
            },
            NetworkGroupHostBinding {
                group_id: "net-c".to_string(),
                cohort_key: "win11-rx7600-br".to_string(),
                host_id: "host-03".to_string(),
                max_channels: 5,
            },
        ];

        // 1. RequireZeroHardwareShareAcrossGroups bloqueia compartilhamento fail-closed
        let forbidden = validate_deployment_multi_host_isolation(
            &cohorts_dir,
            &shared_bindings,
            HardwareIsolationPolicy::RequireZeroHardwareShareAcrossGroups,
        );
        assert_eq!(
            forbidden,
            Err(CohortError::HardwareSharingAcrossGroupsForbidden {
                group_a: "net-a".to_string(),
                group_b: "net-b".to_string(),
                shared_host_id: "host-01".to_string(),
            })
        );

        // 2. WarnOnSharedHost permite mas marca hardware_shared_with_other_group = true e emite warning
        let warned = validate_deployment_multi_host_isolation(
            &cohorts_dir,
            &shared_bindings,
            HardwareIsolationPolicy::WarnOnSharedHost,
        )
        .expect("WarnOnSharedHost deve retornar relatório com alerta");

        assert!(warned["net-a"].hardware_shared_with_other_group);
        assert!(warned["net-a"].shared_by_peer_group["net-b"]);
        assert!(!warned["net-a"].shared_by_peer_group["net-c"]);
        assert!(!warned["net-a"].warnings.is_empty());

        assert!(warned["net-b"].hardware_shared_with_other_group);
        assert!(!warned["net-b"].warnings.is_empty());

        assert!(!warned["net-c"].hardware_shared_with_other_group);
        assert!(warned["net-c"].warnings.is_empty());

        // 3. Mismatch entre host do grupo e host do cohort é bloqueado
        let mismatched = vec![NetworkGroupHostBinding {
            group_id: "net-b".to_string(),
            cohort_key: "win11-rtx3060-br".to_string(),
            host_id: "host-02".to_string(),
            max_channels: 5,
        }];
        assert_eq!(
            validate_deployment_multi_host_isolation(
                &cohorts_dir,
                &mismatched,
                HardwareIsolationPolicy::RequireZeroHardwareShareAcrossGroups,
            ),
            Err(CohortError::CohortHostMismatchWithGroup {
                group_id: "net-b".to_string(),
                group_host_id: "host-02".to_string(),
                cohort_key: "win11-rtx3060-br".to_string(),
                cohort_host_id: "host-01".to_string(),
            })
        );
    }

    #[test]
    fn test_sp18_stress_30_concurrent_profiles_across_16_threads_and_3_hosts() {
        use std::sync::Arc;
        use std::thread;

        let cohorts_dir = Arc::new(repo_root().join("cohorts"));
        let bindings = Arc::new(vec![
            NetworkGroupHostBinding {
                group_id: "net-a".to_string(),
                cohort_key: "win11-rtx3060-br".to_string(),
                host_id: "host-01".to_string(),
                max_channels: 10,
            },
            NetworkGroupHostBinding {
                group_id: "net-b".to_string(),
                cohort_key: "win11-rtx4060-br".to_string(),
                host_id: "host-02".to_string(),
                max_channels: 10,
            },
            NetworkGroupHostBinding {
                group_id: "net-c".to_string(),
                cohort_key: "win11-rx7600-br".to_string(),
                host_id: "host-03".to_string(),
                max_channels: 10,
            },
        ]);

        let mut handles = Vec::new();
        for tid in 0..16usize {
            let dir = Arc::clone(&cohorts_dir);
            let b = Arc::clone(&bindings);
            handles.push(thread::spawn(move || {
                for slot in 0..30usize {
                    let target = &b[(tid + slot) % b.len()];
                    let profile_id = Uuid::new_v4();
                    let cohort_id = Uuid::new_v4();
                    let assigned =
                        assign_profile_to_cohort(&dir, profile_id, &[cohort_id], &target.cohort_key)
                            .expect("atribuição concorrente deve ter sucesso");
                    assert_eq!(assigned.host_id, target.host_id);

                    let decision =
                        validate_profile_host_assignment(Some(&assigned.host_id), &target.host_id, false)
                            .expect("permanência no mesmo host permitida");
                    assert_eq!(
                        decision,
                        HostMigrationDecision::AllowedSameHost {
                            host_id: target.host_id.clone()
                        }
                    );
                }

                let rep = validate_deployment_multi_host_isolation(
                    &dir,
                    &b,
                    HardwareIsolationPolicy::RequireZeroHardwareShareAcrossGroups,
                )
                .expect("isolamento multi-host concorrente deve ser determinístico");
                assert!(!rep["net-a"].hardware_shared_with_other_group);
                assert!(!rep["net-b"].hardware_shared_with_other_group);
                assert!(!rep["net-c"].hardware_shared_with_other_group);
            }));
        }

        for h in handles {
            h.join().expect("thread de estresse SP-18 não deve entrar em pânico");
        }
    }

    #[test]
    fn test_sp18_chaos_host02_outage_blocks_silent_fallback_to_host01() {
        // Simula queda do host-02 e tentativa de realocar silenciosamente canais de net-b para host-01
        let silent_migration = validate_profile_host_assignment(Some("host-02"), "host-01", false);
        assert_eq!(
            silent_migration,
            Err(CohortError::ProfileHostMigrationForbidden {
                from_host_id: "host-02".to_string(),
                to_host_id: "host-01".to_string(),
            })
        );

        // Tentativa de apontar net-b para host-01 onde net-a já opera falha fechado
        let fallback_bindings = vec![
            NetworkGroupHostBinding {
                group_id: "net-a".to_string(),
                cohort_key: "win11-rtx3060-br".to_string(),
                host_id: "host-01".to_string(),
                max_channels: 5,
            },
            NetworkGroupHostBinding {
                group_id: "net-b".to_string(),
                cohort_key: "win11-rtx3060-br".to_string(),
                host_id: "host-01".to_string(),
                max_channels: 5,
            },
            NetworkGroupHostBinding {
                group_id: "net-c".to_string(),
                cohort_key: "win11-rx7600-br".to_string(),
                host_id: "host-03".to_string(),
                max_channels: 5,
            },
        ];

        let fallback_res = evaluate_network_group_hardware_isolation(
            &fallback_bindings,
            HardwareIsolationPolicy::RequireZeroHardwareShareAcrossGroups,
        );
        assert_eq!(
            fallback_res,
            Err(CohortError::HardwareSharingAcrossGroupsForbidden {
                group_a: "net-a".to_string(),
                group_b: "net-b".to_string(),
                shared_host_id: "host-01".to_string(),
            })
        );
    }
}
