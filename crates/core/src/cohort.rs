use std::collections::HashSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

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

/// Definição normativa de cohort carregada de `cohorts/*.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CohortDefinition {
    pub cohort_key: String,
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
}

/// Erros de carregamento e validação de cohort e orçamento de integridade.
#[derive(Debug, Error)]
pub enum CohortError {
    #[error("definição de cohort '{cohort_key}' não encontrada em {path}: cohort sem cohorts/*.json não é permitido")]
    DefinitionFileMissing { cohort_key: String, path: String },

    #[error("erro ao ler ou parsear definição de cohort '{cohort_key}': {reason}")]
    InvalidDefinitionFormat { cohort_key: String, reason: String },

    #[error("perfil {0} deve pertencer a exatamente um cohort válido (R-COH-02)")]
    MissingOrInvalidCohortAssignment(Uuid),

    #[error("erro ao ler Apêndice B da arquitetura em {path}: {reason}")]
    AppendixBReadError { path: String, reason: String },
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
    let _def = load_cohort_definition(cohorts_dir, cohort_key)?;
    Ok(ProfileCohortAssignment {
        profile_id,
        cohort_id: cohort_ids[0],
        cohort_key: cohort_key.to_string(),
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

/// Verifica se um caminho de arquivo modificado em um patch do Chromium é permitido
/// pelos padrões extraídos do Apêndice B (R-BLD-03 / F18).
pub fn is_patch_path_allowed(file_path: &str, allowed_patterns: &[String]) -> bool {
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
    }
}
