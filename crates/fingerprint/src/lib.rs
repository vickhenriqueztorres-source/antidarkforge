//! Geração determinística de fingerprint por seed (ChaCha20), validação pelo Grafo `C` versionado e deriva controlada.

pub mod drift;
pub mod generate;
pub mod validate;

use serde::{Deserialize, Serialize};

use crate::generate::ProfileFingerprint;

/// Limiar mínimo de dissimilaridade dentro do mesmo cohort (`L_intra` — Invariante I3, §2.5).
pub const L_INTRA_THRESHOLD: f64 = 0.15;

/// Limiar mínimo de dissimilaridade entre cohorts distintos (`L_inter > L_intra` — Invariante I3, §2.5).
pub const L_INTER_THRESHOLD: f64 = 0.65;

/// Sinais fora de controle que obrigatoriamente acompanham toda métrica de dissimilaridade (§2.4.1 / R-EPI-04).
pub const UNCONTROLLED_SIGNALS_ANNEX: &[&str] = &[
    "Grafo de contas (e-mail, telefone, pagamento, AdSense - §17.3)",
    "Conteúdo e metadados (títulos, thumbnails, roteiro, voz, edição - §17.3)",
    "Reputação histórica do IP (§6.1)",
    "Histórico anterior do perfil",
    "Microarquitetura de CPU e timing compartilhado por host (§3.1)",
    "Mecanismos de integridade do cliente não documentados publicamente (§5.3)",
];

/// Relatório epistêmico de dissimilaridade entre dois perfis (R-EPI-01..04, Invariante I3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DissimilarityMeasurement {
    pub is_proxy_metric_only: bool,
    pub same_cohort: bool,
    pub distance: f64,
    pub threshold_applied: f64,
    pub passes_threshold: bool,
    pub uncontrolled_signals_annex: Vec<String>,
}

/// Calcula a distância normalizada `[0.0, 1.0]` entre dois fingerprints considerando:
/// - Peso 0.60 para os sinais constantes de ambiente/cohort (GPU, SO, fontes, fuso, locale)
/// - Peso 0.40 para os sinais variáveis de perfil (`screen`, `pixel_ratio`, `hardware_concurrency`, `device_memory`)
pub fn measure_dissimilarity(
    a: &ProfileFingerprint,
    b: &ProfileFingerprint,
) -> DissimilarityMeasurement {
    let same_cohort = a.constants.cohort_key == b.constants.cohort_key;

    let mut env_diff: f64 = 0.0;
    if a.constants.gpu_renderer != b.constants.gpu_renderer {
        env_diff += 0.25;
    }
    if a.constants.timezone != b.constants.timezone {
        env_diff += 0.15;
    }
    if a.constants.locale != b.constants.locale {
        env_diff += 0.10;
    }
    if a.constants.fonts_profile != b.constants.fonts_profile {
        env_diff += 0.10;
    }

    let mut var_diff: f64 = 0.0;
    if a.varying.screen.width != b.varying.screen.width
        || a.varying.screen.height != b.varying.screen.height
    {
        var_diff += 0.16;
    }
    if (a.varying.screen.pixel_ratio - b.varying.screen.pixel_ratio).abs() > 0.001 {
        var_diff += 0.08;
    }
    if a.varying.hardware_concurrency != b.varying.hardware_concurrency {
        var_diff += 0.08;
    }
    if a.varying.device_memory != b.varying.device_memory {
        var_diff += 0.08;
    }

    let distance = (env_diff + var_diff).clamp(0.0, 1.0);
    let threshold_applied = if same_cohort {
        L_INTRA_THRESHOLD
    } else {
        L_INTER_THRESHOLD
    };

    DissimilarityMeasurement {
        is_proxy_metric_only: true,
        same_cohort,
        distance,
        threshold_applied,
        passes_threshold: distance >= threshold_applied,
        uncontrolled_signals_annex: UNCONTROLLED_SIGNALS_ANNEX
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    }
}

/// Retorna o identificador do crate.
pub fn crate_id() -> &'static str {
    "fingerprint"
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use antidetect_core::cohort::load_cohort_definition;
    use chrono::{Duration, Utc};
    use uuid::Uuid;
    use vault::SecretSeed;

    use crate::drift::{
        apply_planned_drift, propose_varying_drift, DriftError, DriftEventType, DriftPlanEntry,
    };
    use crate::generate::{generate_fingerprint, ScreenSignals, VaryingSignals};
    use crate::validate::{validate_fingerprint_graph, CoherenceGraphTable};

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf()
    }

    #[test]
    fn test_bootstrap_fingerprint() {
        assert_eq!(crate_id(), "fingerprint");
    }

    #[test]
    fn test_r_fp_01_same_seed_produces_identical_checksum_in_100_runs_and_r_fp_03_only_varying() {
        let cohorts_dir = repo_root().join("cohorts");
        let cohort = load_cohort_definition(&cohorts_dir, "win11-rtx3060-br")
            .expect("cohort win11-rtx3060-br");
        let seed = SecretSeed::from_bytes([0x42u8; 32]);

        let first = generate_fingerprint(&seed, &cohort, 1);
        for _ in 0..100 {
            let next = generate_fingerprint(&seed, &cohort, 1);
            assert_eq!(
                first.checksum, next.checksum,
                "R-FP-01: mesma seed deve produzir exatamente o mesmo checksum em 100 execuções"
            );
            assert_eq!(first.varying, next.varying);
        }

        // R-FP-03: Sinais constantes vêm 100% do cohort e orçamento de ruído = 0
        assert_eq!(first.constants.gpu_renderer, cohort.gpu_renderer);
        assert_eq!(first.constants.fonts_profile, cohort.fonts_profile);
        assert_eq!(first.constants.timezone, cohort.timezone);
        assert_eq!(first.constants.canvas_noise_budget, 0);
        assert_eq!(first.constants.audio_noise_budget, 0);

        // R-SEC-05: Visão pública devolve apenas checksum e varying, jamais a seed
        let pub_view = first.to_public_view();
        let serialized = serde_json::to_string(&pub_view).unwrap();
        assert!(!serialized.contains(&hex::encode([0x42u8; 32])));
        assert_eq!(pub_view.checksum, first.checksum);
    }

    #[test]
    fn test_r_fp_10_100_percent_generated_profiles_pass_preflight_validator_and_contradictions_rejected()
    {
        let cohorts_dir = repo_root().join("cohorts");
        let cohort = load_cohort_definition(&cohorts_dir, "win11-rtx3060-br").unwrap();
        let graph = CoherenceGraphTable::default_v3();

        // 100 perfis gerados com seeds distintas -> 100% aprovados no pré-voo (R-FP-10)
        for i in 0u8..100u8 {
            let mut raw = [0u8; 32];
            raw[0] = i;
            raw[31] = i.wrapping_mul(17);
            let seed = SecretSeed::from_bytes(raw);
            let fp = generate_fingerprint(&seed, &cohort, 1);
            let res = validate_fingerprint_graph(&graph, &fp, Some("America/Sao_Paulo"));
            assert!(
                res.approved,
                "R-FP-10: perfil gerado {i} falhou no pré-voo: {:?}",
                res.violations
            );
        }

        // Testa as 3 regras do Grafo C rejeitando conjuntos contraditórios:
        let base_seed = SecretSeed::from_bytes([0x11u8; 32]);
        let mut bad_fp = generate_fingerprint(&base_seed, &cohort, 1);

        // Regra 1 (C-R1): fuso do cohort (America/Sao_Paulo) × IP geo (Europe/London)
        let r1 = validate_fingerprint_graph(&graph, &bad_fp, Some("Europe/London"));
        assert!(!r1.approved);
        assert!(r1.violations.iter().any(|v| v.rule_id == "C-R1"));

        // Regra 2 (C-R2): resolução 3840x2160 com DPR 1.0 e avail_height == height (VM)
        bad_fp.varying.screen = ScreenSignals {
            width: 3840,
            height: 2160,
            avail_height: 2160,
            pixel_ratio: 1.0,
        };
        let r2 = validate_fingerprint_graph(&graph, &bad_fp, Some("America/Sao_Paulo"));
        assert!(!r2.approved);
        assert!(r2.violations.iter().any(|v| v.rule_id == "C-R2"));

        // Regra 3 (C-R3): 16 núcleos com apenas 4 GB de RAM
        bad_fp.varying.hardware_concurrency = 16;
        bad_fp.varying.device_memory = 4;
        let r3 = validate_fingerprint_graph(&graph, &bad_fp, Some("America/Sao_Paulo"));
        assert!(!r3.approved);
        assert!(r3.violations.iter().any(|v| v.rule_id == "C-R3"));
    }

    #[test]
    fn test_r_fp_11_f11_unplanned_drift_triggers_incident_and_r_drv_02_forbids_constant_mutation() {
        let cohorts_dir = repo_root().join("cohorts");
        let cohort = load_cohort_definition(&cohorts_dir, "win11-rtx3060-br").unwrap();
        let seed = SecretSeed::from_bytes([0x99u8; 32]);
        let profile_id = Uuid::new_v4();

        let current = generate_fingerprint(&seed, &cohort, 1);
        let next_varying = VaryingSignals {
            screen: ScreenSignals {
                width: 2560,
                height: 1440,
                avail_height: 1392,
                pixel_ratio: 1.25,
            },
            hardware_concurrency: 12,
            device_memory: 16,
        };
        let proposed = propose_varying_drift(&current, 2, next_varying);

        let now = Utc::now();

        // 1. Mudança de fingerprint sem evento no drift_plan -> Incidente F11 (R-FP-11)
        let err_unplanned = apply_planned_drift(&current, &proposed, &[], profile_id, now)
            .expect_err("deve bloquear drift sem evento");
        match err_unplanned {
            DriftError::UnplannedDriftDetected(inc) => {
                assert_eq!(inc.failure_code, "F11");
                assert!(inc.profile_frozen);
                assert_eq!(inc.profile_id, profile_id);
            }
            other => panic!("esperado UnplannedDriftDetected, obtido: {other:?}"),
        }

        // 2. Com evento válido na janela -> aprovado (R-DRV-01)
        let plan_entry = DriftPlanEntry::new_checked(
            profile_id,
            DriftEventType::Resolution,
            now - Duration::hours(1),
            now + Duration::hours(1),
            1,
            2,
            "upgrade de monitor planejado semestral".to_string(),
            "operator-01".to_string(),
        )
        .expect("janela e versão válidas");

        let applied = apply_planned_drift(
            &current,
            &proposed,
            std::slice::from_ref(&plan_entry),
            profile_id,
            now,
        )
        .expect("drift dentro da janela com evento deve aplicar");
        assert_eq!(applied.version, 2);

        // 3. R-DRV-02: Tentativa de alterar sinal constante (ex: timezone ou GPU) falha
        let mut illegal_constant_change = proposed.clone();
        illegal_constant_change.constants.timezone = "Europe/Paris".to_string();
        let err_const = apply_planned_drift(
            &current,
            &illegal_constant_change,
            &[plan_entry],
            profile_id,
            now,
        )
        .expect_err("drift não pode alterar sinal constante");
        assert!(matches!(
            err_const,
            DriftError::ConstantSignalMutationForbidden { .. }
        ));
    }

    #[test]
    fn test_sp06_r3_alt003_rejects_synthetic_x_client_data_and_forged_client_hints() {
        use crate::validate::{
            validate_client_identity_headers, ClientIdentityHeadersObservation,
        };

        // 1. Observação limpa (sem X-Client-Data injetado e com versão idêntica ao binário real) -> aprovada
        let clean_obs = ClientIdentityHeadersObservation {
            binary_chromium_version: "130.0.6723.58".to_string(),
            reported_full_version: "130.0.6723.58".to_string(),
            injected_synthetic_x_client_data: None,
            manual_client_hints_override: false,
        };
        assert!(validate_client_identity_headers(&clean_obs).is_ok());

        // 2. D-20 / R-PAR-03: Injeção de X-Client-Data sintético é rejeitada
        let forged_xcd = ClientIdentityHeadersObservation {
            binary_chromium_version: "130.0.6723.58".to_string(),
            reported_full_version: "130.0.6723.58".to_string(),
            injected_synthetic_x_client_data: Some("CIi2yQEIpbbJAQ==".to_string()),
            manual_client_hints_override: false,
        };
        let err_xcd = validate_client_identity_headers(&forged_xcd)
            .expect_err("D-20: deve rejeitar X-Client-Data sintético");
        assert!(err_xcd.iter().any(|v| v.rule_id == "D-20 / R-PAR-03"));

        // 3. R-FP-17: Override manual de sec-ch-ua / divergência em relação ao binário real é rejeitado
        let forged_ch = ClientIdentityHeadersObservation {
            binary_chromium_version: "130.0.6723.58".to_string(),
            reported_full_version: "131.0.0.0".to_string(),
            injected_synthetic_x_client_data: None,
            manual_client_hints_override: true,
        };
        let err_ch = validate_client_identity_headers(&forged_ch)
            .expect_err("R-FP-17: deve rejeitar override manual de Client Hints");
        assert!(err_ch.iter().any(|v| v.rule_id == "R-FP-17"));
    }
}
