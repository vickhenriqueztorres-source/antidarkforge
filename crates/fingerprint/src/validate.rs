use serde::{Deserialize, Serialize};

use crate::generate::ProfileFingerprint;

/// Regra de coerência entre `screen.*` e `devicePixelRatio` na tabela versionada do Grafo `C` (§4.4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScreenDprRuleRow {
    pub width: u32,
    pub height: u32,
    pub min_taskbar_px: u32,
    pub max_taskbar_px: u32,
    pub allowed_pixel_ratios: Vec<f64>,
}

/// Regra de coerência entre `hardware_concurrency` e `device_memory` na tabela versionada do Grafo `C` (§4.4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareMemoryRuleRow {
    pub hardware_concurrency: u32,
    pub allowed_device_memory_gb: Vec<u32>,
}

/// Tabela versionada do Grafo de Coerência `C` (R-FP-02) contendo exatamente as 3 regras da §4.4.
/// Pode ser carregada/atualizada via JSON sem recompilar o núcleo.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoherenceGraphTable {
    pub graph_version: String,
    /// Regra 1 (§4.4): `timezone` × `IP geolocalizado` — exige correspondência exata quando há geo de saída.
    pub enforce_timezone_vs_ip_geo: bool,
    /// Regra 2 (§4.4): `screen` × `devicePixelRatio` — combinações válidas e não-VM.
    pub screen_dpr_matrix: Vec<ScreenDprRuleRow>,
    /// Regra 3 (§4.4): `hardware_concurrency` × `device_memory` — razões plausíveis de hardware.
    pub hardware_memory_matrix: Vec<HardwareMemoryRuleRow>,
}

impl CoherenceGraphTable {
    /// Retorna a tabela versionada `v3.0` padrão da §4.4.
    pub fn default_v3() -> Self {
        Self {
            graph_version: "3.0.0".to_string(),
            enforce_timezone_vs_ip_geo: true,
            screen_dpr_matrix: vec![
                ScreenDprRuleRow {
                    width: 1920,
                    height: 1080,
                    min_taskbar_px: 36,
                    max_taskbar_px: 72,
                    allowed_pixel_ratios: vec![1.0, 1.25],
                },
                ScreenDprRuleRow {
                    width: 2560,
                    height: 1440,
                    min_taskbar_px: 36,
                    max_taskbar_px: 72,
                    allowed_pixel_ratios: vec![1.0, 1.25, 1.5],
                },
                ScreenDprRuleRow {
                    width: 1536,
                    height: 864,
                    min_taskbar_px: 36,
                    max_taskbar_px: 72,
                    allowed_pixel_ratios: vec![1.25],
                },
                ScreenDprRuleRow {
                    width: 1366,
                    height: 768,
                    min_taskbar_px: 36,
                    max_taskbar_px: 60,
                    allowed_pixel_ratios: vec![1.0],
                },
                ScreenDprRuleRow {
                    width: 3840,
                    height: 2160,
                    min_taskbar_px: 40,
                    max_taskbar_px: 96,
                    allowed_pixel_ratios: vec![1.5, 2.0],
                },
            ],
            hardware_memory_matrix: vec![
                HardwareMemoryRuleRow {
                    hardware_concurrency: 4,
                    allowed_device_memory_gb: vec![4, 8],
                },
                HardwareMemoryRuleRow {
                    hardware_concurrency: 6,
                    allowed_device_memory_gb: vec![8, 16],
                },
                HardwareMemoryRuleRow {
                    hardware_concurrency: 8,
                    allowed_device_memory_gb: vec![8, 16],
                },
                HardwareMemoryRuleRow {
                    hardware_concurrency: 12,
                    allowed_device_memory_gb: vec![16],
                },
                HardwareMemoryRuleRow {
                    hardware_concurrency: 16,
                    allowed_device_memory_gb: vec![16],
                },
            ],
        }
    }
}

/// Violação de aresta do Grafo de Coerência `C`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoherenceViolation {
    pub rule_id: String,
    pub signal_a: String,
    pub signal_b: String,
    pub reason: String,
}

/// Resultado da validação pré-voo sobre o Grafo `C` (I1 / R-FP-10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightValidationResult {
    pub graph_version: String,
    pub approved: bool,
    pub violations: Vec<CoherenceViolation>,
}

/// Valida um `ProfileFingerprint` como conjunto sobre o Grafo `C` versionado (§4.4, R-FP-02, R-FP-03, R-FP-10).
pub fn validate_fingerprint_graph(
    graph: &CoherenceGraphTable,
    fp: &ProfileFingerprint,
    egress_geo_timezone: Option<&str>,
) -> PreflightValidationResult {
    let mut violations = Vec::new();

    // Orçamento de ruído = 0 (R-FP-03)
    if fp.constants.canvas_noise_budget != 0 || fp.constants.audio_noise_budget != 0 {
        violations.push(CoherenceViolation {
            rule_id: "R-FP-03".to_string(),
            signal_a: "canvas_noise_budget".to_string(),
            signal_b: "audio_noise_budget".to_string(),
            reason: "orçamento de ruído de Canvas/Áudio deve ser estritamente zero".to_string(),
        });
    }

    // Regra 1 (§4.4): timezone × IP geolocalizado
    if graph.enforce_timezone_vs_ip_geo {
        if let Some(ip_tz) = egress_geo_timezone {
            if ip_tz != fp.constants.timezone {
                violations.push(CoherenceViolation {
                    rule_id: "C-R1".to_string(),
                    signal_a: format!("timezone={}", fp.constants.timezone),
                    signal_b: format!("ip_geo_timezone={ip_tz}"),
                    reason: "região inconsistente entre fuso do cohort e geolocalização do IP (F12)"
                        .to_string(),
                });
            }
        }
    }

    // Regra 2 (§4.4): screen × devicePixelRatio
    let scr = &fp.varying.screen;
    let matched_screen = graph
        .screen_dpr_matrix
        .iter()
        .find(|r| r.width == scr.width && r.height == scr.height);

    match matched_screen {
        None => {
            violations.push(CoherenceViolation {
                rule_id: "C-R2".to_string(),
                signal_a: format!("screen={}x{}", scr.width, scr.height),
                signal_b: format!("devicePixelRatio={}", scr.pixel_ratio),
                reason: "resolução de tela fora dos modos físicos suportados (suspeita de VM/headless)"
                    .to_string(),
            });
        }
        Some(rule) => {
            let taskbar = scr.height.saturating_sub(scr.avail_height);
            let dpr_ok = rule
                .allowed_pixel_ratios
                .iter()
                .any(|&d| (d - scr.pixel_ratio).abs() < 0.001);
            let avail_ok = scr.avail_height < scr.height
                && taskbar >= rule.min_taskbar_px
                && taskbar <= rule.max_taskbar_px;

            if !dpr_ok || !avail_ok {
                violations.push(CoherenceViolation {
                    rule_id: "C-R2".to_string(),
                    signal_a: format!(
                        "screen={}x{} (avail_height={})",
                        scr.width, scr.height, scr.avail_height
                    ),
                    signal_b: format!("devicePixelRatio={}", scr.pixel_ratio),
                    reason: "combinação incoerente entre resolução, avail_height e devicePixelRatio"
                        .to_string(),
                });
            }
        }
    }

    // Regra 3 (§4.4): hardware_concurrency × device_memory
    let cores = fp.varying.hardware_concurrency;
    let mem = fp.varying.device_memory;
    let matched_hw = graph
        .hardware_memory_matrix
        .iter()
        .find(|r| r.hardware_concurrency == cores);

    let hw_ok = match matched_hw {
        Some(rule) => rule.allowed_device_memory_gb.contains(&mem),
        None => false,
    };

    if !hw_ok {
        violations.push(CoherenceViolation {
            rule_id: "C-R3".to_string(),
            signal_a: format!("hardware_concurrency={cores}"),
            signal_b: format!("device_memory={mem}"),
            reason: "razão improvável entre número de núcleos e memória RAM no Grafo C".to_string(),
        });
    }

    PreflightValidationResult {
        graph_version: graph.graph_version.clone(),
        approved: violations.is_empty(),
        violations,
    }
}

/// Observação dos cabeçalhos de identidade de cliente (`sec-ch-ua`, `User-Agent`, `X-Client-Data`)
/// para validação explícita segundo `ALT-003` (`D-20`, `R-PAR-03`, `R-FP-17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientIdentityHeadersObservation {
    /// Versão exata do binário real compilado/instalado (ex.: `"130.0.6723.58"`).
    pub binary_chromium_version: String,
    /// Versão reportada em `sec-ch-ua-full-version` / `User-Agent`.
    pub reported_full_version: String,
    /// Valor de `X-Client-Data` caso alguém tente injetá-lo sinteticamente fora do mecanismo real de `variations` (`D-20`).
    pub injected_synthetic_x_client_data: Option<String>,
    /// Indica se houve tentativa de sobrescrever `sec-ch-ua` ou `User-Agent` fora do binário real.
    pub manual_client_hints_override: bool,
}

/// Valida que nenhum perfil, patch ou middleware injeta `X-Client-Data` sintético (`D-20`, `R-PAR-03`)
/// nem altera `sec-ch-ua` / `User-Agent` fora do binário real (`R-FP-17`).
pub fn validate_client_identity_headers(
    obs: &ClientIdentityHeadersObservation,
) -> Result<(), Vec<CoherenceViolation>> {
    let mut violations = Vec::new();

    if let Some(ref forged_xcd) = obs.injected_synthetic_x_client_data {
        violations.push(CoherenceViolation {
            rule_id: "D-20 / R-PAR-03".to_string(),
            signal_a: "X-Client-Data".to_string(),
            signal_b: format!("injected={forged_xcd}"),
            reason: "é proibido inventar, fixar ou injetar X-Client-Data sintético; deve vir de variations real ou ficar ausente".to_string(),
        });
    }

    if obs.manual_client_hints_override
        || obs.reported_full_version != obs.binary_chromium_version
    {
        violations.push(CoherenceViolation {
            rule_id: "R-FP-17".to_string(),
            signal_a: format!("binary_version={}", obs.binary_chromium_version),
            signal_b: format!(
                "reported_version={} (manual_override={})",
                obs.reported_full_version, obs.manual_client_hints_override
            ),
            reason: "sec-ch-ua e User-Agent não podem ser alterados fora do binário real".to_string(),
        });
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}
