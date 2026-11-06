use antidetect_core::cohort::CohortDefinition;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vault::{ChaCha20Rng, SecretSeed};

/// Sinais de tela variáveis por perfil (§3.1 / §4.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScreenSignals {
    pub width: u32,
    pub height: u32,
    pub avail_height: u32,
    pub pixel_ratio: f64,
}

/// Sinais variáveis gerados deterministicamente por perfil (R-FP-03).
/// Sinais constantes (GPU, fontes, fuso, locale, SO) NUNCA são gerados aqui — vêm do cohort.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VaryingSignals {
    pub screen: ScreenSignals,
    pub hardware_concurrency: u32,
    pub device_memory: u32,
}

/// Sinais constantes herdados diretamente do `CohortDefinition` sem modificação (R-FP-03).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CohortConstantSignals {
    pub cohort_key: String,
    pub os_template: String,
    pub gpu_renderer: String,
    pub driver_version: String,
    pub fonts_profile: String,
    pub timezone: String,
    pub locale: String,
    pub canvas_noise_budget: u8,
    pub audio_noise_budget: u8,
}

impl CohortConstantSignals {
    /// Extrai os sinais constantes reais do cohort com orçamento de ruído igual a zero (§7.3 / R-FP-03).
    pub fn from_cohort(cohort: &CohortDefinition) -> Self {
        Self {
            cohort_key: cohort.cohort_key.clone(),
            os_template: cohort.os_template.clone(),
            gpu_renderer: cohort.gpu_renderer.clone(),
            driver_version: cohort.driver_version.clone(),
            fonts_profile: cohort.fonts_profile.clone(),
            timezone: cohort.timezone.clone(),
            locale: cohort.locale.clone(),
            canvas_noise_budget: 0,
            audio_noise_budget: 0,
        }
    }
}

/// Fingerprint completo composto pelos sinais constantes do cohort e pelos sinais variáveis gerados pela seed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfileFingerprint {
    pub version: u32,
    pub constants: CohortConstantSignals,
    pub varying: VaryingSignals,
    pub checksum: String,
}

/// Visão pública segura do fingerprint retornada pela API (nunca contém a seed — R-SEC-05).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublicFingerprintView {
    pub version: u32,
    pub checksum: String,
    pub varying: VaryingSignals,
}

impl ProfileFingerprint {
    /// Converte para a visão pública que expõe apenas `checksum` e `varying` (R-SEC-05).
    pub fn to_public_view(&self) -> PublicFingerprintView {
        PublicFingerprintView {
            version: self.version,
            checksum: self.checksum.clone(),
            varying: self.varying.clone(),
        }
    }
}

/// Pares coerentes de `(width, height, taskbar_px, allowed_pixel_ratios)` que satisfazem o Grafo C.
const COHERENT_SCREEN_PROFILES: &[(u32, u32, &[u32], &[f64])] = &[
    (1920, 1080, &[40, 48], &[1.0, 1.25]),
    (2560, 1440, &[40, 48], &[1.0, 1.25, 1.5]),
    (1536, 864, &[40, 48], &[1.25]),
    (1366, 768, &[40], &[1.0]),
    (3840, 2160, &[48, 60], &[1.5, 2.0]),
];

/// Pares coerentes de `(hardware_concurrency, device_memory)` que satisfazem o Grafo C.
const COHERENT_HW_PROFILES: &[(u32, u32)] = &[
    (4, 8),
    (6, 8),
    (8, 8),
    (8, 16),
    (12, 16),
    (16, 16),
    (4, 4),
];

/// Calcula o checksum SHA-256 canônico do conjunto `(constants, varying, version)`.
pub fn compute_fingerprint_checksum(
    version: u32,
    constants: &CohortConstantSignals,
    varying: &VaryingSignals,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("v{version}|").as_bytes());
    hasher.update(constants.cohort_key.as_bytes());
    hasher.update(b"|");
    hasher.update(constants.os_template.as_bytes());
    hasher.update(b"|");
    hasher.update(constants.gpu_renderer.as_bytes());
    hasher.update(b"|");
    hasher.update(constants.driver_version.as_bytes());
    hasher.update(b"|");
    hasher.update(constants.fonts_profile.as_bytes());
    hasher.update(b"|");
    hasher.update(constants.timezone.as_bytes());
    hasher.update(b"|");
    hasher.update(constants.locale.as_bytes());
    hasher.update(b"|");
    hasher.update([constants.canvas_noise_budget, constants.audio_noise_budget]);
    hasher.update(b"|");
    hasher.update(
        format!(
            "{}x{}x{}@{:.2}|cores={}|mem={}",
            varying.screen.width,
            varying.screen.height,
            varying.screen.avail_height,
            varying.screen.pixel_ratio,
            varying.hardware_concurrency,
            varying.device_memory
        )
        .as_bytes(),
    );
    hex::encode(hasher.finalize())
}

/// Gera deterministicamente o fingerprint de um perfil usando ChaCha20 semeado (R-FP-01, R-FP-03).
/// Nenhum sinal constante é inventado: todos os sinais constantes vêm de `cohort`.
pub fn generate_fingerprint(
    seed: &SecretSeed,
    cohort: &CohortDefinition,
    version: u32,
) -> ProfileFingerprint {
    let mut rng = ChaCha20Rng::from_seed(seed, &version.to_le_bytes());

    let screen_idx = rng.gen_index(COHERENT_SCREEN_PROFILES.len());
    let (width, height, taskbars, dprs) = COHERENT_SCREEN_PROFILES[screen_idx];
    let taskbar = taskbars[rng.gen_index(taskbars.len())];
    let pixel_ratio = dprs[rng.gen_index(dprs.len())];

    let hw_idx = rng.gen_index(COHERENT_HW_PROFILES.len());
    let (hardware_concurrency, device_memory) = COHERENT_HW_PROFILES[hw_idx];

    let varying = VaryingSignals {
        screen: ScreenSignals {
            width,
            height,
            avail_height: height - taskbar,
            pixel_ratio,
        },
        hardware_concurrency,
        device_memory,
    };

    let constants = CohortConstantSignals::from_cohort(cohort);
    let checksum = compute_fingerprint_checksum(version, &constants, &varying);

    ProfileFingerprint {
        version,
        constants,
        varying,
        checksum,
    }
}
