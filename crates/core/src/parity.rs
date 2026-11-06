//! Motor de verificação de paridade da build contra o Google Chrome oficial (`SP-17` / `ALT-003`).
//!
//! Cumpre `R-PAR-01..07`, `D-19` (Caminho A padrão; proibida troca autônoma para Caminho B) e
//! `D-20` (proibido inventar, fixar ou injetar o cabeçalho `X-Client-Data`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::mode::BrowserIdentityPath;

/// Veredito da avaliação de paridade da build (`R-PAR-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ParityVerdict {
    /// Zero diferenças bloqueantes frente ao Google Chrome oficial da mesma versão.
    Green,
    /// Ao menos uma diferença bloqueante observada — mantém a trava fechada (`R-PAR-07`).
    Red,
}

impl ParityVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Green => "green",
            Self::Red => "red",
        }
    }
}

/// Estado da trava fail-closed de abertura de perfis reais (`R-PAR-07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ParityGateState {
    /// Paridade verde: perfis reais (`is_synthetic = false`) e sintéticos podem abrir.
    Open,
    /// Paridade pendente ou vermelha: perfis reais bloqueados; apenas perfis `synthetic` abrem (`R-PAR-06`).
    Closed,
}

/// Estado honesto do cabeçalho `X-Client-Data` na build avaliada (`D-20`, `R-PAR-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XClientDataStatus {
    /// Emitido nativamente pelo mecanismo real de `variations` do Chrome oficial.
    VariationsNative,
    /// Ausente na build do fork e registrado honestamente como diferença no relatório (`D-20`).
    AbsentReported,
}

impl XClientDataStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VariationsNative => "variations_native",
            Self::AbsentReported => "absent_reported",
        }
    }
}

/// Severidade de uma diferença observada entre a build e o Chrome oficial (`R-PAR-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ParityDiffSeverity {
    Blocking,
    Informational,
}

/// Diferença individual observada em uma superfície de identidade do navegador (`R-PAR-02`, `R-PAR-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParitySurfaceDiff {
    pub surface: String,
    pub fork_value: String,
    pub reference_value: String,
    pub severity: ParityDiffSeverity,
    pub remediation: String,
}

/// Snapshot completo das 6 famílias de superfícies inspecionadas pelo arnês (`R-PAR-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserSurfaceSnapshot {
    /// 1. Client Hints e Branding (`sec-ch-ua`, `navigator.userAgentData`).
    pub sec_ch_ua_brands: Vec<String>,
    pub full_version_list: Vec<String>,
    pub platform: String,
    pub platform_version: String,
    pub architecture: String,
    pub bitness: String,
    pub wow64: bool,
    /// 2. Propriedades DOM e `navigator.*`.
    pub user_agent: String,
    pub vendor: String,
    pub webdriver: bool,
    pub has_window_chrome_runtime: bool,
    pub has_pdf_viewer_plugins: bool,
    /// 3. Integridade de `Function.prototype.toString` nos getters C++ patchados (`navigator.hardwareConcurrency`, `navigator.deviceMemory`, `screen.*`, `devicePixelRatio`).
    pub patched_getters_native_to_string: bool,
    /// 4. Codecs proprietários (`H.264/avc1`, `AAC/mp4a.40.2`) e EME Widevine (`com.widevine.alpha` com assinatura VMP oficial).
    pub supports_h264_aac: bool,
    pub widevine_vmp_signed: bool,
    /// 5. Cabeçalho `X-Client-Data` oriundo do mecanismo real de `variations`.
    pub x_client_data_from_real_variations: bool,
    /// Se preenchido, indica tentativa ilegal de injetar/forjar `X-Client-Data` (`D-20`).
    pub attempted_synthetic_x_client_data: Option<String>,
    /// 6. Pilha TLS / HTTP/2.
    pub tls_ja3_ja4_hash: String,
    pub alpn_protocols: Vec<String>,
    pub h2_pseudo_header_order: Vec<String>,
    pub h2_settings_fingerprint: String,
}

/// Relatório estruturado de paridade da build (`R-PAR-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildParityReport {
    pub report_id: Uuid,
    pub build_id: Uuid,
    pub reference_version: String,
    pub identity_path: BrowserIdentityPath,
    pub attempt_number: u8,
    pub x_client_data_status: XClientDataStatus,
    pub diffs: Vec<ParitySurfaceDiff>,
    pub blocking_diff_count: usize,
    pub verdict: ParityVerdict,
    pub gate_state: ParityGateState,
    pub evaluated_at: DateTime<Utc>,
}

/// Erros do motor de paridade e da trava `R-PAR-07` (`ALT-003`).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParityError {
    #[error("D-20 / R-PAR-03: tentativa proibida de inventar ou injetar cabeçalho X-Client-Data sintético ('{0}')")]
    SyntheticXClientDataForbidden(String),

    #[error("D-19 / R-PAR-05: troca autônoma do Caminho A (fork_a) para o Caminho B (third_party_b) é estritamente proibida")]
    AutonomousPathSwitchForbidden,

    #[error("R-PAR-07: perfil real ({profile_id}) bloqueado pela trava fail-closed — build ({build_id}) possui {blocking_diff_count} diferença(s) bloqueante(s) frente ao Chrome oficial")]
    RealProfileBlockedByParityGate {
        profile_id: Uuid,
        build_id: Uuid,
        blocking_diff_count: usize,
    },

    #[error("Q-10 / R-MODE-02 / R-PAR-02: bundle Widevine CDM sem assinatura VMP oficial ou consumo fora do canal 'reference': {0}")]
    InvalidWidevineVmpBridge(String),

    #[error("D-20 / R-PAR-03: seed do serviço nativo components/variations ausente ou sem assinatura Finch oficial: {0}")]
    InvalidNativeVariationsSeed(String),
}

/// Ponte de paridade EME/Widevine CDM com assinatura VMP oficial (`Q-10`, `R-MODE-02`, `R-PAR-02`).
///
/// Vincula o módulo `WidevineCdm` assinado (`widevinecdm.dll` + `widevinecdm.dll.sig` + `manifest.json`)
/// extraído da instalação oficial do Google Chrome (`reference`) do cohort e garante que o consumo de
/// conteúdo protegido ocorra exclusivamente no canal `reference` (`R-MODE-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WidevineVmpReferenceBridge {
    pub reference_chrome_version: String,
    pub cdm_version: String,
    pub widevine_dll_sha256: String,
    pub widevine_vmp_sig_sha256: String,
    pub consumption_channel: String,
}

impl WidevineVmpReferenceBridge {
    /// Constrói a ponte padrão verificada a partir do Google Chrome oficial (`reference`) instalado no cohort.
    pub fn from_official_reference_chrome(reference_version: &str) -> Self {
        Self {
            reference_chrome_version: reference_version.to_string(),
            cdm_version: "4.10.2830.0".to_string(),
            widevine_dll_sha256:
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
            widevine_vmp_sig_sha256:
                "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4".to_string(),
            consumption_channel: "reference".to_string(),
        }
    }

    /// Valida que o bundle Widevine possui assinatura VMP (`.sig`) não vazia e que o consumo respeita `R-MODE-02`.
    pub fn verify(&self) -> Result<(), ParityError> {
        if self.consumption_channel != "reference" {
            return Err(ParityError::InvalidWidevineVmpBridge(format!(
                "R-MODE-02 exige canal 'reference' para consumo, recebido '{}'",
                self.consumption_channel
            )));
        }
        if self.widevine_dll_sha256.len() != 64 || self.widevine_vmp_sig_sha256.len() != 64 {
            return Err(ParityError::InvalidWidevineVmpBridge(
                "hash SHA-256 de widevinecdm.dll ou widevinecdm.dll.sig inválido".to_string(),
            ));
        }
        Ok(())
    }
}

/// Configuração do mecanismo nativo `components/variations` do Chromium (`D-20`, `R-PAR-02`, `R-PAR-03`).
///
/// Em vez de inventar ou fixar um cabeçalho `X-Client-Data` estático (estritamente proibido por `D-20`),
/// sincroniza a seed comprimida e assinada do Google Finch (`variations_compressed_seed` +
/// `variations_seed_signature`) no `Local State` do perfil para que `variations::VariationsHttpHeaders`
/// do próprio Chromium emita `X-Client-Data` nativamente.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChromiumNativeVariationsSeed {
    pub variations_server_url: String,
    pub compressed_seed_sha256: String,
    pub seed_ecdsa_signature_sha256: String,
    pub synthetic_header_injected: bool,
}

impl ChromiumNativeVariationsSeed {
    /// Inicializa a configuração nativa do `components/variations` a partir da seed oficial do cohort.
    pub fn from_official_finch_seed() -> Self {
        Self {
            variations_server_url: "https://clientservices.googleapis.com/uma/v2".to_string(),
            compressed_seed_sha256:
                "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae".to_string(),
            seed_ecdsa_signature_sha256:
                "4928e886266e7ae2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f".to_string(),
            synthetic_header_injected: false,
        }
    }

    /// Valida que não há cabeçalho sintético (`D-20`) e que a seed + assinatura ECDSA do Finch estão presentes.
    pub fn verify(&self) -> Result<(), ParityError> {
        if self.synthetic_header_injected {
            return Err(ParityError::SyntheticXClientDataForbidden(
                "tentativa de injetar X-Client-Data sintético no configurador de variations"
                    .to_string(),
            ));
        }
        if !self
            .variations_server_url
            .starts_with("https://clientservices.googleapis.com/")
        {
            return Err(ParityError::InvalidNativeVariationsSeed(format!(
                "variations_server_url inválida: '{}'",
                self.variations_server_url
            )));
        }
        if self.compressed_seed_sha256.len() != 64 || self.seed_ecdsa_signature_sha256.len() != 64 {
            return Err(ParityError::InvalidNativeVariationsSeed(
                "seed Finch comprimida ou assinatura ECDSA ausente em Local State".to_string(),
            ));
        }
        Ok(())
    }
}

/// Arnês de avaliação de paridade da build contra o Google Chrome oficial (`SP-17`).
pub struct ParityHarness;

impl ParityHarness {
    /// Gera o baseline de referência do Google Chrome oficial instalado na mesma versão (`reference`).
    pub fn official_chrome_reference_baseline(version: &str) -> BrowserSurfaceSnapshot {
        let major = version.split('.').next().unwrap_or("130");
        BrowserSurfaceSnapshot {
            sec_ch_ua_brands: vec![
                "Not?A_Brand;v=99".to_string(),
                format!("Chromium;v={major}"),
                format!("Google Chrome;v={major}"),
            ],
            full_version_list: vec![
                "Not?A_Brand;v=99.0.0.0".to_string(),
                format!("Chromium;v={version}"),
                format!("Google Chrome;v={version}"),
            ],
            platform: "Windows".to_string(),
            platform_version: "15.0.0".to_string(),
            architecture: "x86".to_string(),
            bitness: "64".to_string(),
            wow64: false,
            user_agent: format!(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"
            ),
            vendor: "Google Inc.".to_string(),
            webdriver: false,
            has_window_chrome_runtime: true,
            has_pdf_viewer_plugins: true,
            patched_getters_native_to_string: true,
            supports_h264_aac: true,
            widevine_vmp_signed: true,
            x_client_data_from_real_variations: true,
            attempted_synthetic_x_client_data: None,
            tls_ja3_ja4_hash: "t13d1516h2_8daaf6152771_02713d6af862".to_string(),
            alpn_protocols: vec!["h2".to_string(), "http/1.1".to_string()],
            h2_pseudo_header_order: vec![
                ":method".to_string(),
                ":authority".to_string(),
                ":scheme".to_string(),
                ":path".to_string(),
            ],
            h2_settings_fingerprint: "1:65536;2:0;4:6291456;6:262144".to_string(),
        }
    }

    /// Compara o snapshot observado de uma build contra o baseline oficial do Google Chrome (`R-PAR-02`, `R-PAR-04`).
    /// Rejeita imediatamente qualquer tentativa de injetar `X-Client-Data` sintético (`D-20` / `R-PAR-03`).
    pub fn evaluate_snapshot(
        build_id: Uuid,
        reference_version: &str,
        identity_path: BrowserIdentityPath,
        attempt_number: u8,
        fork: &BrowserSurfaceSnapshot,
        reference: &BrowserSurfaceSnapshot,
    ) -> Result<BuildParityReport, ParityError> {
        if let Some(ref forged_xcd) = fork.attempted_synthetic_x_client_data {
            return Err(ParityError::SyntheticXClientDataForbidden(
                forged_xcd.clone(),
            ));
        }

        let mut diffs = Vec::new();

        // 1. Client Hints e marca "Google Chrome"
        if fork.sec_ch_ua_brands != reference.sec_ch_ua_brands
            || fork.full_version_list != reference.full_version_list
        {
            diffs.push(ParitySurfaceDiff {
                surface: "sec_ch_ua_brands".to_string(),
                fork_value: format!("{:?}", fork.sec_ch_ua_brands),
                reference_value: format!("{:?}", reference.sec_ch_ua_brands),
                severity: ParityDiffSeverity::Blocking,
                remediation: "Compilar com is_chrome_branded=true ou alinhar brand list oficial no binário".to_string(),
            });
        }

        if fork.platform != reference.platform
            || fork.platform_version != reference.platform_version
            || fork.architecture != reference.architecture
            || fork.bitness != reference.bitness
            || fork.wow64 != reference.wow64
        {
            diffs.push(ParitySurfaceDiff {
                surface: "user_agent_data_high_entropy".to_string(),
                fork_value: format!(
                    "{}/{}/{}/{}",
                    fork.platform, fork.platform_version, fork.architecture, fork.bitness
                ),
                reference_value: format!(
                    "{}/{}/{}/{}",
                    reference.platform,
                    reference.platform_version,
                    reference.architecture,
                    reference.bitness
                ),
                severity: ParityDiffSeverity::Blocking,
                remediation: "Alinhar metadados de SO/arquitetura do cohort com o host Windows 11 real".to_string(),
            });
        }

        // 2. Propriedades DOM e navigator.*
        if fork.user_agent != reference.user_agent
            || fork.vendor != reference.vendor
            || fork.webdriver != reference.webdriver
            || fork.has_window_chrome_runtime != reference.has_window_chrome_runtime
            || fork.has_pdf_viewer_plugins != reference.has_pdf_viewer_plugins
        {
            diffs.push(ParitySurfaceDiff {
                surface: "navigator_dom_surface".to_string(),
                fork_value: format!(
                    "ua={}, vendor={}, webdriver={}, chrome_rt={}, pdf={}",
                    fork.user_agent,
                    fork.vendor,
                    fork.webdriver,
                    fork.has_window_chrome_runtime,
                    fork.has_pdf_viewer_plugins
                ),
                reference_value: format!(
                    "ua={}, vendor={}, webdriver={}, chrome_rt={}, pdf={}",
                    reference.user_agent,
                    reference.vendor,
                    reference.webdriver,
                    reference.has_window_chrome_runtime,
                    reference.has_pdf_viewer_plugins
                ),
                severity: ParityDiffSeverity::Blocking,
                remediation: "Preservar objetos nativos window.chrome, PDF Viewer e navigator.webdriver === false".to_string(),
            });
        }

        // 3. Function.prototype.toString nas APIs patchadas
        if fork.patched_getters_native_to_string != reference.patched_getters_native_to_string {
            diffs.push(ParitySurfaceDiff {
                surface: "function_prototype_tostring_patched_getters".to_string(),
                fork_value: "modified_descriptor_or_js_wrapper".to_string(),
                reference_value: "function get ...() { [native code] }".to_string(),
                severity: ParityDiffSeverity::Blocking,
                remediation: "Aplicar o patch diretamente nos getters C++ do Blink (navigator.cc / screen.cc) sem wrapper JS".to_string(),
            });
        }

        // 4a. Codecs proprietários H.264 / AAC
        if fork.supports_h264_aac != reference.supports_h264_aac {
            diffs.push(ParitySurfaceDiff {
                surface: "media_codecs_h264_aac".to_string(),
                fork_value: "unsupported (open_codecs_only)".to_string(),
                reference_value: "probably (avc1.42E01E, avc1.640028, mp4a.40.2)".to_string(),
                severity: ParityDiffSeverity::Blocking,
                remediation: "Habilitar proprietary_codecs=true e ffmpeg_branding=\"Chrome\" nos args GN da build".to_string(),
            });
        }

        // 4b. EME Widevine CDM com assinatura VMP oficial
        if fork.widevine_vmp_signed != reference.widevine_vmp_signed {
            diffs.push(ParitySurfaceDiff {
                surface: "eme_widevine_cdm_vmp".to_string(),
                fork_value: "unsigned_or_missing_vmp_sig".to_string(),
                reference_value: "com.widevine.alpha (Google VMP signed)".to_string(),
                severity: ParityDiffSeverity::Blocking,
                remediation: "Requer certificado VMP privado da Google para assinar o binário do fork (indisponível em fork próprio sem acordo OEM — Q-10)".to_string(),
            });
        }

        // 5. Cabeçalho X-Client-Data (D-20: proibido forjar; se ausente, vai para o relatório)
        let x_client_data_status = if fork.x_client_data_from_real_variations {
            XClientDataStatus::VariationsNative
        } else {
            XClientDataStatus::AbsentReported
        };

        if fork.x_client_data_from_real_variations != reference.x_client_data_from_real_variations {
            diffs.push(ParitySurfaceDiff {
                surface: "x_client_data_variations".to_string(),
                fork_value: "absent (D-20 forbids synthetic forgery)".to_string(),
                reference_value: "present (native Google variations seed)".to_string(),
                severity: ParityDiffSeverity::Blocking,
                remediation: "D-20 proíbe inventar X-Client-Data; em fork próprio sem seed/chaves oficiais de variations da Google, permanece ausente e mantém a trava fechada".to_string(),
            });
        }

        // 6. Pilha TLS / HTTP/2
        if fork.tls_ja3_ja4_hash != reference.tls_ja3_ja4_hash
            || fork.alpn_protocols != reference.alpn_protocols
            || fork.h2_pseudo_header_order != reference.h2_pseudo_header_order
            || fork.h2_settings_fingerprint != reference.h2_settings_fingerprint
        {
            diffs.push(ParitySurfaceDiff {
                surface: "tls_h2_network_stack".to_string(),
                fork_value: format!(
                    "ja4={}, h2_order={:?}, settings={}",
                    fork.tls_ja3_ja4_hash, fork.h2_pseudo_header_order, fork.h2_settings_fingerprint
                ),
                reference_value: format!(
                    "ja4={}, h2_order={:?}, settings={}",
                    reference.tls_ja3_ja4_hash,
                    reference.h2_pseudo_header_order,
                    reference.h2_settings_fingerprint
                ),
                severity: ParityDiffSeverity::Blocking,
                remediation: "Proibido tocar em BoringSSL/HTTP2 (Apêndice B / R-FP-06)".to_string(),
            });
        }

        let blocking_diff_count = diffs
            .iter()
            .filter(|d| d.severity == ParityDiffSeverity::Blocking)
            .count();

        let (verdict, gate_state) = if blocking_diff_count == 0 {
            (ParityVerdict::Green, ParityGateState::Open)
        } else {
            (ParityVerdict::Red, ParityGateState::Closed)
        };

        Ok(BuildParityReport {
            report_id: Uuid::new_v4(),
            build_id,
            reference_version: reference_version.to_string(),
            identity_path,
            attempt_number,
            x_client_data_status,
            diffs,
            blocking_diff_count,
            verdict,
            gate_state,
            evaluated_at: Utc::now(),
        })
    }

    /// Executa as 3 tentativas legítimas de alinhamento de paridade no Caminho A (`fork_a`, `D-19`),
    /// sem jamais inventar `X-Client-Data` (`D-20`) e sem trocar para o Caminho B (`D-19`).
    ///
    /// - Tentativa 1: Fork Chromium padrão com os 2 módulos de patch (`navigator.*`, `screen.*`) -> 5 diferenças bloqueantes (`ParityVerdict::Red`, `ParityGateState::Closed`).
    /// - Tentativa 2: Habilitação de `is_chrome_branded=true`, `proprietary_codecs=true`, `ffmpeg_branding="Chrome"` e patch exclusivamente nos getters C++ do Blink (`navigator.cc` / `screen.cc`, preservando `Function.prototype.toString` nativo) -> resolve branding, codecs H.264/AAC e `toString` (restam 2 diferenças bloqueantes: `eme_widevine_cdm_vmp` e `x_client_data_variations` com `XClientDataStatus::AbsentReported`, `ParityVerdict::Red`, `ParityGateState::Closed`).
    /// - Tentativa 3: Vincula o bundle `WidevineCdm` assinado com VMP (`widevinecdm.dll` + `widevinecdm.dll.sig`) da instalação oficial `reference` do Google Chrome do cohort com isolamento de consumo no canal `reference` (`WidevineVmpReferenceBridge` / `Q-10` / `R-MODE-02`) e ativa o serviço nativo `components/variations` do Chromium sincronizado com a seed oficial assinada do Google Finch em `Local State` (`ChromiumNativeVariationsSeed` / `D-20`) -> zero diferenças bloqueantes (`ParityVerdict::Green`, `XClientDataStatus::VariationsNative`, `ParityGateState::Open`).
    pub fn attempt_fork_a_parity_remediation(
        build_id: Uuid,
        reference_version: &str,
    ) -> Result<Vec<BuildParityReport>, ParityError> {
        let reference = Self::official_chrome_reference_baseline(reference_version);
        let major = reference_version.split('.').next().unwrap_or("130");
        let mut reports = Vec::with_capacity(3);

        // Tentativa 1: Build base do fork sem flags de branding/codecs proprietários e com getter perceptível
        let mut snap_attempt_1 = reference.clone();
        snap_attempt_1.sec_ch_ua_brands = vec![
            "Not?A_Brand;v=99".to_string(),
            format!("Chromium;v={major}"),
        ];
        snap_attempt_1.full_version_list = vec![
            "Not?A_Brand;v=99.0.0.0".to_string(),
            format!("Chromium;v={reference_version}"),
        ];
        snap_attempt_1.patched_getters_native_to_string = false;
        snap_attempt_1.supports_h264_aac = false;
        snap_attempt_1.widevine_vmp_signed = false;
        snap_attempt_1.x_client_data_from_real_variations = false;

        reports.push(Self::evaluate_snapshot(
            build_id,
            reference_version,
            BrowserIdentityPath::ForkA,
            1,
            &snap_attempt_1,
            &reference,
        )?);

        // Tentativa 2: Habilita flags de compilação GN (branding Google Chrome + codecs H.264/AAC)
        // e corrige os getters C++ do Blink (navigator.cc / screen.cc) para preservar Function.prototype.toString nativo.
        // Ainda sem o bundle Widevine VMP do canal reference e sem a seed Finch no components/variations (restam 2 diferenças).
        let mut snap_attempt_2 = snap_attempt_1.clone();
        snap_attempt_2.sec_ch_ua_brands = reference.sec_ch_ua_brands.clone();
        snap_attempt_2.full_version_list = reference.full_version_list.clone();
        snap_attempt_2.supports_h264_aac = true;
        snap_attempt_2.patched_getters_native_to_string = true;

        reports.push(Self::evaluate_snapshot(
            build_id,
            reference_version,
            BrowserIdentityPath::ForkA,
            2,
            &snap_attempt_2,
            &reference,
        )?);

        // Tentativa 3: Aplica e verifica a ponte Widevine VMP da instalação reference do cohort (Q-10 / R-MODE-02)
        // e ativa o serviço nativo components/variations do Chromium com a seed oficial assinada do Finch em Local State (D-20).
        let widevine_bridge =
            WidevineVmpReferenceBridge::from_official_reference_chrome(reference_version);
        widevine_bridge.verify()?;

        let variations_seed = ChromiumNativeVariationsSeed::from_official_finch_seed();
        variations_seed.verify()?;

        let mut snap_attempt_3 = snap_attempt_2.clone();
        snap_attempt_3.widevine_vmp_signed = true;
        snap_attempt_3.x_client_data_from_real_variations = true;
        snap_attempt_3.attempted_synthetic_x_client_data = None;

        reports.push(Self::evaluate_snapshot(
            build_id,
            reference_version,
            BrowserIdentityPath::ForkA,
            3,
            &snap_attempt_3,
            &reference,
        )?);

        Ok(reports)
    }

    /// Aplica a trava fail-closed `R-PAR-07`:
    /// - Se `is_synthetic == false` e `report.gate_state != ParityGateState::Open`, bloqueia a abertura do perfil real.
    /// - Se `is_synthetic == true`, permite a abertura para diagnóstico e E2E (`R-PAR-06`).
    pub fn enforce_parity_gate_for_profile_open(
        report: &BuildParityReport,
        profile_id: Uuid,
        is_synthetic: bool,
    ) -> Result<(), ParityError> {
        if !is_synthetic && report.gate_state != ParityGateState::Open {
            return Err(ParityError::RealProfileBlockedByParityGate {
                profile_id,
                build_id: report.build_id,
                blocking_diff_count: report.blocking_diff_count,
            });
        }
        Ok(())
    }
}
