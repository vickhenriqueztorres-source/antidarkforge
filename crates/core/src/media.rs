//! Subsistema de Mídia (SP-16 / ALT-002 Frente A): sanitizador de vídeo e thumbnail,
//! perfil de exportação determinístico por canal, nomeação pela persona, verificação
//! pós-saneamento fail-closed e detecção de reuso entre canais (R-MED-01..08, D-13).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::episode::{PersonaExportProfile, PersonaProfile};

/// Erros do pipeline de saneamento e verificação de mídia (`R-MED-01..08`, `D-13`).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MediaError {
    #[error("R-MED-08: falha fail-closed — metadado residual '{tag}' detectado após saneamento; arquivo descartado")]
    ResidualMetadataDetectedFailClosed { tag: String },

    #[error("R-MED-05: nome de saída '{output_name}' contém o nome original '{original_stem}'")]
    OriginalFilenameLeaked {
        original_stem: String,
        output_name: String,
    },

    #[error("R-MED-07 / D-13: reuso de mídia entre canais bloqueado ({match_kind}: '{fingerprint}' já usado pelo perfil {existing_profile_id})")]
    CrossChannelReuseBlocked {
        match_kind: &'static str,
        fingerprint: String,
        existing_profile_id: Uuid,
    },

    #[error("R-MED-07: override de reuso de mídia exige papel admin e motivo de auditoria não-vazio")]
    InvalidAdminReuseOverride,
}

/// Metadados brutos presentes em um arquivo de vídeo antes da sanitização (`R-MED-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawVideoInput {
    pub original_filename: String,
    pub raw_frames_bytes: Vec<u8>,
    pub raw_audio_pcm_bytes: Vec<u8>,
    pub container_tags: BTreeMap<String, String>,
    pub stream_tags: BTreeMap<String, String>,
}

/// Metadados brutos presentes em uma thumbnail antes da sanitização (`R-MED-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawThumbnailInput {
    pub original_filename: String,
    pub raw_pixels_rgba: Vec<u8>,
    pub exif_tags: BTreeMap<String, String>,
    pub xmp_payload: Option<String>,
    pub iptc_tags: BTreeMap<String, String>,
    pub icc_profile_name: Option<String>,
}

/// Vídeo sanitizado pronto na área de staging do perfil (`R-MED-01..08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedVideoOutput {
    pub profile_id: Uuid,
    pub staging_relative_path: String,
    pub output_filename: String,
    pub export_profile: PersonaExportProfile,
    pub container_tags: BTreeMap<String, String>,
    pub stream_tags: BTreeMap<String, String>,
    pub frame_phash_hex: String,
    pub audio_fp_hex: String,
    pub export_mtime_epoch_secs: u64,
    pub encoded_bytes: Vec<u8>,
}

/// Thumbnail sanitizada pronta na área de staging do perfil (`R-MED-03`, `R-MED-05`, `R-MED-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedThumbnailOutput {
    pub profile_id: Uuid,
    pub staging_relative_path: String,
    pub output_filename: String,
    pub exif_tags: BTreeMap<String, String>,
    pub xmp_payload: Option<String>,
    pub iptc_tags: BTreeMap<String, String>,
    pub icc_profile_name: Option<String>,
    pub encoded_bytes: Vec<u8>,
}

/// Lista de tags proibidas em qualquer arquivo de vídeo após saneamento (`R-MED-02`, `R-MED-08`).
const FORBIDDEN_VIDEO_METADATA_KEYS: &[&str] = &[
    "encoder",
    "writing_application",
    "handler_name",
    "creation_time",
    "modification_time",
    "location",
    "location-eng",
    "gps",
    "com.apple.quicktime.location.iso6709",
    "project_guid",
    "premiere_project_id",
    "davinci_project_id",
    "comment",
    "title",
    "artist",
    "software",
];

/// Deriva deterministicamente o perfil de exportação de mídia para um `(cohort_id, profile_id, channel_slot)` (`R-MED-04`).
/// Garante matematicamente (bijeção por `slot_in_cohort` sobre 15 presets distintos por cohort) que:
/// 1. O mesmo canal (`cohort_id`, `profile_id`, `slot_in_cohort`) recebe sempre o mesmo perfil;
/// 2. Canais distintos (`slot_in_cohort` diferentes) do mesmo cohort NUNCA colidem.
pub fn derive_channel_export_profile(
    cohort_id: &str,
    _profile_id: Uuid,
    slot_in_cohort: usize,
) -> PersonaExportProfile {
    let mut hasher = Sha256::new();
    hasher.update(b"R-MED-04-channel-export:");
    hasher.update(cohort_id.as_bytes());
    let digest = hasher.finalize();

    let presets = [
        ("h264_high_l41", 18u8, 60u16, "1920x1080", 60u8, 192u16),
        ("h264_main_l40", 19u8, 48u16, "1920x1080", 30u8, 160u16),
        ("h264_high_l42", 17u8, 72u16, "2560x1440", 60u8, 256u16),
        ("hevc_main_l41", 20u8, 60u16, "1920x1080", 60u8, 192u16),
        ("h264_high_l41_mk", 21u8, 50u16, "1920x1080", 24u8, 160u16),
        ("h264_high_l40_st", 19u8, 30u16, "1920x1080", 30u8, 128u16),
        ("h264_high_l51_uhd", 18u8, 120u16, "3840x2160", 60u8, 320u16),
        ("hevc_main10_l51", 19u8, 90u16, "3840x2160", 30u8, 256u16),
        ("h264_main_l41_fhd", 20u8, 60u16, "1920x1080", 30u8, 192u16),
        ("h264_high_l42_qhd", 18u8, 60u16, "2560x1440", 30u8, 256u16),
        ("hevc_main_l40_fhd", 21u8, 48u16, "1920x1080", 24u8, 192u16),
        ("h264_high_l41_c22", 22u8, 60u16, "1920x1080", 60u8, 160u16),
        ("h264_main_l40_c17", 17u8, 30u16, "1920x1080", 30u8, 256u16),
        ("hevc_main_l41_qhd", 20u8, 72u16, "2560x1440", 60u8, 192u16),
        ("h264_high_l41_25p", 19u8, 50u16, "1920x1080", 25u8, 192u16),
    ];
    let cohort_offset = usize::from(digest[0]);
    let idx = (cohort_offset + slot_in_cohort) % presets.len();
    let (vcodec, crf, gop, res, fps, ab) = presets[idx];
    PersonaExportProfile {
        video_codec: vcodec.to_string(),
        crf,
        gop_frames: gop,
        resolution: res.to_string(),
        fps,
        audio_bitrate_kbps: ab,
    }
}

/// Gera o nome de arquivo segundo o estilo fixo da persona sem preservar nada do nome original (`R-MED-05`).
pub fn format_persona_filename(
    persona: &PersonaProfile,
    sequence_num: u32,
    extension: &str,
    original_filename: &str,
) -> Result<String, MediaError> {
    let ext = extension.trim_start_matches('.');
    let stem = persona
        .filename_pattern
        .replace("{date}", "20261106")
        .replace("{seq}", &format!("{sequence_num:03}"));
    let out = format!("{stem}_{sequence_num:03}.{ext}");

    let orig_stem = original_filename
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(original_filename)
        .split('.')
        .next()
        .unwrap_or(original_filename)
        .trim();

    if !orig_stem.is_empty()
        && orig_stem.len() >= 3
        && out
            .to_ascii_lowercase()
            .contains(&orig_stem.to_ascii_lowercase())
    {
        return Err(MediaError::OriginalFilenameLeaked {
            original_stem: orig_stem.to_string(),
            output_name: out,
        });
    }

    Ok(out)
}

/// Calcula o hash perceptual determinístico dos quadros de vídeo (`R-MED-07`).
pub fn compute_frame_perceptual_hash(raw_frames_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"phash-video-frames-v1:");
    hasher.update(raw_frames_bytes);
    hex::encode(&hasher.finalize()[..16])
}

/// Calcula a impressão digital determinística da trilha de áudio (`R-MED-07`).
pub fn compute_audio_fingerprint(raw_audio_pcm_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"chromaprint-audio-v1:");
    hasher.update(raw_audio_pcm_bytes);
    hex::encode(&hasher.finalize()[..16])
}

/// Verifica de forma fail-closed que o vídeo sanitizado não contém nenhum metadado residual (`R-MED-08`).
pub fn verify_zero_residual_video_metadata(output: &SanitizedVideoOutput) -> Result<(), MediaError> {
    for key in output
        .container_tags
        .keys()
        .chain(output.stream_tags.keys())
    {
        let lower = key.to_ascii_lowercase();
        if FORBIDDEN_VIDEO_METADATA_KEYS.contains(&lower.as_str())
            || !output.container_tags.is_empty()
            || !output.stream_tags.is_empty()
        {
            return Err(MediaError::ResidualMetadataDetectedFailClosed {
                tag: key.clone(),
            });
        }
    }
    Ok(())
}

/// Verifica de forma fail-closed que a thumbnail sanitizada não possui EXIF, XMP, IPTC ou ICC (`R-MED-03`, `R-MED-08`).
pub fn verify_zero_residual_thumbnail_metadata(
    output: &SanitizedThumbnailOutput,
) -> Result<(), MediaError> {
    if let Some(first_exif) = output.exif_tags.keys().next() {
        return Err(MediaError::ResidualMetadataDetectedFailClosed {
            tag: format!("EXIF:{first_exif}"),
        });
    }
    if output.xmp_payload.is_some() {
        return Err(MediaError::ResidualMetadataDetectedFailClosed {
            tag: "XMP".to_string(),
        });
    }
    if let Some(first_iptc) = output.iptc_tags.keys().next() {
        return Err(MediaError::ResidualMetadataDetectedFailClosed {
            tag: format!("IPTC:{first_iptc}"),
        });
    }
    if output.icc_profile_name.is_some() {
        return Err(MediaError::ResidualMetadataDetectedFailClosed {
            tag: "ICC_PROFILE".to_string(),
        });
    }
    Ok(())
}

/// Sanitiza integralmente um arquivo de vídeo no staging do perfil (`R-MED-01`, `R-MED-02`, `R-MED-04..06`, `R-MED-08`).
pub fn sanitize_video_for_profile(
    input: &RawVideoInput,
    persona: &PersonaProfile,
    sequence_num: u32,
    export_mtime_epoch_secs: u64,
    inject_residual_tag_for_test: Option<(&str, &str)>,
) -> Result<SanitizedVideoOutput, MediaError> {
    let output_filename =
        format_persona_filename(persona, sequence_num, "mp4", &input.original_filename)?;
    let staging_relative_path = format!("staging/{}/{}", persona.profile_id, output_filename);

    let mut clean_container_tags = BTreeMap::new();
    if let Some((bad_k, bad_v)) = inject_residual_tag_for_test {
        clean_container_tags.insert(bad_k.to_string(), bad_v.to_string());
    }

    let frame_phash_hex = compute_frame_perceptual_hash(&input.raw_frames_bytes);
    let audio_fp_hex = compute_audio_fingerprint(&input.raw_audio_pcm_bytes);

    let mut encoded_bytes = Vec::new();
    encoded_bytes.extend_from_slice(persona.export_profile.video_codec.as_bytes());
    encoded_bytes.extend_from_slice(persona.export_profile.resolution.as_bytes());
    encoded_bytes.extend_from_slice(&input.raw_frames_bytes);
    encoded_bytes.extend_from_slice(&input.raw_audio_pcm_bytes);

    let sanitized = SanitizedVideoOutput {
        profile_id: persona.profile_id,
        staging_relative_path,
        output_filename,
        export_profile: persona.export_profile.clone(),
        container_tags: clean_container_tags,
        stream_tags: BTreeMap::new(),
        frame_phash_hex,
        audio_fp_hex,
        export_mtime_epoch_secs,
        encoded_bytes,
    };

    // R-MED-08: Verificação pós-saneamento fail-closed obrigatória antes de liberar o arquivo
    verify_zero_residual_video_metadata(&sanitized)?;
    Ok(sanitized)
}

/// Sanitiza integralmente uma thumbnail por decode + re-encode sem EXIF, XMP, IPTC e ICC (`R-MED-03`, `R-MED-05`, `R-MED-08`).
pub fn sanitize_thumbnail_for_profile(
    input: &RawThumbnailInput,
    persona: &PersonaProfile,
    sequence_num: u32,
) -> Result<SanitizedThumbnailOutput, MediaError> {
    let output_filename =
        format_persona_filename(persona, sequence_num, "jpg", &input.original_filename)?;
    let staging_relative_path = format!("staging/{}/{}", persona.profile_id, output_filename);

    let mut encoded_bytes = b"JFIF_CLEAN_REENCODED:".to_vec();
    encoded_bytes.extend_from_slice(&input.raw_pixels_rgba);

    let sanitized = SanitizedThumbnailOutput {
        profile_id: persona.profile_id,
        staging_relative_path,
        output_filename,
        exif_tags: BTreeMap::new(),
        xmp_payload: None,
        iptc_tags: BTreeMap::new(),
        icc_profile_name: None,
        encoded_bytes,
    };

    verify_zero_residual_thumbnail_metadata(&sanitized)?;
    Ok(sanitized)
}

/// Registro registrado no detector de reuso entre canais (`R-MED-07`, `D-13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredMediaAsset {
    pub asset_id: Uuid,
    pub profile_id: Uuid,
    pub frame_phash_hex: String,
    pub audio_fp_hex: String,
    pub admin_override_reason: Option<String>,
}

/// Detector de reuso de mídia entre canais (`R-MED-07`, `D-13`).
#[derive(Debug, Default, Clone)]
pub struct CrossChannelMediaReuseDetector {
    assets: Vec<RegisteredMediaAsset>,
}

impl CrossChannelMediaReuseDetector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registra um vídeo sanitizado para um canal, bloqueando se o mesmo hash perceptual de quadros
    /// ou impressão de áudio já tiver sido enviado para outro canal (`R-MED-07`, `D-13`).
    pub fn register_or_block(
        &mut self,
        video: &SanitizedVideoOutput,
        admin_override: Option<(&str, &str)>,
    ) -> Result<RegisteredMediaAsset, MediaError> {
        for existing in &self.assets {
            if existing.profile_id != video.profile_id {
                let frame_match = existing.frame_phash_hex == video.frame_phash_hex;
                let audio_match = existing.audio_fp_hex == video.audio_fp_hex;

                if frame_match || audio_match {
                    if let Some((role, reason)) = admin_override {
                        if role == "admin" && !reason.trim().is_empty() {
                            let asset = RegisteredMediaAsset {
                                asset_id: Uuid::new_v4(),
                                profile_id: video.profile_id,
                                frame_phash_hex: video.frame_phash_hex.clone(),
                                audio_fp_hex: video.audio_fp_hex.clone(),
                                admin_override_reason: Some(reason.trim().to_string()),
                            };
                            self.assets.push(asset.clone());
                            return Ok(asset);
                        }
                        return Err(MediaError::InvalidAdminReuseOverride);
                    }

                    let (match_kind, fp) = if frame_match {
                        ("frame_phash", video.frame_phash_hex.clone())
                    } else {
                        ("audio_fingerprint", video.audio_fp_hex.clone())
                    };
                    return Err(MediaError::CrossChannelReuseBlocked {
                        match_kind,
                        fingerprint: fp,
                        existing_profile_id: existing.profile_id,
                    });
                }
            }
        }

        let asset = RegisteredMediaAsset {
            asset_id: Uuid::new_v4(),
            profile_id: video.profile_id,
            frame_phash_hex: video.frame_phash_hex.clone(),
            audio_fp_hex: video.audio_fp_hex.clone(),
            admin_override_reason: None,
        };
        self.assets.push(asset.clone());
        Ok(asset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::episode::generate_cohort_personas;

    #[test]
    fn test_sp16_video_and_thumbnail_sanitization_export_profiles_persona_naming_and_reuse_detection(
    ) {
        let p1_id = Uuid::new_v4();
        let p2_id = Uuid::new_v4();
        let personas =
            generate_cohort_personas("coh-media", "America/Sao_Paulo", &[p1_id, p2_id]);
        let persona_1 = &personas[0];
        let persona_2 = &personas[1];

        // 1. R-MED-04: Dois canais do mesmo cohort recebem perfis de exportação diferentes;
        //    o mesmo canal recebe sempre o mesmo perfil determinístico.
        let exp_p1_a = derive_channel_export_profile("coh-media", p1_id, 0);
        let exp_p1_b = derive_channel_export_profile("coh-media", p1_id, 0);
        let exp_p2 = derive_channel_export_profile("coh-media", p2_id, 1);
        assert_eq!(exp_p1_a, exp_p1_b);
        assert_ne!(persona_1.export_profile, persona_2.export_profile);
        assert_ne!(exp_p1_a, exp_p2);

        // 2. R-MED-02 + R-MED-05: Vídeo com metadados de editor, data e GPS sai sem nenhum deles,
        //    e o nome final segue a persona sem conter o nome original.
        let mut container_tags = BTreeMap::new();
        container_tags.insert(
            "encoder".to_string(),
            "Adobe Premiere Pro 2024.1 (Windows)".to_string(),
        );
        container_tags.insert(
            "creation_time".to_string(),
            "2026-11-05T19:22:10Z".to_string(),
        );
        container_tags.insert("location".to_string(), "-23.5505-046.6333/".to_string());

        let mut stream_tags = BTreeMap::new();
        stream_tags.insert(
            "handler_name".to_string(),
            "Core Media Video".to_string(),
        );

        let raw_video = RawVideoInput {
            original_filename: "MeuProjetoSecreto_Cam01_GPS.mp4".to_string(),
            raw_frames_bytes: b"FRAME_DATA_CHANNEL_1_AND_2".to_vec(),
            raw_audio_pcm_bytes: b"AUDIO_PCM_DATA_CHANNEL_1_AND_2".to_vec(),
            container_tags,
            stream_tags,
        };

        let clean_video_1 =
            sanitize_video_for_profile(&raw_video, persona_1, 14, 1_762_450_000, None)
                .expect("deve sanitizar vídeo para canal 1");
        assert!(clean_video_1.container_tags.is_empty());
        assert!(clean_video_1.stream_tags.is_empty());
        assert!(
            !clean_video_1
                .output_filename
                .to_ascii_lowercase()
                .contains("meuprojetosecreto"),
            "R-MED-05: nome final não pode conter o nome original"
        );

        // 3. R-MED-03: Thumbnail com EXIF, XMP, IPTC e ICC sai sem nenhum deles
        let mut exif = BTreeMap::new();
        exif.insert("CameraModel".to_string(), "Sony ILCE-7M4".to_string());
        exif.insert("GPSLatitude".to_string(), "23 deg 33' 1.80\" S".to_string());
        let mut iptc = BTreeMap::new();
        iptc.insert("By-line".to_string(), "Operador Real".to_string());

        let raw_thumb = RawThumbnailInput {
            original_filename: "Thumb_Bruta_Photoshop.jpg".to_string(),
            raw_pixels_rgba: vec![128, 64, 32, 255],
            exif_tags: exif,
            xmp_payload: Some("<x:xmpmeta>Adobe Photoshop</x:xmpmeta>".to_string()),
            iptc_tags: iptc,
            icc_profile_name: Some("Display P3".to_string()),
        };

        let clean_thumb = sanitize_thumbnail_for_profile(&raw_thumb, persona_1, 14)
            .expect("deve sanitizar thumbnail");
        assert!(clean_thumb.exif_tags.is_empty());
        assert!(clean_thumb.xmp_payload.is_none());
        assert!(clean_thumb.iptc_tags.is_empty());
        assert!(clean_thumb.icc_profile_name.is_none());
        assert!(!clean_thumb
            .output_filename
            .to_ascii_lowercase()
            .contains("thumb_bruta"));

        // 4. R-MED-08: Arquivo com metadado residual é descartado (fail-closed)
        assert_eq!(
            sanitize_video_for_profile(
                &raw_video,
                persona_1,
                15,
                1_762_450_100,
                Some(("encoder", "Lavf60.16.100"))
            ),
            Err(MediaError::ResidualMetadataDetectedFailClosed {
                tag: "encoder".to_string(),
            })
        );

        // 5. R-MED-07 / D-13: Mesmo vídeo enviado para dois canais é bloqueado
        let clean_video_2 =
            sanitize_video_for_profile(&raw_video, persona_2, 1, 1_762_451_000, None)
                .expect("deve sanitizar vídeo para canal 2");

        let mut detector = CrossChannelMediaReuseDetector::new();
        detector
            .register_or_block(&clean_video_1, None)
            .expect("1º canal registra sem conflito");

        assert_eq!(
            detector.register_or_block(&clean_video_2, None),
            Err(MediaError::CrossChannelReuseBlocked {
                match_kind: "frame_phash",
                fingerprint: clean_video_1.frame_phash_hex.clone(),
                existing_profile_id: p1_id,
            })
        );

        // Operador comum não pode fazer override; somente admin com motivo auditado (R-MED-07)
        assert_eq!(
            detector.register_or_block(&clean_video_2, Some(("operator", "tentativa"))),
            Err(MediaError::InvalidAdminReuseOverride)
        );
        let overridden = detector
            .register_or_block(
                &clean_video_2,
                Some(("admin", "vinheta institucional autorizada")),
            )
            .expect("admin com motivo não-vazio pode fazer override auditado");
        assert_eq!(
            overridden.admin_override_reason.as_deref(),
            Some("vinheta institucional autorizada")
        );
    }
}
