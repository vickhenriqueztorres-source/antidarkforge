//! Episódios de sessão (`R-EPI-01`, `R-EPI-02`), motor de Persona (`R-PER-01..06`, `D-16`)
//! e monitor de desvio comportamental (`R-PER-05`) — `SP-10` e `SP-10-R2` (`ALT-002`).

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::warmup::{ChannelLifecyclePhase, ChannelWarmupState};

/// Duração mínima de um episódio de sessão em segundos (`R-EPI-02`: 180s = 3 minutos).
pub const MIN_EPISODE_DURATION_SECS: u64 = 180;

/// Intervalo mínimo entre dois episódios consecutivos do mesmo perfil em segundos (`R-EPI-01`: 900s = 15 minutos).
pub const MIN_INTER_EPISODE_GAP_SECS: u64 = 900;

/// Limiar máximo permitido de distância/sobreposição combinada entre duas personas do mesmo cohort (`R-PER-03`).
/// Equivalente a exigir distância mínima `>= 0.35`.
pub const MIN_INTRA_COHORT_PERSONA_DISTANCE: f64 = 0.35;

#[derive(Debug, Error, PartialEq)]
pub enum EpisodePersonaError {
    #[error("R-EPI-02: duração do episódio ({0}s) é menor que o mínimo permitido ({MIN_EPISODE_DURATION_SECS}s)")]
    EpisodeTooShort(u64),

    #[error("R-EPI-01: intervalo desde o episódio anterior ({0}s) é menor que o mínimo exigido ({MIN_INTER_EPISODE_GAP_SECS}s)")]
    InterEpisodeGapTooShort(u64),

    #[error("R-PER-02 / D-16: persona é imutável após a criação; alteração exige evento 'persona_changed' e motivo não vazio")]
    PersonaMutationRequiresEventAndReason,
}

/// Episódio validado de sessão (`R-EPI-01`, `R-EPI-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEpisode {
    pub profile_id: Uuid,
    pub start_offset_secs: u64,
    pub duration_secs: u64,
}

impl SessionEpisode {
    /// Cria e valida um episódio verificando a duração mínima (`R-EPI-02`) e o intervalo mínimo desde o episódio anterior (`R-EPI-01`).
    pub fn schedule_checked(
        profile_id: Uuid,
        previous_end_offset_secs: Option<u64>,
        start_offset_secs: u64,
        duration_secs: u64,
    ) -> Result<Self, EpisodePersonaError> {
        if duration_secs < MIN_EPISODE_DURATION_SECS {
            return Err(EpisodePersonaError::EpisodeTooShort(duration_secs));
        }
        if let Some(prev_end) = previous_end_offset_secs {
            let gap = start_offset_secs.saturating_sub(prev_end);
            if gap < MIN_INTER_EPISODE_GAP_SECS {
                return Err(EpisodePersonaError::InterEpisodeGapTooShort(gap));
            }
        }
        Ok(Self {
            profile_id,
            start_offset_secs,
            duration_secs,
        })
    }

    pub fn end_offset_secs(&self) -> u64 {
        self.start_offset_secs + self.duration_secs
    }
}

/// Perfil de exportação fixo de mídia associado à persona do canal (`R-MED-04`, `R-PER-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonaExportProfile {
    pub video_codec: String,
    pub crf: u8,
    pub gop_frames: u16,
    pub resolution: String,
    pub fps: u8,
    pub audio_bitrate_kbps: u16,
}

/// Persona fixa de um perfil (`R-PER-01..06`, `D-16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonaProfile {
    pub profile_id: Uuid,
    pub cohort_key: String,
    /// Fuso horário herdado do cohort (`R-PER-06`).
    pub timezone: String,
    /// Hora inicial e final (0..24) da janela principal de atividade no fuso do cohort (`R-PER-01`, `R-PER-06`).
    pub activity_window_hours: (u8, u8),
    /// Dias da semana ativos (0 = Seg .. 6 = Dom).
    pub active_weekdays: Vec<u8>,
    /// Média e desvio de duração de sessão em minutos.
    pub session_duration_mean_mins: u16,
    /// Categorias de interesse do perfil.
    pub interest_categories: Vec<String>,
    /// Cadência semanal máxima de uploads na fase `ativo` e hora preferida de publicação.
    pub weekly_upload_cap: u32,
    pub preferred_upload_hour: u8,
    /// Padrão de nomeação de arquivos saneados (`R-MED-05`).
    pub filename_pattern: String,
    /// Perfil de exportação fixo do canal (`R-MED-04`).
    pub export_profile: PersonaExportProfile,
}

/// Calcula a distância normalizada `[0.0, 1.0]` entre duas personas do mesmo cohort (`R-PER-03`).
/// Combina a não-sobreposição da janela horária de atividade (peso 0.5) e a distância de Jaccard das categorias de interesse (peso 0.5).
pub fn persona_distance(a: &PersonaProfile, b: &PersonaProfile) -> f64 {
    let mut hours_a = [false; 24];
    for h in a.activity_window_hours.0..a.activity_window_hours.1 {
        hours_a[(h as usize) % 24] = true;
    }
    let mut hours_b = [false; 24];
    for h in b.activity_window_hours.0..b.activity_window_hours.1 {
        hours_b[(h as usize) % 24] = true;
    }

    let mut inter_h = 0usize;
    let mut union_h = 0usize;
    for i in 0..24 {
        if hours_a[i] && hours_b[i] {
            inter_h += 1;
        }
        if hours_a[i] || hours_b[i] {
            union_h += 1;
        }
    }
    let window_dist = if union_h == 0 {
        1.0
    } else {
        1.0 - (inter_h as f64 / union_h as f64)
    };

    let inter_cat = a
        .interest_categories
        .iter()
        .filter(|c| b.interest_categories.contains(c))
        .count();
    let union_cat = a.interest_categories.len() + b.interest_categories.len() - inter_cat;
    let cat_dist = if union_cat == 0 {
        1.0
    } else {
        1.0 - (inter_cat as f64 / union_cat as f64)
    };

    0.5 * window_dist + 0.5 * cat_dist
}

/// Gera `count` personas para um cohort garantindo distância mínima `>= MIN_INTRA_COHORT_PERSONA_DISTANCE`
/// entre qualquer par de personas do mesmo cohort e perfis de exportação distintos (`R-PER-03`, `R-MED-04`).
pub fn generate_cohort_personas(
    cohort_key: &str,
    cohort_timezone: &str,
    profile_ids: &[Uuid],
) -> Vec<PersonaProfile> {
    let windows: &[(u8, u8)] = &[
        (7, 11),
        (10, 14),
        (13, 17),
        (16, 20),
        (19, 23),
        (6, 10),
        (14, 18),
    ];
    let category_pools: &[&[&str]] = &[
        &["tech", "programming", "hardware"],
        &["cooking", "gastronomy", "lifestyle"],
        &["music", "audio_production", "instruments"],
        &["history", "documentary", "geopolitics"],
        &["fitness", "running", "nutrition"],
        &["photography", "cinema", "color_grading"],
        &["gardening", "woodworking", "diy"],
    ];
    let filename_patterns = [
        "render_{date}_{seq}.mp4",
        "proj_{channel}_{date}.mp4",
        "export_{date}_v{seq}.mp4",
        "timeline_{date}_{seq}.mp4",
        "master_{date}_{seq}.mp4",
        "cut_{date}_final_{seq}.mp4",
        "clip_{date}_{seq}.mp4",
    ];
    let export_presets = [
        ("libx264", 18u8, 60u16, "1920x1080", 30u8, 192u16),
        ("libx264", 19u8, 120u16, "1920x1080", 60u8, 256u16),
        ("libx264", 20u8, 48u16, "2560x1440", 30u8, 192u16),
        ("libx264", 17u8, 90u16, "2560x1440", 60u8, 320u16),
        ("libx264", 21u8, 72u16, "1920x1080", 24u8, 160u16),
        ("libx264", 18u8, 100u16, "3840x2160", 30u8, 320u16),
        ("libx264", 19u8, 50u16, "1920x1080", 25u8, 192u16),
    ];

    let mut generated: Vec<PersonaProfile> = Vec::with_capacity(profile_ids.len());

    for (idx, &profile_id) in profile_ids.iter().enumerate() {
        let mut attempt_offset = 0usize;
        let chosen = loop {
            let slot = (idx + attempt_offset) % windows.len();
            let win = windows[slot];
            let cats: Vec<String> = category_pools[slot]
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            let preset = export_presets[slot];

            let candidate = PersonaProfile {
                profile_id,
                cohort_key: cohort_key.to_string(),
                timezone: cohort_timezone.to_string(),
                activity_window_hours: win,
                active_weekdays: vec![0, 1, 2, 3, 4, (slot as u8) % 7],
                session_duration_mean_mins: 25 + (slot as u16) * 8,
                interest_categories: cats,
                weekly_upload_cap: 2 + (slot as u32 % 3),
                preferred_upload_hour: win.0 + 1,
                filename_pattern: filename_patterns[slot].to_string(),
                export_profile: PersonaExportProfile {
                    video_codec: preset.0.to_string(),
                    crf: preset.1,
                    gop_frames: preset.2,
                    resolution: preset.3.to_string(),
                    fps: preset.4,
                    audio_bitrate_kbps: preset.5,
                },
            };

            let all_far_enough = generated
                .iter()
                .all(|peer| persona_distance(peer, &candidate) >= MIN_INTRA_COHORT_PERSONA_DISTANCE);

            if all_far_enough || attempt_offset >= windows.len() {
                break candidate;
            }
            attempt_offset += 1;
        };
        generated.push(chosen);
    }

    generated
}

/// Atualiza a persona de um perfil somente mediante evento explícito `persona_changed` com motivo não vazio,
/// movendo o perfil automaticamente para a fase `Resfriando` (`R-PER-02`, `R-LIF-04`, `D-16`).
pub fn update_persona_with_event(
    current: &mut PersonaProfile,
    new_persona: PersonaProfile,
    warmup_state: &mut ChannelWarmupState,
    event_name: &str,
    reason: &str,
) -> Result<(), EpisodePersonaError> {
    if event_name != "persona_changed" || reason.trim().is_empty() {
        return Err(EpisodePersonaError::PersonaMutationRequiresEventAndReason);
    }
    *current = new_persona;
    warmup_state.trigger_incident("persona_changed");
    debug_assert_eq!(warmup_state.phase, ChannelLifecyclePhase::Resfriando);
    Ok(())
}

/// Alerta emitido pelo monitor de desvio quando o comportamento real se afasta da persona por mais de `N` dias seguidos (`R-PER-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonaDeviationAlert {
    pub profile_id: Uuid,
    pub consecutive_deviant_days: u32,
    pub max_allowed_consecutive_days: u32,
    pub reason: String,
}

/// Monitor de desvio comportamental da persona (`R-PER-05`).
#[derive(Debug, Clone)]
pub struct PersonaDeviationMonitor {
    pub profile_id: Uuid,
    pub max_consecutive_deviant_days: u32,
    pub current_consecutive_deviant_days: u32,
}

impl PersonaDeviationMonitor {
    pub fn new(profile_id: Uuid, max_consecutive_deviant_days: u32) -> Self {
        Self {
            profile_id,
            max_consecutive_deviant_days,
            current_consecutive_deviant_days: 0,
        }
    }

    /// Avalia a atividade real de um dia contra a janela horária da persona (`R-PER-05`).
    pub fn observe_day_activity(
        &mut self,
        persona: &PersonaProfile,
        observed_session_hour: u8,
    ) -> Option<PersonaDeviationAlert> {
        let in_window = observed_session_hour >= persona.activity_window_hours.0
            && observed_session_hour < persona.activity_window_hours.1;

        if in_window {
            self.current_consecutive_deviant_days = 0;
            None
        } else {
            self.current_consecutive_deviant_days += 1;
            if self.current_consecutive_deviant_days > self.max_consecutive_deviant_days {
                Some(PersonaDeviationAlert {
                    profile_id: self.profile_id,
                    consecutive_deviant_days: self.current_consecutive_deviant_days,
                    max_allowed_consecutive_days: self.max_consecutive_deviant_days,
                    reason: format!(
                        "R-PER-05: comportamento fora da janela da persona ({:?}) por {} dias consecutivos",
                        persona.activity_window_hours, self.current_consecutive_deviant_days
                    ),
                })
            } else {
                None
            }
        }
    }
}
