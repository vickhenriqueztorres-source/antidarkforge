//! Motor de Analytics de Canais YouTube (Zero-Pegada / Antidetect Safe) + Sincronização Direta Supabase:
//! 1. **Extensão Passiva Isolada (Manifest V3)**:
//!    - Gerada individualmente dentro da pasta de cada perfil (`<data_dir>/antidetect-analytics-ext`);
//!    - Sem `web_accessible_resources` (impossível de ser sondada pela página do YouTube);
//!    - Roda exclusivamente em `ISOLATED` world apenas lendo textos já renderizados no `studio.youtube.com`
//!      (especialmente o card "Desempenho do vídeo mais recente", CTR, retenção, tempo real 48h, inscritos e receita);
//!    - O `Service Worker` da extensão envia os dados somente para `http://127.0.0.1:4580/api/profiles/<id>/analytics`,
//!      garantindo que o navegador Chrome do perfil NUNCA faça conexões externas extras.
//! 2. **Coletor Público Externo (`curl.exe` no Backend Rust)**:
//!    - Consulta a página pública do canal e o feed oficial XML (`youtube.com/feeds/videos.xml`) fora do navegador
//!      (respeitando a proxy da linha se configurada), capturando inscritos, views totais e todos os dados públicos
//!      do **Último Vídeo** (ID, título, data de publicação, visualizações, likes e últimos vídeos).
//! 3. **Conector Direto Supabase (PostgREST REST API)**:
//!    - O próprio `painel.exe` envia o snapshot unificado (Público + Privado do Studio) diretamente para o seu
//!      projeto Supabase (`youtube_channel_analytics`, `youtube_video_analytics` e `youtube_analytics_history`).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use chrono::{NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::store::{AccountProfileRecord, GroupProxyConfig, LauncherSettings};

/// Versão alvo esperada da extensão MV3 Zero-Pegada (`v3.1.0`).
pub const COLLECTOR_VERSION: &str = "3.1.0";

fn default_channels_table() -> String {
    "youtube_channel_analytics".to_string()
}

fn default_videos_table() -> String {
    "youtube_video_analytics".to_string()
}

fn default_history_table() -> String {
    "youtube_analytics_history".to_string()
}

/// Configuração de conexão direta com o Supabase (PostgREST).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SupabaseConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub project_url: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default = "default_channels_table")]
    pub channels_table: String,
    #[serde(default = "default_videos_table")]
    pub videos_table: String,
    #[serde(default = "default_history_table")]
    pub history_table: String,
}

impl Default for SupabaseConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            project_url: String::new(),
            api_key: String::new(),
            channels_table: default_channels_table(),
            videos_table: default_videos_table(),
            history_table: default_history_table(),
        }
    }
}

impl SupabaseConfig {
    pub fn is_configured(&self) -> bool {
        let url = self.project_url.trim();
        let key = self.api_key.trim();
        (url.starts_with("https://") || url.starts_with("http://")) && !key.is_empty()
    }

    pub fn normalized_base_url(&self) -> String {
        self.project_url.trim().trim_end_matches('/').to_string()
    }
}

/// Métricas completas de um vídeo específico (especialmente o Último Vídeo publicado no canal).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VideoAnalyticsRecord {
    #[serde(default)]
    pub video_id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub thumbnail_url: Option<String>,
    #[serde(default)]
    pub views: Option<u64>,
    #[serde(default)]
    pub views_text: Option<String>,
    #[serde(default)]
    pub likes: Option<u64>,
    #[serde(default)]
    pub comments: Option<u64>,
    #[serde(default)]
    pub impressions: Option<u64>,
    /// Taxa de cliques das impressões (CTR) em porcentagem (ex.: `8.4` para `8,4%`).
    #[serde(default)]
    pub ctr_percent: Option<f64>,
    /// Duração média da visualização formatada (ex.: `"04:32"`).
    #[serde(default)]
    pub avg_view_duration: Option<String>,
    /// Retenção média em porcentagem (ex.: `54.8` para `54,8%`).
    #[serde(default)]
    pub avg_percentage_viewed: Option<f64>,
    /// Tempo de exibição gerado por este vídeo (horas).
    #[serde(default)]
    pub watch_time_hours: Option<f64>,
    /// Inscritos ganhos através deste vídeo.
    #[serde(default)]
    pub subscribers_gained: Option<i64>,
    /// Receita estimada deste vídeo (se monetizado).
    #[serde(default)]
    pub estimated_revenue: Option<String>,
    /// RPM deste vídeo (se monetizado).
    #[serde(default)]
    pub rpm: Option<String>,
    /// Classificação do vídeo nos primeiros dias (ex.: `"1 de 10"`).
    #[serde(default)]
    pub ranking_by_views: Option<String>,
    /// Visualizações em tempo real (48h) deste vídeo.
    #[serde(default)]
    pub realtime_views_48h: Option<u64>,
    /// Duração total do vídeo em segundos.
    #[serde(default)]
    pub duration_seconds: Option<u64>,
}

/// Telemetria diagnóstica estritamente sanitizada da varredura segura (`v3.0.0`, 14 campos fixos).
/// ZERO PII, ZERO URLs, ZERO cookies/tokens e ZERO texto livre do DOM.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SweepDiagnostics {
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub collector_version: Option<String>,
    #[serde(default)]
    pub steps_planned: Option<u32>,
    #[serde(default)]
    pub steps_completed: Option<u32>,
    #[serde(default)]
    pub steps_timed_out: Option<u32>,
    #[serde(default)]
    pub aborted_reason: Option<String>,
    #[serde(default)]
    pub tab_restored: Option<bool>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub subtab_detected: Option<String>,
    #[serde(default)]
    pub explore_rows_28d: Option<u32>,
    #[serde(default)]
    pub explore_rows_lifetime: Option<u32>,
    #[serde(default)]
    pub videos_with_private_metrics: Option<u32>,
    #[serde(default)]
    pub captured_fields: Vec<String>,
    #[serde(default)]
    pub missing_fields: Vec<String>,
}

/// Snapshot consolidado de Analytics de um Canal + Último Vídeo.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelAnalyticsSnapshot {
    #[serde(default)]
    pub collected_at: String,
    /// Origem da última atualização: `"studio_extension"`, `"public_collector"` ou `"manual"`.
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub channel_id: Option<String>,
    #[serde(default)]
    pub channel_handle: Option<String>,
    #[serde(default)]
    pub channel_title: Option<String>,
    #[serde(default)]
    pub subscribers: Option<u64>,
    #[serde(default)]
    pub subscribers_text: Option<String>,
    #[serde(default)]
    pub subscribers_delta_28d: Option<String>,
    #[serde(default)]
    pub total_views: Option<u64>,
    #[serde(default)]
    pub total_videos: Option<u64>,
    #[serde(default)]
    pub views_28d: Option<u64>,
    #[serde(default)]
    pub views_28d_text: Option<String>,
    #[serde(default)]
    pub watch_time_hours_28d: Option<f64>,
    #[serde(default)]
    pub watch_time_hours_28d_text: Option<String>,
    #[serde(default)]
    pub estimated_revenue_28d: Option<String>,
    #[serde(default)]
    pub rpm_28d: Option<String>,
    #[serde(default)]
    pub impressions_28d: Option<u64>,
    #[serde(default)]
    pub ctr_28d_percent: Option<f64>,
    #[serde(default)]
    pub avg_view_duration_28d: Option<String>,
    #[serde(default)]
    pub avg_percentage_viewed_28d: Option<f64>,
    #[serde(default)]
    pub realtime_views_48h: Option<u64>,
    #[serde(default)]
    pub realtime_views_60m: Option<u64>,
    /// Todas as métricas detalhadas do último vídeo publicado.
    #[serde(default)]
    pub latest_video: Option<VideoAnalyticsRecord>,
    /// Lista dos últimos vídeos recentes do canal.
    #[serde(default)]
    pub recent_videos: Vec<VideoAnalyticsRecord>,
    #[serde(default)]
    pub studio_sweep_status: Option<String>,
    #[serde(default)]
    pub studio_sweep_completed_at: Option<String>,
    #[serde(default)]
    pub studio_auth_required: Option<bool>,
    #[serde(default)]
    pub collector_version: Option<String>,
    #[serde(default)]
    pub sweep_diagnostics: Option<SweepDiagnostics>,
    #[serde(default)]
    pub extension_sw_status: Option<String>,
    #[serde(default)]
    pub collect_mode: Option<String>,
    #[serde(default)]
    pub extension_sw_version: Option<String>,
    #[serde(default)]
    pub expected_extension_version: Option<String>,
    #[serde(default)]
    pub sw_outdated: Option<bool>,
    #[serde(default)]
    pub last_supabase_sync_at: Option<String>,
    #[serde(default)]
    pub last_supabase_sync_status: Option<String>,
}

/// Projeção estritamente sanitizada de `ChannelAnalyticsSnapshot` para integração com VideoForge2.
/// Omite deliberadamente `lastSupabaseSyncAt`, `lastSupabaseSyncStatus` e `swOutdated`
/// (garante aderência 1:1 à allowlist de 33 campos e `ConfigDict(extra="forbid")`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrationAnalyticsSnapshot {
    pub collected_at: String,
    pub source: String,
    pub channel_id: Option<String>,
    pub channel_handle: Option<String>,
    pub channel_title: Option<String>,
    pub subscribers: Option<u64>,
    pub subscribers_text: Option<String>,
    pub subscribers_delta_28d: Option<String>,
    pub total_views: Option<u64>,
    pub total_videos: Option<u64>,
    pub views_28d: Option<u64>,
    pub views_28d_text: Option<String>,
    pub watch_time_hours_28d: Option<f64>,
    pub watch_time_hours_28d_text: Option<String>,
    pub impressions_28d: Option<u64>,
    pub ctr_28d_percent: Option<f64>,
    pub avg_view_duration_28d: Option<String>,
    pub avg_percentage_viewed_28d: Option<f64>,
    pub estimated_revenue_28d: Option<String>,
    pub rpm_28d: Option<String>,
    pub realtime_views_48h: Option<u64>,
    pub realtime_views_60m: Option<u64>,
    pub latest_video: Option<VideoAnalyticsRecord>,
    pub recent_videos: Vec<VideoAnalyticsRecord>,
    pub studio_sweep_status: Option<String>,
    pub studio_sweep_completed_at: Option<String>,
    pub studio_auth_required: Option<bool>,
    pub collector_version: Option<String>,
    pub sweep_diagnostics: Option<SweepDiagnostics>,
    pub extension_sw_status: Option<String>,
    pub collect_mode: Option<String>,
    pub extension_sw_version: Option<String>,
    pub expected_extension_version: Option<String>,
}

/// Projeção estritamente sanitizada de um perfil para `/api/integration/channels` e webhook HMAC.
/// Omite `googleEmailHint`, `recoveryPhoneHint`, `analyticsToken`, `lastEgressIp`,
/// `lastEgressIpv6Prefix`, `dataDir`, `stagingDir`, `notes`, `settings`, `apiKey` e credenciais de proxy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrationChannelRecord {
    pub id: String,
    pub profile_uuid: Uuid,
    pub display_name: String,
    pub channel_handle: String,
    pub group_id: String,
    pub phase: String,
    pub last_opened_at: Option<String>,
    pub analytics: Option<IntegrationAnalyticsSnapshot>,
}

/// Rejeita `total_views` parcial corrompido (ex.: soma de 15 vídeos do RSS menor que `views_28d`).
pub fn is_implausible_partial_total_views(total_views: u64, views_28d: Option<u64>) -> bool {
    matches!(views_28d, Some(v28) if v28 > 0 && total_views < v28)
}

/// Normaliza `studio_sweep_status` contra a allowlist fechada de 8 estados (#101).
pub fn sanitize_sweep_status(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim().to_ascii_lowercase();
    match s.as_str() {
        "idle" | "running" | "sweeping" | "completed" | "partial" | "auth_required"
        | "aborted" | "profile_not_open" => Some(s),
        _ => None,
    }
}

/// Normaliza `extension_sw_status` contra a allowlist fechada de 4 estados (#133).
pub fn sanitize_extension_sw_status(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim().to_ascii_lowercase();
    match s.as_str() {
        "active_v3" | "outdated_v1_fallback" | "not_detected" | "unknown" => Some(s),
        _ => None,
    }
}

/// Normaliza `collect_mode` contra a allowlist fechada de 3 modos (#133).
pub fn sanitize_collect_mode(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim().to_ascii_lowercase();
    match s.as_str() {
        "mv3_visible_tab" | "native_tab_fallback" | "passive" => Some(s),
        _ => None,
    }
}

/// Normaliza string curta de versão semver (`^[0-9A-Za-z._-]{1,32}$`).
pub fn sanitize_semver_short(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if !s.is_empty()
        && s.len() <= 32
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    {
        Some(s.to_string())
    } else {
        None
    }
}

/// Compara versão semver (`major.minor.patch`) contra mínimo `(min_major, min_minor)`.
pub fn is_semver_at_least(version: &str, min_major: u64, min_minor: u64) -> bool {
    let clean = version.trim().trim_start_matches('v').trim_start_matches('V');
    let mut parts = clean.split('.');
    let major = parts
        .next()
        .and_then(|p| p.parse::<u64>().ok())
        .unwrap_or(0);
    let minor = parts
        .next()
        .and_then(|p| {
            let num: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
            num.parse::<u64>().ok()
        })
        .unwrap_or(0);
    major > min_major || (major == min_major && minor >= min_minor)
}

fn extract_granted_permissions_from_entry(entry: &serde_json::Value) -> Vec<String> {
    let mut perms = Vec::new();
    for key in ["granted_permissions", "active_permissions"] {
        let Some(node) = entry.get(key) else {
            continue;
        };
        if let Some(arr) = node.as_array() {
            for item in arr {
                if let Some(s) = item.as_str() {
                    perms.push(s.trim().to_ascii_lowercase());
                }
            }
        } else if let Some(api_arr) = node.get("api").and_then(|v| v.as_array()) {
            for item in api_arr {
                if let Some(s) = item.as_str() {
                    perms.push(s.trim().to_ascii_lowercase());
                }
            }
        }
    }
    perms
}

/// Inspeciona em modo estritamente read-only `<data_dir>/Default/Secure Preferences` (ou `Preferences`)
/// para diagnosticar a versão real do Service Worker carregada pelo Chrome sem jamais escrever no arquivo
/// nem tocar em HMAC/DPAPI.
pub fn inspect_chrome_secure_preferences_sw(data_dir: &Path) -> (String, Option<String>) {
    let default_dir = data_dir.join("Default");
    let candidates = [
        default_dir.join("Secure Preferences"),
        default_dir.join("Preferences"),
    ];

    let mut parsed_any = false;
    for path in candidates {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(root) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        parsed_any = true;
        let Some(settings) = root
            .get("extensions")
            .and_then(|e| e.get("settings"))
            .and_then(|s| s.as_object())
        else {
            continue;
        };

        for (_ext_id, entry) in settings {
            let path_matches = entry
                .get("path")
                .and_then(|v| v.as_str())
                .map(|p| {
                    let norm = p.replace('\\', "/").to_ascii_lowercase();
                    norm.ends_with("/antidetect-analytics-ext")
                        || norm.ends_with("antidetect-analytics-ext")
                        || norm.contains("/antidetect-analytics-ext/")
                })
                .unwrap_or(false);
            let name_matches = entry
                .get("manifest")
                .and_then(|m| m.get("name"))
                .and_then(|n| n.as_str())
                .map(|n| n.to_ascii_lowercase().contains("studio telemetry sync"))
                .unwrap_or(false);

            if !path_matches && !name_matches {
                continue;
            }

            if entry.get("state").and_then(|v| v.as_i64()) == Some(0) {
                return ("not_detected".to_string(), None);
            }

            let manifest_ver = entry
                .get("manifest")
                .and_then(|m| m.get("version"))
                .and_then(|v| v.as_str())
                .and_then(|v| sanitize_semver_short(Some(v)));
            let perms = extract_granted_permissions_from_entry(entry);
            let has_tabs = perms.iter().any(|p| p == "tabs");
            let has_alarms = perms.iter().any(|p| p == "alarms");
            let ver_ok = manifest_ver
                .as_deref()
                .map(|v| is_semver_at_least(v, 3, 0))
                .unwrap_or(false);

            if !ver_ok || !has_tabs || !has_alarms {
                return (
                    "outdated_v1_fallback".to_string(),
                    manifest_ver.or_else(|| Some("1.0.0".to_string())),
                );
            }
            return ("active_v3".to_string(), manifest_ver);
        }
    }

    if parsed_any {
        ("not_detected".to_string(), None)
    } else {
        ("unknown".to_string(), None)
    }
}

fn sanitize_diag_field_list(items: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in items {
        let s = raw.trim();
        if s.is_empty() || s.len() > 40 {
            continue;
        }
        if !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        if !out.iter().any(|x: &String| x == s) {
            out.push(s.to_string());
        }
        if out.len() >= 20 {
            break;
        }
    }
    out
}

/// Sanitiza estritamente `SweepDiagnostics` garantindo ZERO PII, ZERO URLs, ZERO tokens e ZERO texto livre.
pub fn sanitize_sweep_diagnostics(raw: &SweepDiagnostics) -> SweepDiagnostics {
    let mode = raw.mode.as_deref().and_then(|m| {
        let s = m.trim().to_ascii_lowercase();
        match s.as_str() {
            "visible_active_tab" | "mv3_visible_tab" | "native_tab_fallback" | "passive" => {
                Some(s)
            }
            _ => None,
        }
    });
    let collector_version = raw.collector_version.as_deref().and_then(|v| {
        let s = v.trim();
        if !s.is_empty()
            && s.len() <= 32
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
        {
            Some(s.to_string())
        } else {
            None
        }
    });
    let aborted_reason = raw.aborted_reason.as_deref().and_then(|r| {
        let s = r.trim().to_ascii_lowercase();
        match s.as_str() {
            "user_closed_tab"
            | "browser_closed"
            | "sensitive_url_redirect"
            | "auth_required"
            | "external_navigation"
            | "global_timeout"
            | "tab_create_failed"
            | "tab_update_failed" => Some(s),
            _ => None,
        }
    });
    let subtab_detected = raw.subtab_detected.as_deref().and_then(|st| {
        let s = st.trim().to_ascii_lowercase();
        match s.as_str() {
            "all" | "videos" | "shorts" | "live" | "posts" | "unknown" => Some(s),
            _ => None,
        }
    });

    SweepDiagnostics {
        mode,
        collector_version,
        steps_planned: raw.steps_planned.map(|n| n.min(50)),
        steps_completed: raw.steps_completed.map(|n| n.min(50)),
        steps_timed_out: raw.steps_timed_out.map(|n| n.min(50)),
        aborted_reason,
        tab_restored: raw.tab_restored,
        duration_ms: raw.duration_ms.map(|n| n.min(600_000)),
        subtab_detected,
        explore_rows_28d: raw.explore_rows_28d.map(|n| n.min(500)),
        explore_rows_lifetime: raw.explore_rows_lifetime.map(|n| n.min(500)),
        videos_with_private_metrics: raw.videos_with_private_metrics.map(|n| n.min(500)),
        captured_fields: sanitize_diag_field_list(&raw.captured_fields),
        missing_fields: sanitize_diag_field_list(&raw.missing_fields),
    }
}

/// Sanitiza um snapshot já persistido em memória/disco removendo métricas implausíveis
/// (ex.: `realtime_views_48h = 2_800_000` ou `total_views < views_28d`) e redigindo `sweepDiagnostics`.
pub fn sanitize_stored_analytics_snapshot(snap: &mut ChannelAnalyticsSnapshot) -> bool {
    let mut changed = false;
    if let Some(tv) = snap.total_views {
        if is_implausible_partial_total_views(tv, snap.views_28d) {
            snap.total_views = None;
            changed = true;
        }
    }
    if let Some(rt) = snap.realtime_views_48h {
        if is_implausible_realtime_48h(rt, snap.subscribers, snap.views_28d, snap.total_views) {
            snap.realtime_views_48h = None;
            changed = true;
        }
    }
    if let Some(ref mut lv) = snap.latest_video {
        if let Some(vrt) = lv.realtime_views_48h {
            if is_implausible_realtime_48h(vrt, snap.subscribers, snap.views_28d, snap.total_views) {
                lv.realtime_views_48h = None;
                changed = true;
            }
        }
    }
    for rv in &mut snap.recent_videos {
        if let Some(vrt) = rv.realtime_views_48h {
            if is_implausible_realtime_48h(vrt, snap.subscribers, snap.views_28d, snap.total_views) {
                rv.realtime_views_48h = None;
                changed = true;
            }
        }
    }
    let clean_status = sanitize_sweep_status(snap.studio_sweep_status.as_deref());
    if snap.studio_sweep_status != clean_status {
        snap.studio_sweep_status = clean_status;
        changed = true;
    }
    let clean_sw_status = sanitize_extension_sw_status(snap.extension_sw_status.as_deref());
    if snap.extension_sw_status != clean_sw_status {
        snap.extension_sw_status = clean_sw_status;
        changed = true;
    }
    let clean_mode = sanitize_collect_mode(snap.collect_mode.as_deref());
    if snap.collect_mode != clean_mode {
        snap.collect_mode = clean_mode;
        changed = true;
    }
    let clean_sw_ver = sanitize_semver_short(snap.extension_sw_version.as_deref());
    if snap.extension_sw_version != clean_sw_ver {
        snap.extension_sw_version = clean_sw_ver;
        changed = true;
    }
    let clean_exp_ver = sanitize_semver_short(snap.expected_extension_version.as_deref());
    if snap.expected_extension_version != clean_exp_ver {
        snap.expected_extension_version = clean_exp_ver;
        changed = true;
    }
    if let Some(ref diag) = snap.sweep_diagnostics {
        let clean_diag = sanitize_sweep_diagnostics(diag);
        if &clean_diag != diag {
            snap.sweep_diagnostics = Some(clean_diag);
            changed = true;
        }
    }
    changed
}

pub fn sanitize_analytics_for_integration(
    snap: &ChannelAnalyticsSnapshot,
) -> IntegrationAnalyticsSnapshot {
    let mut clean = snap.clone();
    sanitize_stored_analytics_snapshot(&mut clean);
    IntegrationAnalyticsSnapshot {
        collected_at: clean.collected_at,
        source: clean.source,
        channel_id: clean.channel_id,
        channel_handle: clean.channel_handle,
        channel_title: clean.channel_title,
        subscribers: clean.subscribers,
        subscribers_text: clean.subscribers_text,
        subscribers_delta_28d: clean.subscribers_delta_28d,
        total_views: clean.total_views,
        total_videos: clean.total_videos,
        views_28d: clean.views_28d,
        views_28d_text: clean.views_28d_text,
        watch_time_hours_28d: clean.watch_time_hours_28d,
        watch_time_hours_28d_text: clean.watch_time_hours_28d_text,
        impressions_28d: clean.impressions_28d,
        ctr_28d_percent: clean.ctr_28d_percent,
        avg_view_duration_28d: clean.avg_view_duration_28d,
        avg_percentage_viewed_28d: clean.avg_percentage_viewed_28d,
        estimated_revenue_28d: clean.estimated_revenue_28d,
        rpm_28d: clean.rpm_28d,
        realtime_views_48h: clean.realtime_views_48h,
        realtime_views_60m: clean.realtime_views_60m,
        latest_video: clean.latest_video,
        recent_videos: clean.recent_videos,
        studio_sweep_status: clean.studio_sweep_status,
        studio_sweep_completed_at: clean.studio_sweep_completed_at,
        studio_auth_required: clean.studio_auth_required,
        collector_version: clean.collector_version,
        sweep_diagnostics: clean.sweep_diagnostics,
        extension_sw_status: clean.extension_sw_status,
        collect_mode: clean.collect_mode,
        extension_sw_version: clean.extension_sw_version,
        expected_extension_version: clean.expected_extension_version,
    }
}

pub fn sanitize_profile_for_integration(
    profile: &AccountProfileRecord,
) -> IntegrationChannelRecord {
    IntegrationChannelRecord {
        id: profile.id.clone(),
        profile_uuid: profile.profile_uuid,
        display_name: profile.display_name.clone(),
        channel_handle: profile.channel_handle.clone(),
        group_id: profile.group_id.clone(),
        phase: profile.phase.clone(),
        last_opened_at: profile.last_opened_at.clone(),
        analytics: profile
            .analytics
            .as_ref()
            .map(sanitize_analytics_for_integration),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SupabaseSyncResultDto {
    pub profile_id: String,
    pub profile_name: String,
    pub synced_at: String,
    pub success: bool,
    pub message: String,
}

fn default_collect_force_true() -> bool {
    true
}

/// Corpo opcional de `POST /api/integration/channels/{profile_id}/collect-now`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectNowRequestBody {
    #[serde(default = "default_collect_force_true")]
    pub force: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

impl Default for CollectNowRequestBody {
    fn default() -> Self {
        Self {
            force: true,
            reason: None,
        }
    }
}

/// Resposta padronizada de `POST /api/integration/channels/{profile_id}/collect-now` (11 campos camelCase).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectNowResponseDto {
    pub accepted: bool,
    /// `"queued" | "already_running" | "native_fallback_started" | "native_fallback_running" | "profile_not_open" | "cooldown"`
    pub status: String,
    pub command_id: Option<String>,
    pub profile_id: String,
    pub queued_at: String,
    pub expires_at: Option<String>,
    pub message: String,
    pub extension_sw_status: String,
    pub collect_mode: String,
    pub extension_sw_version: Option<String>,
    pub expected_extension_version: String,
}

/// Comando sanitizado entregue à extensão MV3 em `GET /api/profiles/{profile_id}/collect-command`.
/// Nunca transporta PII, tokens nem URLs arbitrárias.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectCommandPayload {
    pub command_id: String,
    /// Sempre `"safe_studio_sweep"`.
    pub action: String,
    pub force: bool,
    pub issued_at: String,
    pub expires_at: String,
    pub known_channel_id: Option<String>,
}

/// Envelope de resposta de `GET /api/profiles/{profile_id}/collect-command` (consume-once atômico, 3 campos).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectCommandPollResponseDto {
    pub has_command: bool,
    pub command: Option<CollectCommandPayload>,
    pub expected_extension_version: String,
}

/// Comparação de tokens em tempo constante para autenticar `X-Antidetect-Analytics-Token`.
pub fn constant_time_token_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let max_len = ab.len().max(bb.len());
    let mut diff: u8 = (ab.len() != bb.len()) as u8;
    for i in 0..max_len {
        let x = ab.get(i).copied().unwrap_or(0);
        let y = bb.get(i).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    diff == 0 && !ab.is_empty()
}

/// Sanitiza motivo opcional de disparo de coleta (máx 64 chars seguros, zero PII/controle).
pub fn sanitize_collect_reason(raw: Option<&str>) -> String {
    let cleaned: String = raw
        .unwrap_or("videoforge_sync_now")
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "videoforge_sync_now".to_string()
    } else {
        cleaned
    }
}

/// Valida um Channel ID oficial do YouTube (`UC...`, 20..=40 chars seguros).
pub fn is_valid_youtube_channel_id(raw: &str) -> bool {
    let s = raw.trim();
    s.starts_with("UC")
        && (20..=40).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Valida estritamente se uma URL pertence à lista permitida do Motor Nativo Fallback (`ProcessSingleton`).
/// Bloqueia argumentos CLI (`-...`), caracteres de controle, credenciais em URL (`@`), redirecionamentos
/// fora de `studio.youtube.com` e quaisquer rotas sensíveis (`/upload`, `/monetization`, `/settings`, etc.).
pub fn is_allowed_native_studio_url(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '@' | '"' | '\'' | '<' | '>' | '\\' | '`'))
    {
        return false;
    }
    let Some(rest) = trimmed.strip_prefix("https://studio.youtube.com") else {
        return false;
    };
    if rest.is_empty() || rest == "/" {
        return true;
    }
    let (path, query_opt) = match rest.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (rest, None),
    };
    if path.contains('#') {
        return false;
    }
    let lower_path = path.to_ascii_lowercase();
    for forbidden in [
        "/upload",
        "/videos/upload",
        "/monetization",
        "/editing",
        "/settings",
        "/copyright",
    ] {
        if lower_path.contains(forbidden) {
            return false;
        }
    }
    let Some(after_ch) = path.strip_prefix("/channel/") else {
        return false;
    };
    let Some((cid, sub)) = after_ch.split_once('/') else {
        return false;
    };
    if !is_valid_youtube_channel_id(cid) {
        return false;
    }
    let allowed_sub = matches!(
        sub,
        "analytics/hub_overview/explore"
            | "analytics/tab-overview/period-default"
            | "analytics/tab-reach_viewers/period-default"
            | "analytics/tab-interest_viewers/period-default"
            | "analytics/tab-content/period-default"
            | "analytics/tab-content/period-default/explore"
    );
    if !allowed_sub {
        return false;
    }
    if let Some(q) = query_opt {
        if sub != "analytics/hub_overview/explore"
            && sub != "analytics/tab-content/period-default/explore"
        {
            return false;
        }
        if q.is_empty()
            || !q
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '=' | '&' | '%'))
        {
            return false;
        }
        let expected_entity = format!("entity_id={cid}");
        if !q.split('&').any(|part| part == expected_entity) {
            return false;
        }
    }
    true
}

/// Constrói a URL nativa `hub_overview/explore` oficial do YouTube Studio para um canal `UC...` validado.
pub fn build_native_explore_url(channel_id: &str, time_period: &str) -> Option<String> {
    let cid = channel_id.trim();
    if !is_valid_youtube_channel_id(cid) {
        return None;
    }
    let tp = match time_period {
        "4_weeks" | "lifetime" => time_period,
        _ => "4_weeks",
    };
    let url = format!(
        "https://studio.youtube.com/channel/{cid}/analytics/hub_overview/explore?entity_type=CHANNEL&entity_id={cid}&time_period={tp}&explore_type=TABLE_AND_CHART&metrics_computation_type=DELTA&metric=EXTERNAL_VIEWS&granularity=DAY&t_metrics=EXTERNAL_VIEWS&t_metrics=EXTERNAL_WATCH_TIME&t_metrics=SUBSCRIBERS_NET_CHANGE&t_metrics=VIDEO_THUMBNAIL_IMPRESSIONS&t_metrics=VIDEO_THUMBNAIL_IMPRESSIONS_VTR&dimension=VIDEO&o_column=EXTERNAL_VIEWS&o_direction=ANALYTICS_ORDER_DIRECTION_DESC"
    );
    if is_allowed_native_studio_url(&url) {
        Some(url)
    } else {
        None
    }
}

/// Constrói sequência fechada (máximo 4 URLs) para o Motor Nativo Fallback (`ProcessSingleton`),
/// abrindo **diretamente** em `analytics/hub_overview/explore` no primeiro passo.
pub fn build_native_fallback_urls(known_channel_id: Option<&str>) -> Vec<String> {
    let Some(cid) = known_channel_id.map(str::trim).filter(|c| is_valid_youtube_channel_id(c)) else {
        return vec!["https://studio.youtube.com/".to_string()];
    };
    let mut urls = Vec::with_capacity(4);
    if let Some(exp) = build_native_explore_url(cid, "4_weeks") {
        urls.push(exp);
    }
    urls.push(format!(
        "https://studio.youtube.com/channel/{cid}/analytics/tab-overview/period-default"
    ));
    urls.push(format!(
        "https://studio.youtube.com/channel/{cid}/analytics/tab-reach_viewers/period-default"
    ));
    urls.push(format!(
        "https://studio.youtube.com/channel/{cid}/analytics/tab-interest_viewers/period-default"
    ));
    urls.into_iter()
        .filter(|u| is_allowed_native_studio_url(u))
        .take(4)
        .collect()
}

#[cfg(windows)]
fn hide_console_window(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    cmd.creation_flags(0x0800_0000);
}

#[cfg(not(windows))]
fn hide_console_window(_cmd: &mut Command) {}

fn titles_fuzzy_match(a: &str, b: &str) -> bool {
    let clean_a = a.trim().trim_end_matches(&['.', '…'][..]).trim().to_lowercase();
    let clean_b = b.trim().trim_end_matches(&['.', '…'][..]).trim().to_lowercase();
    if clean_a.is_empty() || clean_b.is_empty() {
        return false;
    }
    if clean_a == clean_b {
        return true;
    }
    let truncated_pair = a.trim().ends_with("...")
        || a.trim().ends_with('…')
        || b.trim().ends_with("...")
        || b.trim().ends_with('…');
    if truncated_pair {
        let min_chars = clean_a.chars().count().min(clean_b.chars().count());
        if min_chars >= 12 && (clean_a.starts_with(&clean_b) || clean_b.starts_with(&clean_a)) {
            return true;
        }
    }
    false
}

/// Mescla dois registros de vídeo preservando métricas privadas do Studio (CTR, retenção, impressões)
/// e métricas públicas (likes, comentários, data exata, URL) quando uma das fontes traz apenas parte dos dados.
pub fn merge_video_record(
    existing: Option<&VideoAnalyticsRecord>,
    incoming: VideoAnalyticsRecord,
) -> VideoAnalyticsRecord {
    let Some(old) = existing else {
        return incoming;
    };

    // Só mescla com o vídeo anterior se for o mesmo vídeo (mesmo video_id ou mesmo título compatível)
    let same_video = (!incoming.video_id.is_empty()
        && !old.video_id.is_empty()
        && incoming.video_id == old.video_id)
        || ((incoming.video_id.is_empty()
            || old.video_id.is_empty()
            || incoming.video_id.starts_with("studio-")
            || old.video_id.starts_with("studio-"))
            && titles_fuzzy_match(&incoming.title, &old.title));

    if !same_video && !incoming.title.is_empty() && !incoming.video_id.is_empty() {
        return incoming;
    }

    let video_id = if !incoming.video_id.is_empty() && !incoming.video_id.starts_with("studio-") {
        incoming.video_id
    } else if !old.video_id.is_empty() {
        old.video_id.clone()
    } else {
        incoming.video_id
    };

    let incoming_truncated = incoming.title.trim().ends_with("...") || incoming.title.trim().ends_with('…');
    let old_truncated = old.title.trim().ends_with("...") || old.title.trim().ends_with('…');
    let title = if incoming.title.trim().is_empty()
        || (incoming_truncated && !old.title.trim().is_empty() && !old_truncated)
    {
        old.title.clone()
    } else {
        incoming.title
    };

    VideoAnalyticsRecord {
        video_id,
        title,
        published_at: incoming.published_at.or_else(|| old.published_at.clone()),
        url: incoming.url.or_else(|| old.url.clone()),
        thumbnail_url: incoming.thumbnail_url.or_else(|| old.thumbnail_url.clone()),
        views: incoming.views.or(old.views),
        views_text: incoming.views_text.or_else(|| old.views_text.clone()),
        likes: incoming.likes.or(old.likes),
        comments: incoming.comments.or(old.comments),
        impressions: incoming.impressions.or(old.impressions),
        ctr_percent: incoming.ctr_percent.or(old.ctr_percent),
        avg_view_duration: incoming
            .avg_view_duration
            .or_else(|| old.avg_view_duration.clone()),
        avg_percentage_viewed: incoming.avg_percentage_viewed.or(old.avg_percentage_viewed),
        watch_time_hours: incoming.watch_time_hours.or(old.watch_time_hours),
        subscribers_gained: incoming.subscribers_gained.or(old.subscribers_gained),
        estimated_revenue: incoming
            .estimated_revenue
            .or_else(|| old.estimated_revenue.clone()),
        rpm: incoming.rpm.or_else(|| old.rpm.clone()),
        ranking_by_views: incoming
            .ranking_by_views
            .or_else(|| old.ranking_by_views.clone()),
        realtime_views_48h: incoming.realtime_views_48h.or(old.realtime_views_48h),
        duration_seconds: incoming.duration_seconds.or(old.duration_seconds),
    }
}

fn is_implausible_realtime_48h(
    rt: u64,
    subs: Option<u64>,
    views_28d: Option<u64>,
    total_views: Option<u64>,
) -> bool {
    if let Some(tv) = total_views {
        if rt > tv.saturating_mul(2).max(5_000) {
            return true;
        }
    }
    if let Some(v28) = views_28d {
        if subs.unwrap_or(0) < 10_000 && rt > v28.saturating_mul(25).max(50_000) {
            return true;
        }
    }
    if subs.unwrap_or(0) < 1_000 && rt > 500_000 {
        return true;
    }
    false
}

fn is_same_video_entry(a: &VideoAnalyticsRecord, b: &VideoAnalyticsRecord) -> bool {
    let a_real_id = !a.video_id.is_empty()
        && !a.video_id.starts_with("studio-")
        && !a.video_id.starts_with("row-");
    let b_real_id = !b.video_id.is_empty()
        && !b.video_id.starts_with("studio-")
        && !b.video_id.starts_with("row-");
    if a_real_id && b_real_id {
        return a.video_id == b.video_id;
    }
    titles_fuzzy_match(&a.title, &b.title)
}

fn merge_recent_videos(
    old_list: &[VideoAnalyticsRecord],
    incoming_list: Vec<VideoAnalyticsRecord>,
) -> Vec<VideoAnalyticsRecord> {
    const MAX_RECENT_VIDEOS: usize = 60;
    if incoming_list.is_empty() {
        return old_list.to_vec();
    }
    if old_list.is_empty() {
        return incoming_list.into_iter().take(MAX_RECENT_VIDEOS).collect();
    }
    let mut merged: Vec<VideoAnalyticsRecord> = Vec::with_capacity(MAX_RECENT_VIDEOS);
    for inc in incoming_list {
        let matched_old = old_list.iter().find(|o| is_same_video_entry(o, &inc));
        let item = merge_video_record(matched_old, inc);
        if !merged.iter().any(|m| is_same_video_entry(m, &item)) {
            merged.push(item);
        }
        if merged.len() >= MAX_RECENT_VIDEOS {
            break;
        }
    }
    for old_item in old_list {
        if merged.len() >= MAX_RECENT_VIDEOS {
            break;
        }
        if !merged.iter().any(|m| is_same_video_entry(m, old_item)) {
            merged.push(old_item.clone());
        }
    }
    merged
}

fn recompute_diag_coverage(diag: &mut SweepDiagnostics, snap: &ChannelAnalyticsSnapshot) {
    let mut captured = Vec::with_capacity(7);
    let mut missing = Vec::with_capacity(7);
    let checks = [
        ("views28d", snap.views_28d.is_some()),
        ("watchTimeHours28d", snap.watch_time_hours_28d.is_some()),
        ("impressions28d", snap.impressions_28d.is_some()),
        ("ctr28dPercent", snap.ctr_28d_percent.is_some()),
        ("avgViewDuration28d", snap.avg_view_duration_28d.is_some()),
        ("avgPercentageViewed28d", snap.avg_percentage_viewed_28d.is_some()),
        ("realtimeViews48h", snap.realtime_views_48h.is_some()),
    ];
    for (name, present) in checks {
        if present {
            captured.push(name.to_string());
        } else {
            missing.push(name.to_string());
        }
    }
    let priv_videos = snap
        .recent_videos
        .iter()
        .filter(|v| {
            v.impressions.is_some()
                || v.ctr_percent.is_some()
                || v.avg_percentage_viewed.is_some()
                || v.watch_time_hours.is_some()
        })
        .count() as u32;
    diag.videos_with_private_metrics = Some(priv_videos);
    diag.captured_fields = captured;
    diag.missing_fields = missing;
}

fn merge_sweep_diagnostics(
    old_diag_opt: Option<&SweepDiagnostics>,
    inc_diag_opt: Option<&SweepDiagnostics>,
    incoming_sweep_status: Option<&str>,
    merged_snap: &ChannelAnalyticsSnapshot,
) -> Option<SweepDiagnostics> {
    let mut diag = match (old_diag_opt, inc_diag_opt) {
        (None, None) => return None,
        (Some(o), None) => sanitize_sweep_diagnostics(o),
        (None, Some(i)) => sanitize_sweep_diagnostics(i),
        (Some(o), Some(i)) => {
            let old_s = sanitize_sweep_diagnostics(o);
            let mut inc_s = sanitize_sweep_diagnostics(i);
            let active_v3_completion = matches!(
                inc_s.mode.as_deref(),
                Some("visible_active_tab" | "mv3_visible_tab")
            ) || matches!(incoming_sweep_status, Some("completed" | "aborted"));
            if !active_v3_completion && inc_s.mode.as_deref() == Some("native_tab_fallback") {
                if inc_s.explore_rows_28d.unwrap_or(0) == 0 && old_s.explore_rows_28d.unwrap_or(0) > 0 {
                    inc_s.explore_rows_28d = old_s.explore_rows_28d;
                }
                if inc_s.explore_rows_lifetime.unwrap_or(0) == 0 && old_s.explore_rows_lifetime.unwrap_or(0) > 0 {
                    inc_s.explore_rows_lifetime = old_s.explore_rows_lifetime;
                }
                inc_s.steps_planned = match (old_s.steps_planned, inc_s.steps_planned) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (a, b) => b.or(a),
                };
                inc_s.steps_completed = match (old_s.steps_completed, inc_s.steps_completed) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (a, b) => b.or(a),
                };
                inc_s.duration_ms = match (old_s.duration_ms, inc_s.duration_ms) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (a, b) => b.or(a),
                };
            }
            inc_s
        }
    };
    recompute_diag_coverage(&mut diag, merged_snap);
    Some(sanitize_sweep_diagnostics(&diag))
}

/// Mescla um novo snapshot de analytics com o anterior do perfil, mantendo dados complementares.
pub fn merge_analytics_snapshot(
    existing: Option<&ChannelAnalyticsSnapshot>,
    mut incoming: ChannelAnalyticsSnapshot,
) -> ChannelAnalyticsSnapshot {
    if incoming.collected_at.trim().is_empty() {
        incoming.collected_at = Utc::now().to_rfc3339();
    }
    if incoming.source.trim().is_empty() {
        incoming.source = "studio_extension".to_string();
    }

    let Some(old) = existing else {
        sanitize_stored_analytics_snapshot(&mut incoming);
        return incoming;
    };

    let merged_latest = match (old.latest_video.as_ref(), incoming.latest_video.take()) {
        (Some(old_v), Some(new_v)) => Some(merge_video_record(Some(old_v), new_v)),
        (None, Some(new_v)) => Some(new_v),
        (Some(old_v), None) => Some(old_v.clone()),
        (None, None) => None,
    };

    let recent_videos = merge_recent_videos(&old.recent_videos, incoming.recent_videos);

    let preserve_studio_source =
        incoming.source == "public_collector" && old.source == "studio_extension";
    let eff_subs = if preserve_studio_source {
        old.subscribers.or(incoming.subscribers)
    } else {
        incoming.subscribers.or(old.subscribers)
    };
    let eff_v28 = incoming.views_28d.or(old.views_28d);
    let valid_old_tv = old
        .total_views
        .filter(|&tv| !is_implausible_partial_total_views(tv, eff_v28));
    let valid_inc_tv = incoming
        .total_views
        .filter(|&tv| !is_implausible_partial_total_views(tv, eff_v28));
    let eff_tv = match (valid_old_tv, valid_inc_tv) {
        (Some(old_tv), Some(inc_tv)) if incoming.source == "public_collector" && inc_tv < old_tv => {
            Some(old_tv)
        }
        (old_v, inc_v) => inc_v.or(old_v),
    };

    let sanitized_incoming_rt = incoming
        .realtime_views_48h
        .filter(|&rt| !is_implausible_realtime_48h(rt, eff_subs, eff_v28, eff_tv));
    let sanitized_old_rt = old
        .realtime_views_48h
        .filter(|&rt| !is_implausible_realtime_48h(rt, eff_subs, eff_v28, eff_tv));

    let merged_auth_required = match incoming.studio_auth_required {
        Some(v) => Some(v),
        None if incoming.studio_sweep_status.as_deref() == Some("completed")
            || eff_v28.is_some() =>
        {
            Some(false)
        }
        None => old.studio_auth_required,
    };

    let merged_source = if preserve_studio_source {
        old.source.clone()
    } else {
        incoming.source
    };
    let merged_subs_text = if preserve_studio_source {
        old.subscribers_text
            .clone()
            .or_else(|| incoming.subscribers_text.clone())
    } else {
        incoming
            .subscribers_text
            .or_else(|| old.subscribers_text.clone())
    };
    let merged_title = if preserve_studio_source {
        old.channel_title
            .clone()
            .or_else(|| incoming.channel_title.clone())
    } else {
        incoming.channel_title.or_else(|| old.channel_title.clone())
    };

    let mut merged = ChannelAnalyticsSnapshot {
        collected_at: incoming.collected_at,
        source: merged_source,
        channel_id: incoming.channel_id.or_else(|| old.channel_id.clone()),
        channel_handle: incoming
            .channel_handle
            .or_else(|| old.channel_handle.clone()),
        channel_title: merged_title,
        subscribers: eff_subs,
        subscribers_text: merged_subs_text,
        subscribers_delta_28d: incoming
            .subscribers_delta_28d
            .or_else(|| old.subscribers_delta_28d.clone()),
        total_views: eff_tv,
        total_videos: incoming.total_videos.or(old.total_videos),
        views_28d: eff_v28,
        views_28d_text: incoming
            .views_28d_text
            .or_else(|| old.views_28d_text.clone()),
        watch_time_hours_28d: incoming.watch_time_hours_28d.or(old.watch_time_hours_28d),
        watch_time_hours_28d_text: incoming
            .watch_time_hours_28d_text
            .or_else(|| old.watch_time_hours_28d_text.clone()),
        estimated_revenue_28d: incoming
            .estimated_revenue_28d
            .or_else(|| old.estimated_revenue_28d.clone()),
        rpm_28d: incoming.rpm_28d.or_else(|| old.rpm_28d.clone()),
        impressions_28d: incoming.impressions_28d.or(old.impressions_28d),
        ctr_28d_percent: incoming.ctr_28d_percent.or(old.ctr_28d_percent),
        avg_view_duration_28d: incoming
            .avg_view_duration_28d
            .or_else(|| old.avg_view_duration_28d.clone()),
        avg_percentage_viewed_28d: incoming
            .avg_percentage_viewed_28d
            .or(old.avg_percentage_viewed_28d),
        realtime_views_48h: sanitized_incoming_rt.or(sanitized_old_rt),
        realtime_views_60m: incoming.realtime_views_60m.or(old.realtime_views_60m),
        latest_video: merged_latest,
        recent_videos,
        studio_sweep_status: sanitize_sweep_status(
            incoming
                .studio_sweep_status
                .as_deref()
                .or(old.studio_sweep_status.as_deref()),
        ),
        studio_sweep_completed_at: incoming
            .studio_sweep_completed_at
            .or_else(|| old.studio_sweep_completed_at.clone()),
        studio_auth_required: merged_auth_required,
        collector_version: incoming
            .collector_version
            .or_else(|| old.collector_version.clone()),
        sweep_diagnostics: None,
        extension_sw_status: sanitize_extension_sw_status(
            incoming
                .extension_sw_status
                .as_deref()
                .or(old.extension_sw_status.as_deref()),
        ),
        collect_mode: sanitize_collect_mode(
            incoming
                .collect_mode
                .as_deref()
                .or(old.collect_mode.as_deref()),
        ),
        extension_sw_version: sanitize_semver_short(
            incoming
                .extension_sw_version
                .as_deref()
                .or(old.extension_sw_version.as_deref()),
        ),
        expected_extension_version: sanitize_semver_short(
            incoming
                .expected_extension_version
                .as_deref()
                .or(old.expected_extension_version.as_deref()),
        ),
        sw_outdated: incoming.sw_outdated.or(old.sw_outdated),
        last_supabase_sync_at: incoming
            .last_supabase_sync_at
            .or_else(|| old.last_supabase_sync_at.clone()),
        last_supabase_sync_status: incoming
            .last_supabase_sync_status
            .or_else(|| old.last_supabase_sync_status.clone()),
    };
    sanitize_stored_analytics_snapshot(&mut merged);
    merged.sweep_diagnostics = merge_sweep_diagnostics(
        old.sweep_diagnostics.as_ref(),
        incoming.sweep_diagnostics.as_ref(),
        incoming.studio_sweep_status.as_deref(),
        &merged,
    );
    merged
}

/// Converte textos compactos do YouTube (ex.: `"14,2 mil"`, `"1,5 mi"`, `"12.345 visualizações"`, `"840"`) em `u64`.
pub fn parse_human_count_pt_en(raw: &str) -> Option<u64> {
    let lower = raw.trim().to_lowercase();
    if lower.is_empty() {
        return None;
    }
    if lower.contains("nenhum") || lower.contains("no views") || lower.contains("no subscribers") {
        return Some(0);
    }

    let multiplier: f64 = if lower.contains("bi") {
        1_000_000_000.0
    } else if lower.contains("mi") || lower.contains("m ") || lower.ends_with('m') {
        if lower.contains("mil") {
            1_000.0
        } else {
            1_000_000.0
        }
    } else if lower.contains("mil") || lower.contains('k') {
        1_000.0
    } else {
        1.0
    };

    // Extrai primeiro token numérico com dígitos, ponto ou vírgula
    let mut num_token = String::new();
    let mut started = false;
    for ch in lower.chars() {
        if ch.is_ascii_digit() || (started && (ch == '.' || ch == ',')) {
            started = true;
            num_token.push(ch);
        } else if started {
            break;
        }
    }
    let clean_token = num_token.trim_matches(|c| c == '.' || c == ',');
    if clean_token.is_empty() {
        return None;
    }

    if multiplier > 1.0 {
        let normalized = clean_token.replace(',', ".");
        let val: f64 = normalized.parse().ok()?;
        Some((val * multiplier).round() as u64)
    } else {
        // Sem multiplicador: pontos e vírgulas costumam ser separadores de milhar ("12.345" ou "12,345")
        let digits_only: String = clean_token.chars().filter(|c| c.is_ascii_digit()).collect();
        digits_only.parse::<u64>().ok()
    }
}

fn extract_between<'a>(haystack: &'a str, start_pat: &str, end_pat: &str) -> Option<&'a str> {
    let start_idx = haystack.find(start_pat)? + start_pat.len();
    let rest = &haystack[start_idx..];
    let end_idx = rest.find(end_pat)?;
    Some(&rest[..end_idx])
}

fn unescape_xml_entities(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
}

fn build_channel_page_url(query: &str) -> Result<String, String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err("Informe o @handle, ID do canal (UC...) ou URL do canal na conta.".to_string());
    }
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        return Ok(trimmed.to_string());
    }
    if trimmed.starts_with('@') {
        return Ok(format!("https://www.youtube.com/{trimmed}"));
    }
    if trimmed.starts_with("UC") && trimmed.len() >= 20 && !trimmed.contains(' ') {
        return Ok(format!("https://www.youtube.com/channel/{trimmed}"));
    }
    Ok(format!("https://www.youtube.com/@{}", trimmed.trim_start_matches('@')))
}

fn curl_fetch_text(url: &str, proxy_cfg: Option<&GroupProxyConfig>) -> Result<String, String> {
    let mut cmd = Command::new("curl.exe");
    hide_console_window(&mut cmd);
    cmd.args([
        "-L",
        "-s",
        "--compressed",
        "--max-time",
        "12",
        "-H",
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "-H",
        "Accept-Language: pt-BR,pt;q=0.9,en-US;q=0.8",
    ]);
    if let Some(proxy_url) = proxy_cfg.and_then(GroupProxyConfig::curl_proxy_url) {
        cmd.args(["--proxy", &proxy_url]);
    }
    cmd.arg(url);

    let out = cmd
        .output()
        .map_err(|e| format!("Falha ao executar curl.exe: {e}"))?;
    if !out.status.success() {
        return Err(format!("Falha de rede ao consultar {url} (código {:?})", out.status.code()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Parseia o feed XML oficial do YouTube (`https://www.youtube.com/feeds/videos.xml?channel_id=UC...`),
/// extraindo o título do canal, o último vídeo completo e a lista dos vídeos recentes.
pub fn parse_youtube_feed_xml(xml: &str) -> (Option<String>, Vec<VideoAnalyticsRecord>) {
    let channel_title = extract_between(xml, "<title>", "</title>").map(unescape_xml_entities);
    let mut videos = Vec::new();

    let mut cursor = xml;
    while let Some(entry_start) = cursor.find("<entry>") {
        let after_start = &cursor[entry_start + 7..];
        let Some(entry_end) = after_start.find("</entry>") else {
            break;
        };
        let entry = &after_start[..entry_end];
        cursor = &after_start[entry_end + 8..];

        let video_id = extract_between(entry, "<yt:videoId>", "</yt:videoId>")
            .unwrap_or("")
            .trim()
            .to_string();
        if video_id.is_empty() {
            continue;
        }
        let title = extract_between(entry, "<title>", "</title>")
            .map(unescape_xml_entities)
            .unwrap_or_default();
        let published_at = extract_between(entry, "<published>", "</published>")
            .map(|s| s.trim().to_string());
        let views = extract_between(entry, "views=\"", "\"")
            .and_then(|v| v.trim().parse::<u64>().ok());
        let likes = extract_between(entry, "<media:starRating count=\"", "\"")
            .and_then(|v| v.trim().parse::<u64>().ok());
        let thumbnail_url = extract_between(entry, "<media:thumbnail url=\"", "\"")
            .map(|s| s.trim().to_string())
            .or_else(|| Some(format!("https://i.ytimg.com/vi/{video_id}/hqdefault.jpg")));

        videos.push(VideoAnalyticsRecord {
            url: Some(format!("https://www.youtube.com/watch?v={video_id}")),
            video_id,
            title,
            published_at,
            thumbnail_url,
            views,
            views_text: views.map(|v| v.to_string()),
            likes,
            ..Default::default()
        });
    }

    (channel_title, videos)
}

/// Extrai `(total_views, total_videos)` reais do HTML da página principal ou `/about` do canal
/// (`aboutChannelViewModel` moderno do YouTube em PT-BR/EN-US + fallback legado `simpleText`).
/// Nunca fabrica `total_views` a partir de soma parcial de RSS (`AN-004`).
pub fn parse_channel_about_html(html: &str) -> (Option<u64>, Option<u64>) {
    let mut total_views: Option<u64> = None;
    let mut total_videos: Option<u64> = None;

    // 1. Bloco moderno `aboutChannelViewModel` (contém viewCountText e videoCountText oficiais do canal)
    let about_slice = html
        .find("\"aboutChannelViewModel\"")
        .map(|idx| &html[idx..])
        .unwrap_or(html);

    if let Some(vw_txt) = extract_between(about_slice, "\"viewCountText\":\"", "\"")
        .or_else(|| extract_between(html, "\"viewCountText\":{\"simpleText\":\"", "\""))
        .or_else(|| extract_between(html, "\"viewCountText\":\"", "\""))
    {
        let trimmed = vw_txt.trim();
        let low = trimmed.to_lowercase();
        if !low.is_empty() && !low.contains("nenhum") && !low.contains("no views") {
            total_views = parse_human_count_pt_en(trimmed);
        }
    }

    if let Some(vid_txt) = extract_between(about_slice, "\"videoCountText\":\"", "\"")
        .or_else(|| extract_between(html, "\"videosCountText\":{\"runs\":[{\"text\":\"", "\""))
        .or_else(|| extract_between(html, "\"videoCountText\":\"", "\""))
    {
        total_videos = parse_human_count_pt_en(vid_txt);
    }

    (total_views, total_videos)
}

/// Coleta dados públicos do canal e do último vídeo diretamente pelo Backend Rust (sem abrir navegador).
pub fn probe_public_youtube_analytics(
    channel_query: &str,
    existing_channel_id: Option<&str>,
    proxy_cfg: Option<&GroupProxyConfig>,
) -> Result<ChannelAnalyticsSnapshot, String> {
    let mut resolved_channel_id: Option<String> = existing_channel_id
        .map(str::trim)
        .filter(|s| s.starts_with("UC") && s.len() >= 20)
        .map(str::to_string);

    let trimmed_q = channel_query.trim();
    if resolved_channel_id.is_none() && trimmed_q.starts_with("UC") && trimmed_q.len() >= 20 {
        resolved_channel_id = Some(trimmed_q.to_string());
    }

    let mut subscribers: Option<u64> = None;
    let mut subscribers_text: Option<String> = None;
    let mut total_views: Option<u64> = None;
    let mut total_videos: Option<u64> = None;
    let mut channel_title: Option<String> = None;
    let mut channel_handle: Option<String> = if trimmed_q.starts_with('@') {
        Some(trimmed_q.to_string())
    } else {
        None
    };

    // 1. Consulta a página pública do canal para extrair channel_id, inscritos e total de vídeos
    if !trimmed_q.is_empty() || resolved_channel_id.is_some() {
        let target_q = if !trimmed_q.is_empty() {
            trimmed_q
        } else {
            resolved_channel_id.as_deref().unwrap_or("")
        };
        if let Ok(page_url) = build_channel_page_url(target_q) {
            if let Ok(html) = curl_fetch_text(&page_url, proxy_cfg) {
                if resolved_channel_id.is_none() {
                    resolved_channel_id = extract_between(&html, "\"externalId\":\"", "\"")
                        .or_else(|| extract_between(&html, "\"channelId\":\"", "\""))
                        .or_else(|| extract_between(&html, "channel_id=", "\""))
                        .filter(|id| id.starts_with("UC"))
                        .map(str::to_string);
                }
                if channel_handle.is_none() {
                    if let Some(vanity) = extract_between(&html, "\"vanityChannelUrl\":\"https://www.youtube.com/@", "\"")
                        .or_else(|| extract_between(&html, "\"vanityChannelUrl\":\"http://www.youtube.com/@", "\""))
                        .or_else(|| extract_between(&html, "\"canonicalBaseUrl\":\"/@", "\""))
                        .or_else(|| extract_between(&html, "\"ownerProfileUrl\":\"https://www.youtube.com/@", "\""))
                        .or_else(|| extract_between(&html, "\"ownerProfileUrl\":\"http://www.youtube.com/@", "\""))
                    {
                        let clean_vanity = vanity
                            .split(|c| c == '/' || c == '?' || c == '&' || c == '"')
                            .next()
                            .unwrap_or("")
                            .trim();
                        if !clean_vanity.is_empty() {
                            channel_handle = Some(format!("@{clean_vanity}"));
                        }
                    }
                }
                if let Some(sub_txt) = extract_between(&html, "\"subscriberCountText\":{\"simpleText\":\"", "\"")
                    .or_else(|| extract_between(&html, "\"subscriberCountText\":{\"accessibility\":{\"accessibilityData\":{\"label\":\"", "\""))
                    .or_else(|| extract_between(&html, "\"metadataParts\":[{\"text\":{\"content\":\"", " inscrit"))
                {
                    let clean_sub = if sub_txt.contains("inscrit") || sub_txt.contains("subscriber") {
                        sub_txt.to_string()
                    } else {
                        format!("{sub_txt} inscritos")
                    };
                    subscribers = parse_human_count_pt_en(&clean_sub);
                    subscribers_text = Some(clean_sub);
                }
                let (parsed_tv, parsed_tvids) = parse_channel_about_html(&html);
                if total_videos.is_none() {
                    total_videos = parsed_tvids;
                }
                if total_views.is_none() {
                    total_views = parsed_tv;
                }
                if let Some(og_title) = extract_between(&html, "<meta property=\"og:title\" content=\"", "\">") {
                    channel_title = Some(unescape_xml_entities(og_title));
                }
            }
        }
    }

    let Some(cid) = resolved_channel_id else {
        return Err(
            "Não foi possível localizar o Channel ID (UC...) público deste canal. Verifique o @handle configurado no perfil ou abra o YouTube Studio com a Extensão Passiva ativa."
                .to_string(),
        );
    };

    // 1b. Se total_views ou total_videos ainda não veio na home, consulta a página oficial `/about`
    // (onde o YouTube moderno expõe `aboutChannelViewModel.viewCountText`). Nunca soma RSS parcial!
    if total_views.is_none() || total_videos.is_none() {
        let about_url = format!("https://www.youtube.com/channel/{cid}/about");
        if let Ok(about_html) = curl_fetch_text(&about_url, proxy_cfg) {
            let (about_tv, about_tvids) = parse_channel_about_html(&about_html);
            if total_views.is_none() {
                total_views = about_tv;
            }
            if total_videos.is_none() {
                total_videos = about_tvids;
            }
        }
    }

    // 2. Consulta o Feed XML oficial do canal para obter o Último Vídeo e vídeos recentes com precisão exata
    let feed_url = format!("https://www.youtube.com/feeds/videos.xml?channel_id={cid}");
    let xml = curl_fetch_text(&feed_url, proxy_cfg)?;
    let (feed_title, mut recent_videos) = parse_youtube_feed_xml(&xml);
    if channel_title.is_none() {
        channel_title = feed_title;
    }

    // 3. Se houver um último vídeo no feed, enriquece duração e comentários consultando a página pública do vídeo
    if let Some(first_vid) = recent_videos.first_mut() {
        let watch_url = format!("https://www.youtube.com/watch?v={}", first_vid.video_id);
        if let Ok(vhtml) = curl_fetch_text(&watch_url, proxy_cfg) {
            if let Some(exact_views) = extract_between(&vhtml, "\"viewCount\":\"", "\"")
                .and_then(|s| s.parse::<u64>().ok())
            {
                first_vid.views = Some(exact_views);
                first_vid.views_text = Some(exact_views.to_string());
            }
            if let Some(len_sec) = extract_between(&vhtml, "\"lengthSeconds\":\"", "\"")
                .and_then(|s| s.parse::<u64>().ok())
            {
                first_vid.duration_seconds = Some(len_sec);
            }
            if first_vid.likes.is_none() {
                if let Some(likes) = extract_between(&vhtml, "\"likeCount\":", ",")
                    .and_then(|s| s.trim().trim_matches('"').parse::<u64>().ok())
                {
                    first_vid.likes = Some(likes);
                }
            }
            if first_vid.comments.is_none() {
                if let Some(comments_txt) =
                    extract_between(&vhtml, "\"commentCount\":{\"simpleText\":\"", "\"")
                {
                    first_vid.comments = parse_human_count_pt_en(comments_txt);
                }
            }
        }
    }

    let latest_video = recent_videos.first().cloned();
    // AN-004: Nunca fabricar `total_views` somando apenas os ~15 vídeos do feed RSS.
    // Se nem a home nem `/about` retornaram o total real do canal, mantém `None`.

    Ok(ChannelAnalyticsSnapshot {
        collected_at: Utc::now().to_rfc3339(),
        source: "public_collector".to_string(),
        channel_id: Some(cid),
        channel_handle,
        channel_title,
        subscribers,
        subscribers_text,
        total_views,
        total_videos,
        latest_video,
        recent_videos,
        ..Default::default()
    })
}

/// Gera o script SQL completo (PostgreSQL / Supabase) para o usuário colar no SQL Editor do Supabase.
pub fn generate_supabase_sql_schema(cfg: &SupabaseConfig) -> String {
    let ch_table = if cfg.channels_table.trim().is_empty() {
        "youtube_channel_analytics"
    } else {
        cfg.channels_table.trim()
    };
    let vid_table = if cfg.videos_table.trim().is_empty() {
        "youtube_video_analytics"
    } else {
        cfg.videos_table.trim()
    };
    let hist_table = if cfg.history_table.trim().is_empty() {
        "youtube_analytics_history"
    } else {
        cfg.history_table.trim()
    };

    format!(
        r#"-- ============================================================================
-- SCHEMA SUPABASE • ANTIDETECT YOUTUBE ANALYTICS & ÚLTIMO VÍDEO
-- Cole este SQL no "SQL Editor" do seu projeto Supabase e clique em "Run".
-- ============================================================================

-- 1. Tabela Principal por Canal (Upsert automático pelo profile_id + resumo do último vídeo)
CREATE TABLE IF NOT EXISTS public.{ch_table} (
  profile_id                        TEXT PRIMARY KEY,
  profile_name                      TEXT NOT NULL,
  group_id                          TEXT NOT NULL,
  channel_handle                    TEXT,
  channel_id                        TEXT,
  channel_title                     TEXT,
  source                            TEXT NOT NULL DEFAULT 'studio_extension',
  subscribers                       BIGINT,
  subscribers_delta_28d             TEXT,
  total_views                       BIGINT,
  total_videos                      BIGINT,
  views_28d                         BIGINT,
  watch_time_hours_28d              DOUBLE PRECISION,
  estimated_revenue_28d             TEXT,
  rpm_28d                           TEXT,
  impressions_28d                   BIGINT,
  ctr_28d_percent                   DOUBLE PRECISION,
  avg_view_duration_28d             TEXT,
  avg_percentage_viewed_28d         DOUBLE PRECISION,
  realtime_views_48h                BIGINT,
  realtime_views_60m                BIGINT,
  -- Campos dedicados ao ÚLTIMO VÍDEO do canal para consultas rápidas:
  latest_video_id                   TEXT,
  latest_video_title                TEXT,
  latest_video_published_at         TEXT,
  latest_video_url                  TEXT,
  latest_video_views                BIGINT,
  latest_video_likes                BIGINT,
  latest_video_comments             BIGINT,
  latest_video_impressions          BIGINT,
  latest_video_ctr_percent          DOUBLE PRECISION,
  latest_video_avg_view_duration    TEXT,
  latest_video_avg_pct_viewed       DOUBLE PRECISION,
  latest_video_watch_time_hours     DOUBLE PRECISION,
  latest_video_subscribers_gained   BIGINT,
  latest_video_estimated_revenue    TEXT,
  latest_video_ranking_by_views     TEXT,
  latest_video_realtime_48h         BIGINT,
  latest_video_json                 JSONB,
  recent_videos_json                JSONB,
  collected_at                      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at                        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. Tabela Detalhada de Vídeos por Canal (Upsert por profile_id + video_id)
CREATE TABLE IF NOT EXISTS public.{vid_table} (
  profile_id              TEXT NOT NULL,
  video_id                TEXT NOT NULL,
  profile_name            TEXT NOT NULL,
  channel_handle          TEXT,
  is_latest_video         BOOLEAN NOT NULL DEFAULT false,
  title                   TEXT NOT NULL,
  published_at            TEXT,
  url                     TEXT,
  thumbnail_url           TEXT,
  views                   BIGINT,
  likes                   BIGINT,
  comments                BIGINT,
  impressions             BIGINT,
  ctr_percent             DOUBLE PRECISION,
  avg_view_duration       TEXT,
  avg_percentage_viewed   DOUBLE PRECISION,
  watch_time_hours        DOUBLE PRECISION,
  subscribers_gained      BIGINT,
  estimated_revenue       TEXT,
  rpm                     TEXT,
  ranking_by_views        TEXT,
  realtime_views_48h      BIGINT,
  duration_seconds        BIGINT,
  collected_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (profile_id, video_id)
);

-- 3. Histórico Temporal de Coletas (Append-Only para gráficos de evolução)
CREATE TABLE IF NOT EXISTS public.{hist_table} (
  id                      BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  profile_id              TEXT NOT NULL,
  profile_name            TEXT NOT NULL,
  channel_handle          TEXT,
  source                  TEXT NOT NULL,
  subscribers             BIGINT,
  views_28d               BIGINT,
  watch_time_hours_28d    DOUBLE PRECISION,
  realtime_views_48h      BIGINT,
  latest_video_id         TEXT,
  latest_video_title      TEXT,
  latest_video_views      BIGINT,
  latest_video_ctr_pct    DOUBLE PRECISION,
  latest_video_avg_dur    TEXT,
  snapshot_json           JSONB NOT NULL,
  recorded_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_{hist_table}_profile_recorded
  ON public.{hist_table} (profile_id, recorded_at DESC);
"#
    )
}

#[derive(Debug, Default)]
struct SupabaseSchemaDiscovery {
    has_managet_schema: bool,
    has_flat_channel_table: bool,
    has_flat_video_table: bool,
    has_flat_history_table: bool,
}

fn curl_supabase_json(
    method: &str,
    endpoint_url: &str,
    api_key: &str,
    prefer_header: Option<&str>,
    json_payload: Option<&serde_json::Value>,
) -> Result<serde_json::Value, String> {
    use std::io::Write;
    use std::process::Stdio;

    let clean_key = api_key.trim();
    let apikey_header = format!("apikey: {clean_key}");
    let mut cmd = Command::new("curl.exe");
    hide_console_window(&mut cmd);
    cmd.args([
        "-s",
        "-S",
        "--max-time",
        "15",
        "-X",
        method,
        "-H",
        &apikey_header,
        "-H",
        "Accept: application/json",
    ]);

    // Chaves modernas `sb_secret_...` / `sb_publishable_...` devem ir apenas no header `apikey`;
    // chaves JWT legadas (`eyJ...`) também aceitam Authorization Bearer.
    let auth_header;
    if clean_key.starts_with("eyJ") {
        auth_header = format!("Authorization: Bearer {clean_key}");
        cmd.args(["-H", &auth_header]);
    }

    let prefer_val;
    if let Some(pref) = prefer_header {
        prefer_val = format!("Prefer: {pref}");
        cmd.args(["-H", &prefer_val]);
    }

    let body_str = match json_payload {
        Some(val) => {
            cmd.args(["-H", "Content-Type: application/json", "--data-binary", "@-"]);
            Some(
                serde_json::to_string(val)
                    .map_err(|e| format!("Erro ao serializar JSON para Supabase: {e}"))?,
            )
        }
        None => None,
    };

    cmd.args(["-w", "\n__HTTP_STATUS__:%{http_code}", endpoint_url])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if body_str.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Falha ao invocar curl.exe para Supabase: {e}"))?;
    if let Some(body) = body_str {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(body.as_bytes());
        }
    }

    let out = child
        .wait_with_output()
        .map_err(|e| format!("Falha ao aguardar resposta do Supabase: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();

    if let Some((body_part, code_part)) = stdout.rsplit_once("__HTTP_STATUS__:") {
        let status_code: u16 = code_part.trim().parse().unwrap_or(0);
        let detail = body_part.trim();
        if (200..300).contains(&status_code) {
            if detail.is_empty() {
                return Ok(serde_json::Value::Null);
            }
            return serde_json::from_str::<serde_json::Value>(detail)
                .or_else(|_| Ok(serde_json::Value::String(detail.to_string())));
        }
        return Err(format!(
            "Supabase retornou HTTP {status_code}: {}",
            if detail.is_empty() { &stderr } else { detail }
        ));
    }

    Err(format!(
        "Não foi possível conectar ao Supabase em {endpoint_url}: {stderr}"
    ))
}

/// Consulta primeiro a especificação OpenAPI do Supabase (`/rest/v1/`) para descobrir
/// quais tabelas já existem no projeto (esquema MANAGET ou tabelas planas).
fn discover_supabase_tables(
    base: &str,
    api_key: &str,
    ch_table: &str,
    vid_table: &str,
    hist_table: &str,
) -> Result<SupabaseSchemaDiscovery, String> {
    let spec_url = format!("{base}/rest/v1/");
    let spec = curl_supabase_json("GET", &spec_url, api_key, None, None)?;
    let defs = spec
        .get("definitions")
        .and_then(|d| d.as_object())
        .ok_or_else(|| "Não foi possível ler o catálogo de tabelas (definitions) no Supabase.".to_string())?;

    let has_managet = defs.contains_key("workspaces")
        && defs.contains_key("channels")
        && defs.contains_key("videos")
        && defs.contains_key("metric_definitions")
        && defs.contains_key("metric_snapshots");

    Ok(SupabaseSchemaDiscovery {
        has_managet_schema: has_managet,
        has_flat_channel_table: defs.contains_key(ch_table),
        has_flat_video_table: defs.contains_key(vid_table),
        has_flat_history_table: defs.contains_key(hist_table),
    })
}

/// Converte `"05:14"` ou `"1:02:10"` em segundos para gravação em `yt.analytics.avg_view_duration_sec`.
pub fn parse_duration_to_seconds(raw: &str) -> Option<f64> {
    let clean = raw.trim();
    if clean.is_empty() {
        return None;
    }
    let parts: Vec<&str> = clean.split(':').collect();
    match parts.len() {
        2 => {
            let m: f64 = parts[0].trim().parse().ok()?;
            let s: f64 = parts[1].trim().parse().ok()?;
            Some(m * 60.0 + s)
        }
        3 => {
            let h: f64 = parts[0].trim().parse().ok()?;
            let m: f64 = parts[1].trim().parse().ok()?;
            let s: f64 = parts[2].trim().parse().ok()?;
            Some(h * 3600.0 + m * 60.0 + s)
        }
        _ => None,
    }
}

/// Extrai valor numérico de strings monetárias (`"R$ 1.850,42"`, `"$12.50"`).
pub fn parse_money_to_f64(raw: &str) -> Option<f64> {
    let filtered: String = raw
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == '.' || *c == ',')
        .collect();
    if filtered.is_empty() {
        return None;
    }
    let normalized = if filtered.contains(',') && filtered.contains('.') {
        filtered.replace('.', "").replace(',', ".")
    } else if filtered.contains(',') {
        filtered.replace(',', ".")
    } else {
        filtered
    };
    normalized.parse::<f64>().ok()
}

fn valid_iso_timestamp(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.len() >= 10 && chrono::DateTime::parse_from_rfc3339(s).is_ok() {
        return Some(s.to_string());
    }
    if s.len() == 10 && NaiveDate::parse_from_str(s, "%Y-%m-%d").is_ok() {
        return Some(format!("{s}T00:00:00Z"));
    }
    None
}

fn normalize_handle_key(raw: &str) -> String {
    raw.trim().trim_start_matches('@').to_ascii_lowercase()
}

fn resolve_default_owner_uuid(base: &str, api_key: &str) -> String {
    let auth_url = format!("{base}/auth/v1/admin/users?per_page=1");
    if let Ok(val) = curl_supabase_json("GET", &auth_url, api_key, None, None) {
        if let Some(first_id) = val
            .get("users")
            .and_then(|u| u.as_array())
            .and_then(|arr| arr.first())
            .and_then(|obj| obj.get("id"))
            .and_then(|id| id.as_str())
        {
            if !first_id.trim().is_empty() {
                return first_id.to_string();
            }
        }
    }
    "00000000-0000-4000-8000-000000000001".to_string()
}

fn ensure_managet_workspace(base: &str, api_key: &str) -> Result<(String, String), String> {
    let ws_url = format!("{base}/rest/v1/workspaces?select=id,created_by,name&order=created_at.asc&limit=1");
    let existing = curl_supabase_json("GET", &ws_url, api_key, None, None)?;
    if let Some(first) = existing.as_array().and_then(|a| a.first()) {
        if let Some(id) = first.get("id").and_then(|v| v.as_str()) {
            let owner = first
                .get("created_by")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| resolve_default_owner_uuid(base, api_key));
            return Ok((id.to_string(), owner));
        }
    }

    let owner_id = resolve_default_owner_uuid(base, api_key);
    let new_ws_id = Uuid::new_v4().to_string();
    let ws_body = serde_json::json!({
        "id": new_ws_id,
        "name": "MANAGET • Canais YouTube",
        "slug": "managet-canais-youtube",
        "settings_json": { "source": "antidetect_launcher" },
        "version": 1,
        "created_by": owner_id
    });
    let created = curl_supabase_json(
        "POST",
        &format!("{base}/rest/v1/workspaces"),
        api_key,
        Some("return=representation"),
        Some(&ws_body),
    )?;
    let ws_id = created
        .as_array()
        .and_then(|a| a.first())
        .and_then(|o| o.get("id"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or(new_ws_id);
    Ok((ws_id, owner_id))
}

/// Resolve a correspondência de um perfil local contra as linhas de `public.channels` sem criar duplicatas.
/// Precedência: 1) `id == profile_uuid`, 2) `external_channel_id`, 3) `handle` normalizado,
/// 4) `display_name` case-insensitive (comparando `profile_display_name` e `snap_channel_title`).
pub fn match_managet_channel_row(
    rows: &[serde_json::Value],
    profile_uuid_str: &str,
    external_channel_id: Option<&str>,
    effective_handle: Option<&str>,
    profile_display_name: &str,
    snap_channel_title: Option<&str>,
) -> Option<String> {
    let target_handle_norm = effective_handle.map(normalize_handle_key).unwrap_or_default();

    // 1. Correspondência exata por profile_uuid
    if let Some(found) = rows
        .iter()
        .find(|r| r.get("id").and_then(|v| v.as_str()) == Some(profile_uuid_str))
    {
        return found.get("id").and_then(|v| v.as_str()).map(str::to_string);
    }

    // 2. Correspondência por external_channel_id (UC...)
    if let Some(cid) = external_channel_id.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(found) = rows.iter().find(|r| {
            r.get("external_channel_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                == Some(cid)
        }) {
            return found.get("id").and_then(|v| v.as_str()).map(str::to_string);
        }
    }

    // 3. Correspondência por handle (@canal)
    if !target_handle_norm.is_empty() {
        if let Some(found) = rows.iter().find(|r| {
            r.get("handle")
                .and_then(|v| v.as_str())
                .map(normalize_handle_key)
                .as_deref()
                == Some(target_handle_norm.as_str())
        }) {
            return found.get("id").and_then(|v| v.as_str()).map(str::to_string);
        }
    }

    // 4. Correspondência por display_name (case-insensitive, checando profile.display_name e snap.channel_title)
    let prof_name = profile_display_name.trim();
    let snap_name = snap_channel_title.map(str::trim).filter(|s| !s.is_empty());
    rows.iter()
        .find(|r| {
            r.get("display_name")
                .and_then(|v| v.as_str())
                .map(|s| {
                    let row_name = s.trim();
                    (!prof_name.is_empty() && row_name.eq_ignore_ascii_case(prof_name))
                        || snap_name
                            .map(|sn| row_name.eq_ignore_ascii_case(sn))
                            .unwrap_or(false)
                })
                .unwrap_or(false)
        })
        .and_then(|found| found.get("id").and_then(|v| v.as_str()).map(str::to_string))
}

fn ensure_managet_channel(
    base: &str,
    api_key: &str,
    workspace_id: &str,
    owner_id: &str,
    profile: &AccountProfileRecord,
    snap: &ChannelAnalyticsSnapshot,
    effective_handle: Option<&str>,
) -> Result<String, String> {
    let list_url = format!(
        "{base}/rest/v1/channels?workspace_id=eq.{workspace_id}&select=id,external_channel_id,display_name,handle"
    );
    let rows = curl_supabase_json("GET", &list_url, api_key, None, None)?;
    let profile_uuid_str = profile.profile_uuid.to_string();

    let matched_id = rows.as_array().and_then(|arr| {
        match_managet_channel_row(
            arr,
            &profile_uuid_str,
            snap.channel_id.as_deref(),
            effective_handle,
            &profile.display_name,
            snap.channel_title.as_deref(),
        )
    });

    let display_name = snap
        .channel_title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&profile.display_name);

    let now_iso = Utc::now().to_rfc3339();
    if let Some(existing_id) = matched_id {
        let mut patch_map = serde_json::Map::new();
        patch_map.insert(
            "display_name".to_string(),
            serde_json::Value::String(display_name.to_string()),
        );
        patch_map.insert("updated_at".to_string(), serde_json::Value::String(now_iso));
        if let Some(h) = effective_handle {
            patch_map.insert("handle".to_string(), serde_json::Value::String(h.to_string()));
        }
        if let Some(ref cid) = snap.channel_id {
            if !cid.trim().is_empty() {
                patch_map.insert(
                    "external_channel_id".to_string(),
                    serde_json::Value::String(cid.clone()),
                );
            }
        }
        let patch_url = format!("{base}/rest/v1/channels?id=eq.{existing_id}");
        let _ = curl_supabase_json(
            "PATCH",
            &patch_url,
            api_key,
            Some("return=minimal"),
            Some(&serde_json::Value::Object(patch_map)),
        )?;
        Ok(existing_id)
    } else {
        let create_body = serde_json::json!({
            "id": profile_uuid_str,
            "workspace_id": workspace_id,
            "platform": "youtube",
            "external_channel_id": snap.channel_id,
            "display_name": display_name,
            "handle": effective_handle,
            "status": "active",
            "version": 1,
            "created_by": owner_id,
            "updated_at": now_iso,
        });
        let created = curl_supabase_json(
            "POST",
            &format!("{base}/rest/v1/channels"),
            api_key,
            Some("return=representation"),
            Some(&create_body),
        )?;
        Ok(created
            .as_array()
            .and_then(|a| a.first())
            .and_then(|o| o.get("id"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or(profile_uuid_str))
    }
}

fn ensure_managet_video(
    base: &str,
    api_key: &str,
    workspace_id: &str,
    channel_id: &str,
    source: &str,
    vid: &VideoAnalyticsRecord,
) -> Result<String, String> {
    let ext_id = if vid.video_id.trim().is_empty() {
        "latest".to_string()
    } else {
        vid.video_id.trim().to_string()
    };
    let check_url = format!(
        "{base}/rest/v1/videos?workspace_id=eq.{workspace_id}&channel_id=eq.{channel_id}&external_video_id=eq.{ext_id}&select=id&limit=1"
    );
    let existing = curl_supabase_json("GET", &check_url, api_key, None, None)?;
    let now_iso = Utc::now().to_rfc3339();
    let canonical_url = vid
        .url
        .clone()
        .unwrap_or_else(|| format!("https://www.youtube.com/watch?v={ext_id}"));
    let title = if vid.title.trim().is_empty() {
        format!("Vídeo {ext_id}")
    } else {
        vid.title.trim().to_string()
    };
    let pub_iso = valid_iso_timestamp(vid.published_at.as_deref());

    if let Some(found_id) = existing
        .as_array()
        .and_then(|a| a.first())
        .and_then(|o| o.get("id"))
        .and_then(|v| v.as_str())
    {
        let mut patch = serde_json::Map::new();
        patch.insert("title".to_string(), serde_json::Value::String(title));
        patch.insert(
            "canonical_url".to_string(),
            serde_json::Value::String(canonical_url),
        );
        patch.insert(
            "source".to_string(),
            serde_json::Value::String(source.to_string()),
        );
        patch.insert(
            "source_updated_at".to_string(),
            serde_json::Value::String(now_iso.clone()),
        );
        patch.insert("updated_at".to_string(), serde_json::Value::String(now_iso));
        if let Some(dur) = vid.duration_seconds {
            patch.insert("duration_seconds".to_string(), serde_json::json!(dur));
        }
        if let Some(ref thumb) = vid.thumbnail_url {
            patch.insert(
                "thumbnail_url".to_string(),
                serde_json::Value::String(thumb.clone()),
            );
        }
        if let Some(p_iso) = pub_iso {
            patch.insert("published_at".to_string(), serde_json::Value::String(p_iso));
        }
        let patch_url = format!("{base}/rest/v1/videos?id=eq.{found_id}");
        let _ = curl_supabase_json(
            "PATCH",
            &patch_url,
            api_key,
            Some("return=minimal"),
            Some(&serde_json::Value::Object(patch)),
        )?;
        return Ok(found_id.to_string());
    }

    let new_vid_uuid = Uuid::new_v4().to_string();
    let create_body = serde_json::json!({
        "id": new_vid_uuid,
        "workspace_id": workspace_id,
        "channel_id": channel_id,
        "platform": "youtube",
        "external_video_id": ext_id,
        "canonical_url": canonical_url,
        "title": title,
        "description": "",
        "format": "long",
        "duration_seconds": vid.duration_seconds,
        "published_at": pub_iso,
        "thumbnail_url": vid.thumbnail_url,
        "privacy_status": "public",
        "tags_json": [],
        "source": source,
        "source_updated_at": now_iso,
    });
    let created = curl_supabase_json(
        "POST",
        &format!("{base}/rest/v1/videos"),
        api_key,
        Some("return=representation"),
        Some(&create_body),
    )?;
    Ok(created
        .as_array()
        .and_then(|a| a.first())
        .and_then(|o| o.get("id"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or(new_vid_uuid))
}

fn ensure_extra_managet_metric_definitions(base: &str, api_key: &str) {
    let existing = curl_supabase_json(
        "GET",
        &format!("{base}/rest/v1/metric_definitions?select=metric_id"),
        api_key,
        None,
        None,
    )
    .ok();
    let known: std::collections::HashSet<String> = existing
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|item| {
            item.get("metric_id")
                .and_then(|m| m.as_str())
                .map(str::to_string)
        })
        .collect();

    let extras = [
        (
            "yt.channel.views_total",
            "Views totais do canal",
            "public_snapshot",
            "youtube_data_api",
            vec!["snapshot"],
        ),
        (
            "yt.channel.videos_total",
            "Total de videos publicados",
            "public_snapshot",
            "youtube_data_api",
            vec!["snapshot"],
        ),
        (
            "yt.analytics.realtime_views_48h",
            "Visualizacoes em tempo real (48h)",
            "private_authorized",
            "antidetect_studio",
            vec!["snapshot", "day", "period_total"],
        ),
        (
            "yt.analytics.estimated_revenue",
            "Receita estimada (USD)",
            "private_monetary",
            "youtube_analytics_api",
            vec!["day", "period_total"],
        ),
        (
            "yt.analytics.rpm",
            "RPM por mil views (USD)",
            "private_monetary",
            "youtube_analytics_api",
            vec!["day", "period_total"],
        ),
    ];

    let missing: Vec<serde_json::Value> = extras
        .into_iter()
        .filter(|(id, _, _, _, _)| !known.contains(*id))
        .map(|(id, name, scope, src_api, grans)| {
            serde_json::json!({
                "metric_id": id,
                "catalog_version": "v1",
                "display_name": name,
                "visibility_scope": scope,
                "source_api": src_api,
                "allowed_granularities": grans,
                "allowed_dimensions": ["{}"],
                "supports_estimates": false,
                "description": "Sincronizado pelo Painel Antidetect"
            })
        })
        .collect();

    if !missing.is_empty() {
        let _ = curl_supabase_json(
            "POST",
            &format!("{base}/rest/v1/metric_definitions?on_conflict=metric_id"),
            api_key,
            Some("resolution=ignore-duplicates,return=minimal"),
            Some(&serde_json::Value::Array(missing)),
        );
    }
}

const ZERO_VIDEO_UUID: &str = "00000000-0000-0000-0000-000000000000";

type SnapshotNaturalKey = (String, String, String, String, String, String);

#[derive(Debug, Clone)]
struct LatestExistingRevision {
    revision: i64,
    availability: String,
    value_num: Option<f64>,
}

fn snapshot_natural_key(row: &serde_json::Value) -> Option<SnapshotNaturalKey> {
    let vid = row
        .get("video_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(ZERO_VIDEO_UUID)
        .to_string();
    let metric_id = row.get("metric_id")?.as_str()?.to_string();
    let period_start = row.get("period_start")?.as_str()?.to_string();
    let period_end = row.get("period_end")?.as_str()?.to_string();
    let granularity = row.get("granularity")?.as_str()?.to_string();
    let dimensions_hash = row
        .get("dimensions_hash")
        .and_then(|v| v.as_str())
        .unwrap_or("{}")
        .to_string();
    Some((
        vid,
        metric_id,
        period_start,
        period_end,
        granularity,
        dimensions_hash,
    ))
}

fn same_optional_f64(a: Option<f64>, b: Option<f64>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => (x - y).abs() <= 1e-6,
        _ => false,
    }
}

/// Resolve semântica de revisão idempotente (`AN-007`) para `public.metric_snapshots` antes do `POST`:
/// - Se já existe linha para a mesma chave natural com mesmo `availability` e `value_num`: omite (no-op, zero HTTP 409).
/// - Se existe linha mas o valor mudou: atribui `source_revision = max_rev + 1`.
/// - Se não existe linha prévia: atribui `source_revision = 1`.
/// Também deduplica chaves repetidas dentro do mesmo lote de candidatos.
pub fn plan_managet_snapshot_revisions(
    existing_rows: &[serde_json::Value],
    candidates: Vec<serde_json::Value>,
) -> Vec<serde_json::Value> {
    let mut latest_by_key: HashMap<SnapshotNaturalKey, LatestExistingRevision> = HashMap::new();

    for row in existing_rows {
        let Some(key) = snapshot_natural_key(row) else {
            continue;
        };
        let rev = row
            .get("source_revision")
            .and_then(|v| v.as_i64())
            .unwrap_or(1);
        let avail = row
            .get("availability")
            .and_then(|v| v.as_str())
            .unwrap_or("available")
            .to_string();
        let val = row.get("value_num").and_then(|v| v.as_f64());

        match latest_by_key.get(&key) {
            Some(prev) if prev.revision >= rev => {}
            _ => {
                latest_by_key.insert(
                    key,
                    LatestExistingRevision {
                        revision: rev,
                        availability: avail,
                        value_num: val,
                    },
                );
            }
        }
    }

    let mut to_insert = Vec::new();
    for mut cand in candidates {
        let Some(key) = snapshot_natural_key(&cand) else {
            continue;
        };
        let cand_avail = cand
            .get("availability")
            .and_then(|v| v.as_str())
            .unwrap_or("available")
            .to_string();
        let cand_val = cand.get("value_num").and_then(|v| v.as_f64());

        let next_rev = match latest_by_key.get(&key) {
            Some(prev) => {
                if prev.availability == cand_avail && same_optional_f64(prev.value_num, cand_val) {
                    continue;
                }
                prev.revision + 1
            }
            None => 1,
        };

        if let Some(obj) = cand.as_object_mut() {
            obj.insert("source_revision".to_string(), serde_json::json!(next_rev));
        }

        latest_by_key.insert(
            key,
            LatestExistingRevision {
                revision: next_rev,
                availability: cand_avail,
                value_num: cand_val,
            },
        );
        to_insert.push(cand);
    }

    to_insert
}

fn sync_to_managet_schema(
    base: &str,
    api_key: &str,
    profile: &AccountProfileRecord,
    snap: &ChannelAnalyticsSnapshot,
    effective_handle: Option<&str>,
) -> Result<usize, String> {
    let (ws_id, owner_id) = ensure_managet_workspace(base, api_key)?;
    let channel_uuid =
        ensure_managet_channel(base, api_key, &ws_id, &owner_id, profile, snap, effective_handle)?;

    ensure_extra_managet_metric_definitions(base, api_key);

    let today_str = Utc::now().format("%Y-%m-%d").to_string();
    let start_28d = (Utc::now() - chrono::Duration::days(28))
        .format("%Y-%m-%d")
        .to_string();
    let now_iso = Utc::now().to_rfc3339();
    let source = if snap.source.trim().is_empty() {
        "studio_extension"
    } else {
        snap.source.trim()
    };

    let mut snapshots: Vec<serde_json::Value> = Vec::new();
    let mut push_metric = |video_id: Option<&str>,
                           metric_id: &str,
                           visibility: &str,
                           period_start: &str,
                           granularity: &str,
                           value_num: f64| {
        snapshots.push(serde_json::json!({
            "workspace_id": ws_id,
            "channel_id": channel_uuid,
            "video_id": video_id,
            "metric_id": metric_id,
            "visibility_scope": visibility,
            "source": source,
            "source_revision": 1,
            "period_start": period_start,
            "period_end": today_str,
            "granularity": granularity,
            "dimensions_json": {},
            "dimensions_hash": "{}",
            "availability": "available",
            "value_num": value_num,
            "is_estimate": false,
            "fetched_at": now_iso,
        }));
    };

    // Métricas do canal
    if let Some(subs) = snap.subscribers {
        push_metric(None, "yt.channel.subscribers_total", "private_authorized", &today_str, "snapshot", subs as f64);
    }
    if let Some(tv) = snap.total_views {
        push_metric(None, "yt.channel.views_total", "public_snapshot", &today_str, "snapshot", tv as f64);
    }
    if let Some(tvid) = snap.total_videos {
        push_metric(None, "yt.channel.videos_total", "public_snapshot", &today_str, "snapshot", tvid as f64);
    }
    if let Some(v28) = snap.views_28d {
        push_metric(None, "yt.analytics.views", "private_authorized", &start_28d, "period_total", v28 as f64);
    }
    if let Some(wh28) = snap.watch_time_hours_28d {
        push_metric(None, "yt.analytics.watch_time_minutes", "private_authorized", &start_28d, "period_total", wh28 * 60.0);
    }
    if let Some(imp28) = snap.impressions_28d {
        push_metric(None, "yt.analytics.impressions", "private_authorized", &start_28d, "period_total", imp28 as f64);
    }
    if let Some(ctr28) = snap.ctr_28d_percent {
        push_metric(None, "yt.analytics.impressions_ctr", "private_authorized", &start_28d, "period_total", ctr28);
    }
    if let Some(ref dur28) = snap.avg_view_duration_28d {
        if let Some(sec) = parse_duration_to_seconds(dur28) {
            push_metric(None, "yt.analytics.avg_view_duration_sec", "private_authorized", &start_28d, "period_total", sec);
        }
    }
    if let Some(pct28) = snap.avg_percentage_viewed_28d {
        push_metric(None, "yt.analytics.avg_view_percentage", "private_authorized", &start_28d, "period_total", pct28);
    }
    if let Some(rt48) = snap.realtime_views_48h {
        push_metric(None, "yt.analytics.realtime_views_48h", "private_authorized", &today_str, "snapshot", rt48 as f64);
    }
    if let Some(ref rev) = snap.estimated_revenue_28d {
        if let Some(val) = parse_money_to_f64(rev) {
            push_metric(None, "yt.analytics.estimated_revenue", "private_monetary", &start_28d, "period_total", val);
        }
    }
    if let Some(ref rpm) = snap.rpm_28d {
        if let Some(val) = parse_money_to_f64(rpm) {
            push_metric(None, "yt.analytics.rpm", "private_monetary", &start_28d, "period_total", val);
        }
    }

    // Último vídeo + vídeos recentes
    if let Some(ref lv) = snap.latest_video {
        let lv_uuid = ensure_managet_video(base, api_key, &ws_id, &channel_uuid, source, lv)?;
        let lv_id_opt = Some(lv_uuid.as_str());
        if let Some(v) = lv.views {
            push_metric(lv_id_opt, "yt.video.public_views", "public_snapshot", &today_str, "snapshot", v as f64);
        }
        if let Some(l) = lv.likes {
            push_metric(lv_id_opt, "yt.video.public_likes", "public_snapshot", &today_str, "snapshot", l as f64);
        }
        if let Some(c) = lv.comments {
            push_metric(lv_id_opt, "yt.video.public_comments", "public_snapshot", &today_str, "snapshot", c as f64);
        }
        if let Some(imp) = lv.impressions {
            push_metric(lv_id_opt, "yt.analytics.impressions", "private_authorized", &today_str, "period_total", imp as f64);
        }
        if let Some(ctr) = lv.ctr_percent {
            push_metric(lv_id_opt, "yt.analytics.impressions_ctr", "private_authorized", &today_str, "period_total", ctr);
        }
        if let Some(ref dur) = lv.avg_view_duration {
            if let Some(sec) = parse_duration_to_seconds(dur) {
                push_metric(lv_id_opt, "yt.analytics.avg_view_duration_sec", "private_authorized", &today_str, "period_total", sec);
            }
        }
        if let Some(pct) = lv.avg_percentage_viewed {
            push_metric(lv_id_opt, "yt.analytics.avg_view_percentage", "private_authorized", &today_str, "period_total", pct);
        }
        if let Some(wh) = lv.watch_time_hours {
            push_metric(lv_id_opt, "yt.analytics.watch_time_minutes", "private_authorized", &today_str, "period_total", wh * 60.0);
        }
        if let Some(sg) = lv.subscribers_gained {
            push_metric(lv_id_opt, "yt.analytics.subscribers_gained", "private_authorized", &today_str, "period_total", sg as f64);
        }
        if let Some(rt) = lv.realtime_views_48h {
            push_metric(lv_id_opt, "yt.analytics.realtime_views_48h", "private_authorized", &today_str, "snapshot", rt as f64);
        }
        if let Some(ref rev) = lv.estimated_revenue {
            if let Some(val) = parse_money_to_f64(rev) {
                push_metric(lv_id_opt, "yt.analytics.estimated_revenue", "private_monetary", &today_str, "period_total", val);
            }
        }
        if let Some(ref rpm) = lv.rpm {
            if let Some(val) = parse_money_to_f64(rpm) {
                push_metric(lv_id_opt, "yt.analytics.rpm", "private_monetary", &today_str, "period_total", val);
            }
        }
    }

    for rv in snap.recent_videos.iter().take(60) {
        if rv.video_id.trim().is_empty() {
            continue;
        }
        if snap
            .latest_video
            .as_ref()
            .map(|l| l.video_id == rv.video_id)
            .unwrap_or(false)
        {
            continue;
        }
        if let Ok(rv_uuid) = ensure_managet_video(base, api_key, &ws_id, &channel_uuid, source, rv) {
            let rv_id = Some(rv_uuid.as_str());
            if let Some(v) = rv.views {
                push_metric(rv_id, "yt.video.public_views", "public_snapshot", &today_str, "snapshot", v as f64);
            }
            if let Some(l) = rv.likes {
                push_metric(rv_id, "yt.video.public_likes", "public_snapshot", &today_str, "snapshot", l as f64);
            }
            if let Some(c) = rv.comments {
                push_metric(rv_id, "yt.video.public_comments", "public_snapshot", &today_str, "snapshot", c as f64);
            }
            if let Some(imp) = rv.impressions {
                push_metric(rv_id, "yt.analytics.impressions", "private_authorized", &today_str, "period_total", imp as f64);
            }
            if let Some(ctr) = rv.ctr_percent {
                push_metric(rv_id, "yt.analytics.impressions_ctr", "private_authorized", &today_str, "period_total", ctr);
            }
            if let Some(ref dur) = rv.avg_view_duration {
                if let Some(sec) = parse_duration_to_seconds(dur) {
                    push_metric(rv_id, "yt.analytics.avg_view_duration_sec", "private_authorized", &today_str, "period_total", sec);
                }
            }
            if let Some(pct) = rv.avg_percentage_viewed {
                push_metric(rv_id, "yt.analytics.avg_view_percentage", "private_authorized", &today_str, "period_total", pct);
            }
            if let Some(wh) = rv.watch_time_hours {
                push_metric(rv_id, "yt.analytics.watch_time_minutes", "private_authorized", &today_str, "period_total", wh * 60.0);
            }
        }
    }

    if snapshots.is_empty() {
        return Ok(0);
    }

    // Consulta revisões existentes do dia para evitar HTTP 409 (uq_metric_snapshot_natural)
    let existing_url = format!(
        "{base}/rest/v1/metric_snapshots?workspace_id=eq.{ws_id}&channel_id=eq.{channel_uuid}&period_end=eq.{today_str}&select=video_id,metric_id,period_start,period_end,granularity,dimensions_hash,source_revision,value_num,availability"
    );
    let existing_json = curl_supabase_json("GET", &existing_url, api_key, None, None)?;
    let existing_rows = existing_json.as_array().map(Vec::as_slice).unwrap_or(&[]);

    let to_insert = plan_managet_snapshot_revisions(existing_rows, snapshots);
    let snap_count = to_insert.len();
    if !to_insert.is_empty() {
        let _ = curl_supabase_json(
            "POST",
            &format!("{base}/rest/v1/metric_snapshots"),
            api_key,
            Some("return=minimal"),
            Some(&serde_json::Value::Array(to_insert)),
        )?;
    }

    Ok(snap_count)
}

/// Envia o snapshot consolidado do perfil diretamente para o Supabase via REST API (PostgREST).
/// Antes de enviar, consulta as tabelas existentes no Supabase (`/rest/v1/`):
/// - Se encontrar o esquema MANAGET (`workspaces`, `channels`, `videos`, `metric_snapshots`), sincroniza diretamente nele;
/// - Se encontrar as tabelas planas (`youtube_channel_analytics`, `youtube_video_analytics`), sincroniza nelas também.
pub fn sync_snapshot_to_supabase(
    cfg: &SupabaseConfig,
    profile: &AccountProfileRecord,
    snap: &ChannelAnalyticsSnapshot,
) -> Result<SupabaseSyncResultDto, String> {
    if !cfg.is_configured() {
        return Err(
            "Configure a URL do Projeto (https://xxx.supabase.co) e a API Key do Supabase antes de sincronizar."
                .to_string(),
        );
    }

    let base = cfg.normalized_base_url();
    let ch_table = if cfg.channels_table.trim().is_empty() {
        "youtube_channel_analytics"
    } else {
        cfg.channels_table.trim()
    };
    let vid_table = if cfg.videos_table.trim().is_empty() {
        "youtube_video_analytics"
    } else {
        cfg.videos_table.trim()
    };
    let hist_table = if cfg.history_table.trim().is_empty() {
        "youtube_analytics_history"
    } else {
        cfg.history_table.trim()
    };

    let schema = discover_supabase_tables(&base, &cfg.api_key, ch_table, vid_table, hist_table)?;
    if !schema.has_managet_schema && !schema.has_flat_channel_table {
        return Err(format!(
            "Nenhuma tabela compatível encontrada no Supabase (nem esquema MANAGET 'channels/videos/metric_snapshots' nem '{ch_table}'). Rode o SQL no SQL Editor do Supabase."
        ));
    }

    let now_iso = Utc::now().to_rfc3339();
    let latest = snap.latest_video.as_ref();
    let effective_handle = snap
        .channel_handle
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let h = profile.channel_handle.trim();
            if h.is_empty() {
                None
            } else {
                Some(h)
            }
        });

    let mut targets_msg: Vec<String> = Vec::new();

    if schema.has_managet_schema {
        let count = sync_to_managet_schema(&base, &cfg.api_key, profile, snap, effective_handle)?;
        targets_msg.push(format!("MANAGET (channels/videos + {count} métricas)"));
    }

    if schema.has_flat_channel_table {
        let channel_row = serde_json::json!({
            "profile_id": profile.id,
            "profile_name": profile.display_name,
            "group_id": profile.group_id,
            "channel_handle": effective_handle,
            "channel_id": snap.channel_id,
            "channel_title": snap.channel_title,
            "source": snap.source,
            "subscribers": snap.subscribers,
            "subscribers_delta_28d": snap.subscribers_delta_28d,
            "total_views": snap.total_views,
            "total_videos": snap.total_videos,
            "views_28d": snap.views_28d,
            "watch_time_hours_28d": snap.watch_time_hours_28d,
            "estimated_revenue_28d": snap.estimated_revenue_28d,
            "rpm_28d": snap.rpm_28d,
            "impressions_28d": snap.impressions_28d,
            "ctr_28d_percent": snap.ctr_28d_percent,
            "avg_view_duration_28d": snap.avg_view_duration_28d,
            "avg_percentage_viewed_28d": snap.avg_percentage_viewed_28d,
            "realtime_views_48h": snap.realtime_views_48h,
            "realtime_views_60m": snap.realtime_views_60m,
            "latest_video_id": latest.map(|v| v.video_id.as_str()),
            "latest_video_title": latest.map(|v| v.title.as_str()),
            "latest_video_published_at": latest.and_then(|v| v.published_at.as_deref()),
            "latest_video_url": latest.and_then(|v| v.url.as_deref()),
            "latest_video_views": latest.and_then(|v| v.views),
            "latest_video_likes": latest.and_then(|v| v.likes),
            "latest_video_comments": latest.and_then(|v| v.comments),
            "latest_video_impressions": latest.and_then(|v| v.impressions),
            "latest_video_ctr_percent": latest.and_then(|v| v.ctr_percent),
            "latest_video_avg_view_duration": latest.and_then(|v| v.avg_view_duration.as_deref()),
            "latest_video_avg_pct_viewed": latest.and_then(|v| v.avg_percentage_viewed),
            "latest_video_watch_time_hours": latest.and_then(|v| v.watch_time_hours),
            "latest_video_subscribers_gained": latest.and_then(|v| v.subscribers_gained),
            "latest_video_estimated_revenue": latest.and_then(|v| v.estimated_revenue.as_deref()),
            "latest_video_ranking_by_views": latest.and_then(|v| v.ranking_by_views.as_deref()),
            "latest_video_realtime_48h": latest.and_then(|v| v.realtime_views_48h),
            "latest_video_json": latest,
            "recent_videos_json": snap.recent_videos,
            "collected_at": snap.collected_at,
            "updated_at": now_iso,
        });

        let ch_url = format!("{base}/rest/v1/{ch_table}?on_conflict=profile_id");
        let _ = curl_supabase_json(
            "POST",
            &ch_url,
            &cfg.api_key,
            Some("resolution=merge-duplicates,return=minimal"),
            Some(&channel_row),
        )?;

        if schema.has_flat_video_table {
            let mut videos_to_upsert: Vec<serde_json::Value> = Vec::new();
            if let Some(lv) = latest {
                let vid_key = if lv.video_id.trim().is_empty() {
                    "latest".to_string()
                } else {
                    lv.video_id.clone()
                };
                videos_to_upsert.push(serde_json::json!({
                    "profile_id": profile.id,
                    "video_id": vid_key,
                    "profile_name": profile.display_name,
                    "channel_handle": effective_handle,
                    "is_latest_video": true,
                    "title": lv.title,
                    "published_at": lv.published_at,
                    "url": lv.url,
                    "thumbnail_url": lv.thumbnail_url,
                    "views": lv.views,
                    "likes": lv.likes,
                    "comments": lv.comments,
                    "impressions": lv.impressions,
                    "ctr_percent": lv.ctr_percent,
                    "avg_view_duration": lv.avg_view_duration,
                    "avg_percentage_viewed": lv.avg_percentage_viewed,
                    "watch_time_hours": lv.watch_time_hours,
                    "subscribers_gained": lv.subscribers_gained,
                    "estimated_revenue": lv.estimated_revenue,
                    "rpm": lv.rpm,
                    "ranking_by_views": lv.ranking_by_views,
                    "realtime_views_48h": lv.realtime_views_48h,
                    "duration_seconds": lv.duration_seconds,
                    "collected_at": snap.collected_at,
                    "updated_at": now_iso,
                }));
            }

            for rv in snap.recent_videos.iter().take(60) {
                if rv.video_id.trim().is_empty() {
                    continue;
                }
                if latest.map(|l| l.video_id == rv.video_id).unwrap_or(false) {
                    continue;
                }
                videos_to_upsert.push(serde_json::json!({
                    "profile_id": profile.id,
                    "video_id": rv.video_id,
                    "profile_name": profile.display_name,
                    "channel_handle": effective_handle,
                    "is_latest_video": false,
                    "title": rv.title,
                    "published_at": rv.published_at,
                    "url": rv.url,
                    "thumbnail_url": rv.thumbnail_url,
                    "views": rv.views,
                    "likes": rv.likes,
                    "comments": rv.comments,
                    "impressions": rv.impressions,
                    "ctr_percent": rv.ctr_percent,
                    "avg_view_duration": rv.avg_view_duration,
                    "avg_percentage_viewed": rv.avg_percentage_viewed,
                    "watch_time_hours": rv.watch_time_hours,
                    "subscribers_gained": rv.subscribers_gained,
                    "estimated_revenue": rv.estimated_revenue,
                    "rpm": rv.rpm,
                    "ranking_by_views": rv.ranking_by_views,
                    "realtime_views_48h": rv.realtime_views_48h,
                    "duration_seconds": rv.duration_seconds,
                    "collected_at": snap.collected_at,
                    "updated_at": now_iso,
                }));
            }

            if !videos_to_upsert.is_empty() {
                let vid_url = format!("{base}/rest/v1/{vid_table}?on_conflict=profile_id,video_id");
                let _ = curl_supabase_json(
                    "POST",
                    &vid_url,
                    &cfg.api_key,
                    Some("resolution=merge-duplicates,return=minimal"),
                    Some(&serde_json::Value::Array(videos_to_upsert)),
                );
            }
        }

        if schema.has_flat_history_table {
            let hist_row = serde_json::json!({
                "profile_id": profile.id,
                "profile_name": profile.display_name,
                "channel_handle": effective_handle,
                "source": snap.source,
                "subscribers": snap.subscribers,
                "views_28d": snap.views_28d,
                "watch_time_hours_28d": snap.watch_time_hours_28d,
                "realtime_views_48h": snap.realtime_views_48h,
                "latest_video_id": latest.map(|v| v.video_id.as_str()),
                "latest_video_title": latest.map(|v| v.title.as_str()),
                "latest_video_views": latest.and_then(|v| v.views),
                "latest_video_ctr_pct": latest.and_then(|v| v.ctr_percent),
                "latest_video_avg_dur": latest.and_then(|v| v.avg_view_duration.as_deref()),
                "snapshot_json": snap,
                "recorded_at": now_iso,
            });
            let hist_url = format!("{base}/rest/v1/{hist_table}");
            let _ = curl_supabase_json(
                "POST",
                &hist_url,
                &cfg.api_key,
                Some("return=minimal"),
                Some(&hist_row),
            );
        }

        targets_msg.push(ch_table.to_string());
    }

    Ok(SupabaseSyncResultDto {
        profile_id: profile.id.clone(),
        profile_name: profile.display_name.clone(),
        synced_at: now_iso,
        success: true,
        message: format!("Sincronizado no Supabase: {}.", targets_msg.join(" + ")),
    })
}

/// Gera a Extensão Passiva Zero-Pegada (Manifest V3) exclusiva deste perfil dentro de
/// `<data_dir>/antidetect-analytics-ext`.
/// - Sem `web_accessible_resources` (invisível para scripts da página);
/// - Roda somente em `ISOLATED` world em `https://studio.youtube.com/*`;
/// - Nunca clica nem modifica o DOM do YouTube Studio;
/// - Envia o snapshot pelo `Service Worker` para `127.0.0.1:4580` que persiste e envia ao Supabase.
pub fn write_profile_analytics_extension(
    profile: &AccountProfileRecord,
    data_dir: &Path,
) -> Result<PathBuf, String> {
    let ext_dir = data_dir.join("antidetect-analytics-ext");
    fs::create_dir_all(&ext_dir)
        .map_err(|e| format!("Falha ao criar pasta da extensão {:?}: {e}", ext_dir))?;

    let safe_name = profile.display_name.replace('"', "'");
    let manifest_json = serde_json::json!({
        "manifest_version": 3,
        "name": format!("Studio Telemetry Sync • {}", safe_name),
        "version": "3.1.0",
        "description": "Coletor de navegação guiada segura em Isolated World (Zero-Pegada v3.1) para sincronizar métricas completas do YouTube Studio com o Painel Local / VideoForge2.",
        "permissions": ["storage", "tabs", "alarms"],
        "host_permissions": [
            "http://127.0.0.1/*"
        ],
        "background": {
            "service_worker": "background.js"
        },
        "action": {
            "default_title": "Antidetect • Analytics & Último Vídeo",
            "default_popup": "popup.html"
        },
        "content_scripts": [
            {
                "matches": ["https://studio.youtube.com/*"],
                "js": ["content.js"],
                "run_at": "document_idle",
                "world": "ISOLATED"
            }
        ]
    });

    let manifest_str = serde_json::to_string_pretty(&manifest_json)
        .map_err(|e| format!("Erro ao gerar manifest.json: {e}"))?;
    fs::write(ext_dir.join("manifest.json"), manifest_str)
        .map_err(|e| format!("Erro ao gravar manifest.json: {e}"))?;

    let profile_id_js = serde_json::to_string(&profile.id).unwrap_or_else(|_| "\"\"".to_string());
    let profile_name_js =
        serde_json::to_string(&profile.display_name).unwrap_or_else(|_| "\"\"".to_string());
    let token_js =
        serde_json::to_string(&profile.analytics_token).unwrap_or_else(|_| "\"\"".to_string());
    let _color_js =
        serde_json::to_string(&profile.color_hex).unwrap_or_else(|_| "\"#52f21d\"".to_string());

    let background_js = format!(
        r#"// Service Worker Isolado v3.1.0 (Zero-Pegada) — Navegação Segura Visível (active: true) + Restauração de Aba + Jitter Humano + Kill-Switch + Comando Loopback + Auto-Reload
const PROFILE_ID = {profile_id_js};
const PROFILE_NAME = {profile_name_js};
const ANALYTICS_TOKEN = {token_js};
const COLLECTOR_VERSION = "3.1.0";
const PORTS = [4580, 4581, 4582, 4583];
const SWEEP_COOLDOWN_MS = 15 * 60 * 1000;
const RETRY_MISSING_MS = 5 * 60 * 1000;
const SWEEP_LOCK_TTL_MS = 180 * 1000;
const STEP_TIMEOUT_MS = 22 * 1000;
const EXPLORE_STEP_TIMEOUT_MS = 28 * 1000;
const STEP_DELAY_MIN_MS = 2200;
const STEP_DELAY_MAX_MS = 4200;
const COMMAND_POLL_INTERVAL_MS = 3500;
const AUTO_RELOAD_COOLDOWN_MS = 60 * 1000;
const COMMAND_ALARM_NAME = "antidetect_collect_cmd_poll";

let activeSweep = null; // {{ channelId, tabId, previousActiveTabId, previousWindowId, queue, index, startedAt, stepTimer, delayTimer, globalTimer, authRequired, timedOutSteps, stepsCompleted, abortedReason, commandId }}
let sweepStarting = false;
let commandPollInFlight = false;
let autoReloadInProgress = false;
let lastCommandPollAt = 0;
let lastWorkingPort = PORTS[0];
let fastPollTimer = null;
const sessionMergedByChannel = new Map();

function parseSemverTuple(raw) {{
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  const m = trimmed.match(/^(\d+)\.(\d+)\.(\d+)(?:[-+][0-9A-Za-z.-]+)?$/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}}

function compareSemver(a, b) {{
  const pa = parseSemverTuple(a);
  const pb = parseSemverTuple(b);
  if (!pa || !pb) return 0;
  for (let i = 0; i < 3; i++) {{
    if (pa[i] > pb[i]) return 1;
    if (pa[i] < pb[i]) return -1;
  }}
  return 0;
}}

async function maybeAutoReloadExtension(expectedVersion, commandBody = null) {{
  if (activeSweep || sweepStarting || autoReloadInProgress) {{
    return {{ reloaded: false, reason: "busy" }};
  }}
  if (commandBody && (commandBody.hasCommand || commandBody.command)) {{
    return {{ reloaded: false, reason: "command_pending" }};
  }}
  if (compareSemver(expectedVersion, COLLECTOR_VERSION) <= 0) {{
    return {{ reloaded: false, reason: "up_to_date" }};
  }}
  if (!chrome.runtime || typeof chrome.runtime.reload !== "function") {{
    return {{ reloaded: false, reason: "reload_unavailable" }};
  }}
  autoReloadInProgress = true;
  try {{
    const st = await chrome.storage.local.get(["lastAutoReloadAt"]);
    const lastAt = Number(st?.lastAutoReloadAt || 0);
    if (Number.isFinite(lastAt) && lastAt > 0 && Date.now() - lastAt < AUTO_RELOAD_COOLDOWN_MS) {{
      autoReloadInProgress = false;
      return {{ reloaded: false, reason: "cooldown" }};
    }}
    await chrome.storage.local.set({{ lastAutoReloadAt: Date.now() }});
    chrome.runtime.reload();
    return {{ reloaded: true }};
  }} catch (_e) {{
    autoReloadInProgress = false;
    return {{ reloaded: false, reason: "reload_error" }};
  }}
}}

function humanDelayMs(minMs = STEP_DELAY_MIN_MS, maxMs = STEP_DELAY_MAX_MS) {{
  const lo = Math.max(0, Number(minMs) || STEP_DELAY_MIN_MS);
  const hi = Math.max(lo, Number(maxMs) || STEP_DELAY_MAX_MS);
  if (hi === lo) return lo;
  let r = Math.random();
  try {{
    if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {{
      const buf = new Uint32Array(1);
      crypto.getRandomValues(buf);
      r = buf[0] / 4294967296;
    }}
  }} catch (_e) {{}}
  return lo + Math.floor(r * (hi - lo + 1));
}}

function isSensitiveStudioOrAuthUrl(rawUrl) {{
  const low = String(rawUrl || "").toLowerCase();
  if (!low) return false;
  if (
    low.includes("accounts.google.com") ||
    low.includes("myaccount.google.com") ||
    low.includes("adsense.google.com")
  ) {{
    return true;
  }}
  if (low.includes("studio.youtube.com")) {{
    return (
      low.includes("/videos/upload") ||
      low.includes("/upload") ||
      low.includes("/monetization") ||
      low.includes("/editing") ||
      low.includes("/settings") ||
      low.includes("/copyright")
    );
  }}
  return false;
}}

function isAllowedStudioCollectorUrl(rawUrl) {{
  const raw = String(rawUrl || "").trim();
  if (!raw) return false;
  if (!/^https:\/\/studio\.youtube\.com(?:\/|$|\?)/i.test(raw)) {{
    return false;
  }}
  return !isSensitiveStudioOrAuthUrl(raw);
}}

function isValidChannelId(cid) {{
  return typeof cid === "string" && /^UC[A-Za-z0-9_-]{{18,38}}$/.test(cid.trim());
}}

function isValidVideoId(vid) {{
  return typeof vid === "string" && /^[A-Za-z0-9_-]{{11}}$/.test(vid.trim());
}}

function extractChannelIdFromUrl(rawUrl) {{
  const m = String(rawUrl || "").match(/\/channel\/(UC[A-Za-z0-9_-]{{18,38}})/);
  return m && isValidChannelId(m[1]) ? m[1] : null;
}}

function orderedPorts() {{
  const list = [lastWorkingPort];
  for (const p of PORTS) {{
    if (!list.includes(p)) list.push(p);
  }}
  return list;
}}

function mergeLocalVideo(oldV, newV) {{
  if (!oldV) return newV || null;
  if (!newV) return oldV;
  const sameId =
    (oldV.videoId && newV.videoId && oldV.videoId === newV.videoId) ||
    (!newV.videoId || newV.videoId.startsWith("studio-"));
  if (!sameId && newV.videoId && !newV.videoId.startsWith("studio-")) {{
    return newV;
  }}
  return {{
    videoId: (newV.videoId && !newV.videoId.startsWith("studio-")) ? newV.videoId : oldV.videoId,
    title: newV.title || oldV.title,
    publishedAt: newV.publishedAt ?? oldV.publishedAt ?? null,
    url: newV.url ?? oldV.url ?? null,
    thumbnailUrl: newV.thumbnailUrl ?? oldV.thumbnailUrl ?? null,
    views: newV.views ?? oldV.views ?? null,
    viewsText: newV.viewsText ?? oldV.viewsText ?? null,
    likes: newV.likes ?? oldV.likes ?? null,
    comments: newV.comments ?? oldV.comments ?? null,
    impressions: newV.impressions ?? oldV.impressions ?? null,
    ctrPercent: newV.ctrPercent ?? oldV.ctrPercent ?? null,
    avgViewDuration: newV.avgViewDuration ?? oldV.avgViewDuration ?? null,
    avgPercentageViewed: newV.avgPercentageViewed ?? oldV.avgPercentageViewed ?? null,
    watchTimeHours: newV.watchTimeHours ?? oldV.watchTimeHours ?? null,
    subscribersGained: newV.subscribersGained ?? oldV.subscribersGained ?? null,
    estimatedRevenue: newV.estimatedRevenue ?? oldV.estimatedRevenue ?? null,
    rpm: newV.rpm ?? oldV.rpm ?? null,
    rankingByViews: newV.rankingByViews ?? oldV.rankingByViews ?? null,
    realtimeViews48h: newV.realtimeViews48h ?? oldV.realtimeViews48h ?? null,
    durationSeconds: newV.durationSeconds ?? oldV.durationSeconds ?? null
  }};
}}

function sameLocalVideo(a, b) {{
  if (!a || !b) return false;
  const aReal = a.videoId && !a.videoId.startsWith("studio-") && !a.videoId.startsWith("row-");
  const bReal = b.videoId && !b.videoId.startsWith("studio-") && !b.videoId.startsWith("row-");
  if (aReal && bReal) return a.videoId === b.videoId;
  const ta = String(a.title || "").trim().toLowerCase().replace(/[\s.…]+$/g, "");
  const tb = String(b.title || "").trim().toLowerCase().replace(/[\s.…]+$/g, "");
  return Boolean(ta && tb && (ta === tb || (Math.min(ta.length, tb.length) >= 12 && (ta.startsWith(tb) || tb.startsWith(ta)))));
}}

function mergeLocalRecentVideos(oldList, newList) {{
  const MAX_RECENT = 60;
  const olds = Array.isArray(oldList) ? oldList : [];
  const news = Array.isArray(newList) ? newList : [];
  if (news.length === 0) return olds;
  if (olds.length === 0) return news.slice(0, MAX_RECENT);
  const out = [];
  for (const nv of news) {{
    const match = olds.find((ov) => sameLocalVideo(ov, nv));
    const item = mergeLocalVideo(match, nv);
    if (!out.some((x) => sameLocalVideo(x, item))) out.push(item);
    if (out.length >= MAX_RECENT) break;
  }}
  for (const ov of olds) {{
    if (out.length >= MAX_RECENT) break;
    if (!out.some((x) => sameLocalVideo(x, ov))) out.push(ov);
  }}
  return out;
}}

function mergeLocalSnapshots(oldSnap, newSnap, routeMeta = null) {{
  if (!oldSnap) return newSnap;
  if (!newSnap) return oldSnap;
  const isPartialSubtab = Boolean(routeMeta && routeMeta.isPartialContentSubtab);
  const keepViews28d = isPartialSubtab && oldSnap.views28d != null;
  const keepWatch28d = isPartialSubtab && oldSnap.watchTimeHours28d != null;
  return {{
    collectedAt: newSnap.collectedAt || oldSnap.collectedAt,
    source: newSnap.source || oldSnap.source || "studio_extension",
    collectorVersion: newSnap.collectorVersion || oldSnap.collectorVersion || COLLECTOR_VERSION,
    channelId: newSnap.channelId ?? oldSnap.channelId ?? null,
    channelTitle: newSnap.channelTitle ?? oldSnap.channelTitle ?? null,
    subscribers: newSnap.subscribers ?? oldSnap.subscribers ?? null,
    subscribersText: newSnap.subscribersText ?? oldSnap.subscribersText ?? null,
    subscribersDelta28d: newSnap.subscribersDelta28d ?? oldSnap.subscribersDelta28d ?? null,
    views28d: keepViews28d ? oldSnap.views28d : (newSnap.views28d ?? oldSnap.views28d ?? null),
    views28dText: keepViews28d ? oldSnap.views28dText : (newSnap.views28dText ?? oldSnap.views28dText ?? null),
    watchTimeHours28d: keepWatch28d ? oldSnap.watchTimeHours28d : (newSnap.watchTimeHours28d ?? oldSnap.watchTimeHours28d ?? null),
    watchTimeHours28dText: keepWatch28d ? oldSnap.watchTimeHours28dText : (newSnap.watchTimeHours28dText ?? oldSnap.watchTimeHours28dText ?? null),
    impressions28d: newSnap.impressions28d ?? oldSnap.impressions28d ?? null,
    ctr28dPercent: newSnap.ctr28dPercent ?? oldSnap.ctr28dPercent ?? null,
    avgViewDuration28d: newSnap.avgViewDuration28d ?? oldSnap.avgViewDuration28d ?? null,
    avgPercentageViewed28d: newSnap.avgPercentageViewed28d ?? oldSnap.avgPercentageViewed28d ?? null,
    estimatedRevenue28d: newSnap.estimatedRevenue28d ?? oldSnap.estimatedRevenue28d ?? null,
    rpm28d: newSnap.rpm28d ?? oldSnap.rpm28d ?? null,
    realtimeViews48h: newSnap.realtimeViews48h ?? oldSnap.realtimeViews48h ?? null,
    realtimeViews60m: newSnap.realtimeViews60m ?? oldSnap.realtimeViews60m ?? null,
    latestVideo: mergeLocalVideo(oldSnap.latestVideo, newSnap.latestVideo),
    recentVideos: mergeLocalRecentVideos(oldSnap.recentVideos, newSnap.recentVideos),
    studioSweepStatus: newSnap.studioSweepStatus ?? oldSnap.studioSweepStatus ?? null,
    studioSweepCompletedAt: newSnap.studioSweepCompletedAt ?? oldSnap.studioSweepCompletedAt ?? null,
    studioAuthRequired: newSnap.studioAuthRequired ?? oldSnap.studioAuthRequired ?? null,
    sweepDiagnostics: newSnap.sweepDiagnostics ?? oldSnap.sweepDiagnostics ?? null,
    extensionSwStatus: newSnap.extensionSwStatus ?? oldSnap.extensionSwStatus ?? "active_v3",
    collectMode: newSnap.collectMode ?? oldSnap.collectMode ?? null,
    extensionSwVersion: newSnap.extensionSwVersion ?? oldSnap.extensionSwVersion ?? COLLECTOR_VERSION,
    expectedExtensionVersion: newSnap.expectedExtensionVersion ?? oldSnap.expectedExtensionVersion ?? COLLECTOR_VERSION,
    swOutdated: newSnap.swOutdated ?? oldSnap.swOutdated ?? false
  }};
}}

function buildSanitizedSweepDiagnostics(sw, mergedSnap, finalAbortedReason, tabRestored, diagMode = "visible_active_tab") {{
  const watchedFields = [
    "views28d",
    "watchTimeHours28d",
    "impressions28d",
    "ctr28dPercent",
    "avgViewDuration28d",
    "avgPercentageViewed28d",
    "realtimeViews48h"
  ];
  const capturedFields = [];
  const missingFields = [];
  for (const field of watchedFields) {{
    if (mergedSnap && mergedSnap[field] != null) {{
      capturedFields.push(field);
    }} else {{
      missingFields.push(field);
    }}
  }}
  const recent = Array.isArray(mergedSnap?.recentVideos) ? mergedSnap.recentVideos : [];
  const videosWithPrivateMetrics = recent.filter(
    (v) => v && (v.impressions != null || v.ctrPercent != null || v.avgPercentageViewed != null || v.watchTimeHours != null)
  ).length;
  return {{
    mode: diagMode || "visible_active_tab",
    collectorVersion: COLLECTOR_VERSION,
    stepsPlanned: Array.isArray(sw.queue) ? sw.queue.length : 0,
    stepsCompleted: Number(sw.stepsCompleted) || 0,
    stepsTimedOut: Number(sw.timedOutSteps) || 0,
    abortedReason: finalAbortedReason || null,
    tabRestored: Boolean(tabRestored),
    durationMs: Math.max(0, Date.now() - (sw.startedAt || Date.now())),
    subtabDetected: sw.subtabDetected || "unknown",
    exploreRows28d: Number(sw.exploreRows28d) || 0,
    exploreRowsLifetime: Number(sw.exploreRowsLifetime) || 0,
    videosWithPrivateMetrics: videosWithPrivateMetrics,
    capturedFields: capturedFields,
    missingFields: missingFields
  }};
}}

async function forwardSnapshotToLocalPanel(snapshot) {{
  let lastErr = "Painel local fechado";
  for (const port of orderedPorts()) {{
    try {{
      const res = await fetch(`http://127.0.0.1:${{port}}/api/profiles/${{encodeURIComponent(PROFILE_ID)}}/analytics`, {{
        method: "POST",
        headers: {{
          "Content-Type": "application/json",
          "X-Antidetect-Analytics-Token": ANALYTICS_TOKEN,
          "X-Antidetect-Collector-Version": COLLECTOR_VERSION
        }},
        body: JSON.stringify(snapshot)
      }});
      if (res.ok) {{
        lastWorkingPort = port;
        const updatedProfile = await res.json();
        await chrome.storage.local.set({{
          lastSnapshot: updatedProfile.analytics || snapshot,
          lastSyncAt: new Date().toISOString(),
          lastSyncOk: true,
          lastSyncMsg: updatedProfile.analytics?.lastSupabaseSyncStatus || "Salvo no Painel Local + VideoForge2"
        }});
        return {{ ok: true, profile: updatedProfile }};
      }} else {{
        const errBody = await res.text();
        lastErr = `HTTP ${{res.status}}: ${{errBody}}`;
      }}
    }} catch (e) {{
      lastErr = String(e);
    }}
  }}
  await chrome.storage.local.set({{
    lastSnapshot: snapshot,
    lastSyncAt: new Date().toISOString(),
    lastSyncOk: false,
    lastSyncMsg: lastErr
  }});
  return {{ ok: false, error: lastErr }};
}}

function hasPrivateRecentVideos(snap) {{
  if (!Array.isArray(snap?.recentVideos)) return false;
  const withPriv = snap.recentVideos.filter(
    (v) => v && (v.impressions != null || v.ctrPercent != null || v.avgPercentageViewed != null)
  );
  return withPriv.length >= 3;
}}

function buildExploreVideosUrl(channelId, timePeriod) {{
  const base = `https://studio.youtube.com/channel/${{channelId}}/analytics/hub_overview/explore`;
  const params =
    `?entity_type=CHANNEL&entity_id=${{encodeURIComponent(channelId)}}` +
    `&time_period=${{encodeURIComponent(timePeriod)}}` +
    `&explore_type=TABLE_AND_CHART&metrics_computation_type=DELTA&metric=EXTERNAL_VIEWS&granularity=DAY` +
    `&t_metrics=EXTERNAL_VIEWS&t_metrics=EXTERNAL_WATCH_TIME&t_metrics=SUBSCRIBERS_NET_CHANGE` +
    `&t_metrics=VIDEO_THUMBNAIL_IMPRESSIONS&t_metrics=VIDEO_THUMBNAIL_IMPRESSIONS_VTR` +
    `&dimension=VIDEO&o_column=EXTERNAL_VIEWS&o_direction=ANALYTICS_ORDER_DIRECTION_DESC`;
  return base + params;
}}

function buildAutoSweepQueue(channelId, snap, forceUpgrade) {{
  const base = `https://studio.youtube.com/channel/${{channelId}}/analytics`;
  const queue = [];
  if (
    forceUpgrade ||
    !hasPrivateRecentVideos(snap) ||
    snap?.impressions28d == null ||
    snap?.ctr28dPercent == null ||
    snap?.views28d == null ||
    snap?.watchTimeHours28d == null
  ) {{
    queue.push({{ kind: "explore_videos_28d", url: buildExploreVideosUrl(channelId, "4_weeks") }});
  }}
  if (forceUpgrade || snap?.views28d == null || snap?.watchTimeHours28d == null || snap?.realtimeViews48h == null) {{
    queue.push({{ kind: "overview", url: `${{base}}/tab-overview/period-default` }});
  }}
  if (forceUpgrade || snap?.impressions28d == null || snap?.ctr28dPercent == null) {{
    queue.push({{ kind: "reach", url: `${{base}}/tab-reach_viewers/period-default` }});
  }}
  if (forceUpgrade || snap?.avgPercentageViewed28d == null || snap?.avgViewDuration28d == null) {{
    queue.push({{ kind: "engagement", url: `${{base}}/tab-interest_viewers/period-default` }});
  }}
  if (forceUpgrade || !hasPrivateRecentVideos(snap)) {{
    queue.push({{ kind: "explore_videos_lifetime", url: buildExploreVideosUrl(channelId, "lifetime") }});
  }}
  if (forceUpgrade || snap?.impressions28d == null || snap?.ctr28dPercent == null) {{
    queue.push({{ kind: "content", url: `${{base}}/tab-content/period-default` }});
  }}
  const lv = snap?.latestVideo;
  if (lv && isValidVideoId(lv.videoId)) {{
    const needVid =
      forceUpgrade ||
      lv.impressions == null ||
      lv.ctrPercent == null ||
      lv.avgPercentageViewed == null ||
      lv.watchTimeHours == null;
    if (needVid) {{
      const vBase = `https://studio.youtube.com/video/${{lv.videoId}}/analytics`;
      queue.push({{ kind: "video_overview", url: `${{vBase}}/tab-overview/period-since_publish` }});
      queue.push({{ kind: "video_reach", url: `${{vBase}}/tab-reach_viewers/period-since_publish` }});
      queue.push({{ kind: "video_engagement", url: `${{vBase}}/tab-interest_viewers/period-since_publish` }});
    }}
  }}
  return queue;
}}

function stepTimeoutForKind(kind) {{
  return String(kind || "").startsWith("explore_") ? EXPLORE_STEP_TIMEOUT_MS : STEP_TIMEOUT_MS;
}}

async function capturePreviousActiveTab(preferredWindowId) {{
  try {{
    const queryOpts = preferredWindowId != null
      ? {{ active: true, windowId: preferredWindowId }}
      : {{ active: true, lastFocusedWindow: true }};
    const tabs = await chrome.tabs.query(queryOpts);
    if (Array.isArray(tabs) && tabs.length > 0 && tabs[0]?.id != null) {{
      return {{ tabId: tabs[0].id, windowId: tabs[0].windowId ?? preferredWindowId ?? undefined }};
    }}
  }} catch (_e) {{}}
  return {{ tabId: null, windowId: preferredWindowId ?? undefined }};
}}

async function finalizeSweep(reason, abortedReason = null) {{
  const sw = activeSweep;
  if (!sw) return;
  activeSweep = null;
  if (sw.stepTimer) clearTimeout(sw.stepTimer);
  if (sw.delayTimer) clearTimeout(sw.delayTimer);
  if (sw.globalTimer) clearTimeout(sw.globalTimer);

  const collectorTabId = sw.tabId;
  sw.tabId = null;

  if (collectorTabId != null) {{
    try {{
      await chrome.tabs.remove(collectorTabId);
    }} catch (_e) {{}}
  }}

  let tabRestored = false;
  if (sw.previousActiveTabId != null && sw.previousActiveTabId !== collectorTabId) {{
    try {{
      await chrome.tabs.update(sw.previousActiveTabId, {{ active: true }});
      tabRestored = true;
    }} catch (_e) {{
      tabRestored = false;
    }}
  }}

  const nowIso = new Date().toISOString();
  const statusVal = sw.authRequired
    ? "auth_required"
    : reason === "aborted"
      ? "aborted"
      : (reason === "partial" || sw.timedOutSteps > 0 ? "partial" : "completed");

  const finalAbortedReason = sw.authRequired
    ? "auth_required"
    : (abortedReason || sw.abortedReason || null);

  const current = (sw.channelId && sessionMergedByChannel.get(sw.channelId))
    || {{ channelId: sw.channelId || null, source: "studio_extension" }};
  const sweepDiagnostics = buildSanitizedSweepDiagnostics(sw, current, finalAbortedReason, tabRestored, "visible_active_tab");
  const finalSnap = {{
    ...current,
    collectedAt: nowIso,
    source: "studio_extension",
    collectorVersion: COLLECTOR_VERSION,
    channelId: sw.channelId || current.channelId || null,
    studioSweepStatus: statusVal,
    studioSweepCompletedAt: nowIso,
    studioAuthRequired: Boolean(sw.authRequired),
    extensionSwStatus: "active_v3",
    collectMode: "mv3_visible_tab",
    extensionSwVersion: COLLECTOR_VERSION,
    expectedExtensionVersion: COLLECTOR_VERSION,
    swOutdated: false,
    sweepDiagnostics: sweepDiagnostics
  }};
  if (finalSnap.channelId) {{
    sessionMergedByChannel.set(finalSnap.channelId, finalSnap);
  }}

  const st = await chrome.storage.local.get(["channelSweepState"]);
  const map = st.channelSweepState || {{}};
  const stateKey = sw.channelId || "default";
  map[stateKey] = {{
    lastSweepAt: Date.now(),
    lastAttemptAt: Date.now(),
    collectorVersion: COLLECTOR_VERSION,
    status: statusVal,
    abortedReason: finalAbortedReason,
    tabRestored: tabRestored
  }};
  await chrome.storage.local.set({{ channelSweepState: map, sweepLock: null }});
  await forwardSnapshotToLocalPanel(finalSnap);
}}

async function advanceSweepStep(timedOut = false) {{
  const sw = activeSweep;
  if (!sw) return;
  if (sw.stepTimer) {{
    clearTimeout(sw.stepTimer);
    sw.stepTimer = null;
  }}
  if (sw.delayTimer) {{
    clearTimeout(sw.delayTimer);
    sw.delayTimer = null;
  }}

  if (!timedOut) {{
    sw.stepsCompleted += 1;
  }}

  // Se acabamos de sair da aba "reach" e CTR/Impressões ainda faltam, tenta tab-content como fallback imediato
  const prevStep = sw.queue[sw.index];
  if (prevStep && prevStep.kind === "reach" && sw.channelId) {{
    const cur = sessionMergedByChannel.get(sw.channelId);
    const hasContentAlready = sw.queue.some((item) => item.kind === "content");
    if (!hasContentAlready && (!cur || cur.impressions28d == null || cur.ctr28dPercent == null)) {{
      sw.queue.splice(sw.index + 1, 0, {{
        kind: "content",
        url: `https://studio.youtube.com/channel/${{sw.channelId}}/analytics/tab-content/period-default`
      }});
    }}
  }}

  sw.index += 1;
  if (sw.index >= sw.queue.length) {{
    await finalizeSweep("completed");
    return;
  }}

  const nextStep = sw.queue[sw.index];
  if (!isAllowedStudioCollectorUrl(nextStep.url)) {{
    await finalizeSweep("aborted", "sensitive_url_redirect");
    return;
  }}

  const jitterMs = humanDelayMs(STEP_DELAY_MIN_MS, STEP_DELAY_MAX_MS);
  const expectedIndex = sw.index;
  sw.delayTimer = setTimeout(async () => {{
    if (activeSweep !== sw || sw.tabId == null || sw.index !== expectedIndex) return;
    sw.delayTimer = null;

    if (!isAllowedStudioCollectorUrl(nextStep.url)) {{
      await finalizeSweep("aborted", "sensitive_url_redirect");
      return;
    }}

    sw.stepTimer = setTimeout(() => {{
      if (activeSweep === sw && sw.index === expectedIndex) {{
        sw.timedOutSteps += 1;
        void advanceSweepStep(true);
      }}
    }}, stepTimeoutForKind(nextStep.kind));

    try {{
      await chrome.tabs.update(sw.tabId, {{ url: nextStep.url, active: true }});
    }} catch (_err) {{
      await finalizeSweep("aborted", "tab_update_failed");
    }}
  }}, jitterMs);
}}

async function maybeStartAutoSweep(channelId, senderTab, forceManual = false, triggerMeta = null) {{
  const hasValidCid = isValidChannelId(channelId);
  if (!hasValidCid && !forceManual) return {{ started: false, reason: "missing_channel_id" }};
  if (sweepStarting) return {{ started: false, reason: "already_starting" }};
  if (activeSweep) {{
    if (Date.now() - activeSweep.startedAt > SWEEP_LOCK_TTL_MS) {{
      await finalizeSweep("aborted", "global_timeout");
    }} else {{
      return {{ started: false, reason: "already_running" }};
    }}
  }}
  sweepStarting = true;
  try {{
    const storageData = await chrome.storage.local.get(["channelSweepState", "sweepLock"]);
    if (!forceManual && storageData.sweepLock && Date.now() - (storageData.sweepLock.startedAt || 0) < SWEEP_LOCK_TTL_MS) {{
      return {{ started: false, reason: "locked" }};
    }}

    const stateMap = storageData.channelSweepState || {{}};
    const prev = hasValidCid ? (stateMap[channelId] || null) : null;
    const currentSnap = hasValidCid ? (sessionMergedByChannel.get(channelId) || {{}}) : {{}};
    const forceUpgrade = Boolean(forceManual) || !prev || prev.collectorVersion !== COLLECTOR_VERSION;
    const elapsedSweep = prev?.lastSweepAt ? (Date.now() - prev.lastSweepAt) : Infinity;
    const missingAnyChannel =
      !hasValidCid ||
      currentSnap.impressions28d == null ||
      currentSnap.ctr28dPercent == null ||
      currentSnap.avgPercentageViewed28d == null ||
      currentSnap.views28d == null ||
      currentSnap.watchTimeHours28d == null ||
      currentSnap.realtimeViews48h == null ||
      !hasPrivateRecentVideos(currentSnap);

    if (!forceUpgrade) {{
      if (!missingAnyChannel && elapsedSweep < SWEEP_COOLDOWN_MS) return {{ started: false, reason: "cooldown" }};
      if (missingAnyChannel && elapsedSweep < RETRY_MISSING_MS) return {{ started: false, reason: "retry_cooldown" }};
    }}

    const queue = hasValidCid
      ? buildAutoSweepQueue(channelId, currentSnap, forceUpgrade)
      : [{{ kind: "discover_studio", url: "https://studio.youtube.com/" }}];
    if (queue.length === 0) return {{ started: false, reason: "empty_queue" }};

    const firstStep = queue[0];
    if (!isAllowedStudioCollectorUrl(firstStep.url)) return {{ started: false, reason: "blocked_url" }};

    const prevTabInfo = await capturePreviousActiveTab(senderTab?.windowId);

    await chrome.storage.local.set({{
      sweepLock: {{ channelId: hasValidCid ? channelId : "discover", startedAt: Date.now() }}
    }});

    const createOpts = {{
      url: firstStep.url,
      active: true
    }};
    if (prevTabInfo.windowId != null) {{
      createOpts.windowId = prevTabInfo.windowId;
    }}

    let createdTab = null;
    try {{
      createdTab = await chrome.tabs.create(createOpts);
    }} catch (_err) {{
      await chrome.storage.local.set({{ sweepLock: null }});
      return {{ started: false, reason: "tab_create_failed" }};
    }}

    if (!createdTab || createdTab.id == null) {{
      await chrome.storage.local.set({{ sweepLock: null }});
      return {{ started: false, reason: "tab_create_failed" }};
    }}

    const sw = {{
      channelId: hasValidCid ? channelId : null,
      tabId: createdTab.id,
      previousActiveTabId: prevTabInfo.tabId,
      previousWindowId: prevTabInfo.windowId ?? null,
      queue,
      index: 0,
      startedAt: Date.now(),
      authRequired: false,
      timedOutSteps: 0,
      stepsCompleted: 0,
      abortedReason: null,
      subtabDetected: "unknown",
      exploreRows28d: 0,
      exploreRowsLifetime: 0,
      commandId: triggerMeta?.commandId || null,
      stepTimer: null,
      delayTimer: null,
      globalTimer: null
    }};
    activeSweep = sw;

    sw.stepTimer = setTimeout(() => {{
      if (activeSweep === sw && sw.index === 0) {{
        sw.timedOutSteps += 1;
        void advanceSweepStep(true);
      }}
    }}, stepTimeoutForKind(firstStep.kind));

    sw.globalTimer = setTimeout(() => {{
      if (activeSweep === sw) {{
        sw.timedOutSteps += 1;
        sw.abortedReason = "global_timeout";
        void finalizeSweep("partial", "global_timeout");
      }}
    }}, SWEEP_LOCK_TTL_MS - 5000);

    await forwardSnapshotToLocalPanel({{
      ...currentSnap,
      collectedAt: new Date().toISOString(),
      source: "studio_extension",
      collectorVersion: COLLECTOR_VERSION,
      channelId: sw.channelId,
      studioSweepStatus: "running",
      studioAuthRequired: false,
      extensionSwStatus: "active_v3",
      collectMode: "mv3_visible_tab",
      extensionSwVersion: COLLECTOR_VERSION,
      expectedExtensionVersion: COLLECTOR_VERSION,
      swOutdated: false
    }});
    return {{ started: true, tabId: createdTab.id }};
  }} finally {{
    sweepStarting = false;
  }}
}}

async function resolveKnownChannelIdAndRefTab(preferredCid) {{
  let cid = isValidChannelId(preferredCid) ? preferredCid.trim() : null;
  let refTab = null;
  try {{
    const tabs = await chrome.tabs.query({{ url: "https://studio.youtube.com/*" }});
    if (Array.isArray(tabs) && tabs.length > 0) {{
      refTab = tabs.find((t) => t.active) || tabs[0];
      if (!cid) {{
        for (const t of tabs) {{
          const fromUrl = extractChannelIdFromUrl(t.url);
          if (fromUrl) {{
            cid = fromUrl;
            break;
          }}
        }}
      }}
    }}
  }} catch (_e) {{}}

  if (!cid) {{
    try {{
      const data = await chrome.storage.local.get(["lastSnapshot"]);
      if (isValidChannelId(data?.lastSnapshot?.channelId)) {{
        cid = data.lastSnapshot.channelId.trim();
      }}
    }} catch (_e) {{}}
  }}
  if (!cid) {{
    for (const k of sessionMergedByChannel.keys()) {{
      if (isValidChannelId(k)) {{
        cid = k;
        break;
      }}
    }}
  }}
  return {{ channelId: cid, refTab }};
}}

async function pollCollectCommandOnce() {{
  if (commandPollInFlight) return {{ polled: false, reason: "in_flight" }};
  if (!ANALYTICS_TOKEN) return {{ polled: false, reason: "no_token" }};
  commandPollInFlight = true;
  lastCommandPollAt = Date.now();
  try {{
    for (const port of orderedPorts()) {{
      try {{
        const res = await fetch(
          `http://127.0.0.1:${{port}}/api/profiles/${{encodeURIComponent(PROFILE_ID)}}/collect-command`,
          {{
            method: "GET",
            headers: {{
              "Accept": "application/json",
              "X-Antidetect-Analytics-Token": ANALYTICS_TOKEN,
              "X-Antidetect-Collector-Version": COLLECTOR_VERSION
            }}
          }}
        );
        if (!res.ok) {{
          if (res.status === 401 || res.status === 404) {{
            return {{ polled: true, status: res.status, hasCommand: false }};
          }}
          continue;
        }}
        lastWorkingPort = port;
        const body = await res.json();
        if (!body || !body.hasCommand || !body.command) {{
          const reloadRes = await maybeAutoReloadExtension(body?.expectedExtensionVersion, body);
          return {{
            polled: true,
            hasCommand: false,
            expectedExtensionVersion: body?.expectedExtensionVersion || null,
            reloaded: Boolean(reloadRes?.reloaded)
          }};
        }}
        const cmd = body.command;
        if (cmd.action !== "safe_studio_sweep") {{
          return {{ polled: true, hasCommand: false, ignored: "unknown_action" }};
        }}
        const expMs = Date.parse(cmd.expiresAt || "");
        if (Number.isFinite(expMs) && expMs <= Date.now()) {{
          return {{ polled: true, hasCommand: false, ignored: "expired" }};
        }}
        const resolved = await resolveKnownChannelIdAndRefTab(cmd.knownChannelId);
        const startRes = await maybeStartAutoSweep(
          resolved.channelId,
          resolved.refTab,
          Boolean(cmd.force !== false),
          {{ commandId: cmd.commandId || null }}
        );
        return {{ polled: true, hasCommand: true, commandId: cmd.commandId || null, startRes }};
      }} catch (_err) {{
        // Silencioso quando painel.exe está fechado
      }}
    }}
    return {{ polled: false, reason: "panel_offline" }};
  }} finally {{
    commandPollInFlight = false;
  }}
}}

function ensureCommandPollAlarm() {{
  try {{
    if (chrome.alarms && typeof chrome.alarms.create === "function") {{
      chrome.alarms.create(COMMAND_ALARM_NAME, {{ periodInMinutes: 0.5 }});
    }}
  }} catch (_e) {{}}
}}

function scheduleFastCommandPoll() {{
  if (fastPollTimer) clearTimeout(fastPollTimer);
  fastPollTimer = setTimeout(async () => {{
    fastPollTimer = null;
    try {{
      await pollCollectCommandOnce();
    }} finally {{
      scheduleFastCommandPoll();
    }}
  }}, COMMAND_POLL_INTERVAL_MS);
}}

if (chrome.alarms && chrome.alarms.onAlarm) {{
  chrome.alarms.onAlarm.addListener((alarm) => {{
    if (alarm && alarm.name === COMMAND_ALARM_NAME) {{
      void pollCollectCommandOnce();
    }}
  }});
}}

if (chrome.runtime && chrome.runtime.onInstalled) {{
  chrome.runtime.onInstalled.addListener(() => {{
    ensureCommandPollAlarm();
    void pollCollectCommandOnce();
  }});
}}

if (chrome.runtime && chrome.runtime.onStartup) {{
  chrome.runtime.onStartup.addListener(() => {{
    ensureCommandPollAlarm();
    void pollCollectCommandOnce();
  }});
}}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {{
  const sw = activeSweep;
  if (!sw || tabId !== sw.tabId) return;
  const candidateUrl = changeInfo.url || tab?.url || "";
  if (!candidateUrl || candidateUrl.startsWith("about:")) return;

  if (isSensitiveStudioOrAuthUrl(candidateUrl)) {{
    const isGoogleAuth =
      candidateUrl.toLowerCase().includes("accounts.google.com") ||
      candidateUrl.toLowerCase().includes("myaccount.google.com");
    sw.authRequired = isGoogleAuth;
    void finalizeSweep("aborted", isGoogleAuth ? "auth_required" : "sensitive_url_redirect");
    return;
  }}

  if (!isAllowedStudioCollectorUrl(candidateUrl)) {{
    void finalizeSweep("aborted", "external_navigation");
    return;
  }}

  if (!sw.channelId) {{
    const discovered = extractChannelIdFromUrl(candidateUrl);
    if (discovered) {{
      sw.channelId = discovered;
      const curSnap = sessionMergedByChannel.get(discovered) || {{}};
      const extraSteps = buildAutoSweepQueue(discovered, curSnap, true);
      if (extraSteps.length > 0) {{
        sw.queue = [sw.queue[0]].concat(extraSteps);
      }}
    }}
  }}
}});

chrome.tabs.onRemoved.addListener((tabId) => {{
  const sw = activeSweep;
  if (sw && tabId === sw.tabId) {{
    sw.tabId = null;
    void finalizeSweep("aborted", "user_closed_tab");
  }}
}});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {{
  if (!msg || typeof msg !== "object") return false;

  if (msg.type === "STUDIO_HEARTBEAT_PING") {{
    ensureCommandPollAlarm();
    if (Date.now() - lastCommandPollAt >= 2500) {{
      void pollCollectCommandOnce();
    }}
    sendResponse({{ ok: true, collectorVersion: COLLECTOR_VERSION }});
    return false;
  }}

  if (msg.type === "GET_TAB_ROLE") {{
    const senderTabId = sender?.tab?.id ?? null;
    const isCollector = Boolean(activeSweep && senderTabId != null && senderTabId === activeSweep.tabId);
    sendResponse({{
      isCollectorTab: isCollector,
      collectorChannelId: isCollector ? activeSweep.channelId : null,
      collectorVersion: COLLECTOR_VERSION
    }});
    return false;
  }}

  if (msg.type === "SWEEP_ROUTE_DONE") {{
    const senderTabId = sender?.tab?.id ?? null;
    if (activeSweep && senderTabId != null && senderTabId === activeSweep.tabId) {{
      void advanceSweepStep(false).then(() => sendResponse({{ ok: true }}));
      return true;
    }}
    sendResponse({{ ok: false }});
    return false;
  }}

  if (msg.type === "STUDIO_ANALYTICS_SNAPSHOT" && msg.payload) {{
    const routeMeta = msg.payload._routeDiag || null;
    const rawPayload = {{ ...msg.payload }};
    delete rawPayload._routeDiag;
    const isFromCollectorTab = Boolean(activeSweep && sender?.tab?.id != null && sender.tab.id === activeSweep.tabId);
    const incoming = {{
      ...rawPayload,
      collectorVersion: rawPayload.collectorVersion || COLLECTOR_VERSION,
      extensionSwStatus: "active_v3",
      collectMode: isFromCollectorTab ? "mv3_visible_tab" : "passive",
      extensionSwVersion: COLLECTOR_VERSION,
      expectedExtensionVersion: COLLECTOR_VERSION,
      swOutdated: false
    }};
    const cid = incoming.channelId;
    if (isFromCollectorTab && activeSweep && routeMeta) {{
      if (routeMeta.subtabDetected && routeMeta.subtabDetected !== "unknown") {{
        activeSweep.subtabDetected = routeMeta.subtabDetected;
      }}
      if (Number.isFinite(routeMeta.exploreRows28d) && routeMeta.exploreRows28d > (activeSweep.exploreRows28d || 0)) {{
        activeSweep.exploreRows28d = routeMeta.exploreRows28d;
      }}
      if (Number.isFinite(routeMeta.exploreRowsLifetime) && routeMeta.exploreRowsLifetime > (activeSweep.exploreRowsLifetime || 0)) {{
        activeSweep.exploreRowsLifetime = routeMeta.exploreRowsLifetime;
      }}
    }}
    if (isValidChannelId(cid)) {{
      const merged = mergeLocalSnapshots(sessionMergedByChannel.get(cid), incoming, routeMeta);
      sessionMergedByChannel.set(cid, merged);
      if (activeSweep && !activeSweep.channelId && sender?.tab?.id === activeSweep.tabId) {{
        activeSweep.channelId = cid;
        const extraSteps = buildAutoSweepQueue(cid, merged, true);
        if (extraSteps.length > 0) {{
          activeSweep.queue = [activeSweep.queue[0]].concat(extraSteps);
        }}
      }}
    }}
    forwardSnapshotToLocalPanel(incoming).then((resp) => {{
      if (!isFromCollectorTab && isValidChannelId(cid)) {{
        void maybeStartAutoSweep(cid, sender?.tab, false);
      }}
      sendResponse(resp);
    }});
    return true;
  }}

  if (msg.type === "FORCE_SWEEP_NOW") {{
    resolveKnownChannelIdAndRefTab(msg.channelId || null).then(async (resolved) => {{
      const res = await maybeStartAutoSweep(resolved.channelId, resolved.refTab, true, {{ source: "popup" }});
      if (res && res.started) {{
        sendResponse({{ ok: true, channelId: resolved.channelId }});
      }} else {{
        sendResponse({{ ok: false, error: res?.reason || "Não foi possível iniciar a coleta agora." }});
      }}
    }});
    return true;
  }}

  if (msg.type === "GET_EXT_STATUS") {{
    chrome.storage.local.get(["lastSnapshot", "lastSyncAt", "lastSyncOk", "lastSyncMsg", "channelSweepState"], (data) => {{
      sendResponse({{
        profileId: PROFILE_ID,
        profileName: PROFILE_NAME,
        collectorVersion: COLLECTOR_VERSION,
        sweepRunning: Boolean(activeSweep),
        ...data
      }});
    }});
    return true;
  }}
}});

ensureCommandPollAlarm();
scheduleFastCommandPoll();
void pollCollectCommandOnce();
"#
    );
    fs::write(ext_dir.join("background.js"), background_js)
        .map_err(|e| format!("Erro ao gravar background.js: {e}"))?;

    let content_js = r###"// Content Script 100% Passivo em ISOLATED World (Zero-Pegada v2.2.0):
// - NUNCA modifica o DOM da página;
// - NUNCA clica ou dispara eventos sintéticos;
// - NUNCA faz chamadas de rede na aba do YouTube;
// - Lê Light DOM + Shadow DOM de métricas renderizadas no YouTube Studio
//   (Dashboard, Analytics Overview/Alcance/Conteúdo/Engajamento, Modo Avançado Explore e Analytics do Vídeo)
//   e envia via IPC interno ao Service Worker da extensão.

(function () {
  "use strict";

  const COLLECTOR_VERSION = "3.1.0";
  let lastSentHash = "";
  let lastHref = window.location.href;
  let isCollectorTab = false;
  let swOutdated = false;
  let detectedSwVersion = null;
  let routeEnteredAt = Date.now();
  let collectorStartAt = Date.now();
  let collectorTimer = null;
  let passiveTimerIds = [];
  let seenVisibleOnRoute = !document.visibilityState || document.visibilityState === "visible";

  if (typeof document.addEventListener === "function") {
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "visible") {
        seenVisibleOnRoute = true;
      }
    });
  }

  function parseSemverTuple(raw) {
    if (typeof raw !== "string") return null;
    const m = raw.trim().match(/^(\d+)\.(\d+)\.(\d+)(?:[-+][0-9A-Za-z.-]+)?$/);
    if (!m) return null;
    return [Number(m[1]), Number(m[2]), Number(m[3])];
  }

  function compareSemver(a, b) {
    const pa = parseSemverTuple(a);
    const pb = parseSemverTuple(b);
    if (!pa || !pb) return 0;
    for (let i = 0; i < 3; i++) {
      if (pa[i] > pb[i]) return 1;
      if (pa[i] < pb[i]) return -1;
    }
    return 0;
  }

  function isEmptyOrDash(raw) {
    if (!raw || typeof raw !== "string") return true;
    const t = raw.trim().toLowerCase();
    return (
      !t ||
      t === "-" ||
      t === "—" ||
      t === "–" ||
      t === "--" ||
      t === "n/a" ||
      t === "sem dados" ||
      t === "no data" ||
      t === "dados insuficientes"
    );
  }

  function isDeltaOrComparisonText(raw) {
    if (!raw || typeof raw !== "string") return false;
    const trimmed = raw.trim();
    const low = trimmed.toLowerCase();
    if (/^[↑↓▲▼+-]\s*\d/.test(trimmed)) return true;
    return (
      /\b(?:a mais|mais que|a menos|menos que|habitual|normal|típico|típica|typical|faixa típica|typical range|dentro do típico|normalmente|período anterior|últimos 28 dias|nos últimos|more than usual|less than usual|than usual|previous period|vs\.?)\b/i.test(
        low
      ) || /^\d+(?:[.,]\d+)?\s*%\s*(?:mais|menos|higher|lower|up|down)\b/i.test(low)
    );
  }

  function stripComparisonSuffix(raw) {
    if (!raw || typeof raw !== "string") return "";
    let cleaned = raw.trim();
    const clauseSplit = cleaned.match(/^(.+?)(?:\.\s+|;\s+|\s+[•·|–—]\s+)(.+)$/);
    if (clauseSplit && isDeltaOrComparisonText(clauseSplit[2])) {
      cleaned = clauseSplit[1].trim();
    }
    const unitCommaSplit = cleaned.match(/^(.+?(?:%|\bmil\b|\bmi\b|\bbi\b|\d:\d{2}))\s*,\s+(.+)$/i);
    if (unitCommaSplit && isDeltaOrComparisonText(unitCommaSplit[2])) {
      cleaned = unitCommaSplit[1].trim();
    }
    const parenMatch = cleaned.match(/^(.+?)\s*\(([^)]+)\)\s*$/);
    if (parenMatch && isDeltaOrComparisonText(parenMatch[2])) {
      cleaned = parenMatch[1].trim();
    }
    if (!/(?:a mais|mais que|a menos|menos que|more than|less than|higher|lower|habitual|usual|típico|típica|typical)/i.test(cleaned)) {
      const periodTrail = cleaned.match(/^(.*?)\s+(?:nos últimos|in (?:the )?last)\b/i);
      if (periodTrail && /\d/.test(periodTrail[1])) {
        cleaned = periodTrail[1].trim().replace(/[.,;:\-]+$/, "").trim();
      }
    }
    return cleaned;
  }

  function parseCompactNumber(raw) {
    if (isEmptyOrDash(raw) || isDeltaOrComparisonText(raw)) return null;
    const trimmed = raw.trim();
    if (/[:%$€£]/.test(trimmed)) return null;
    const lower = trimmed.toLowerCase();
    if (
      /\b(?:min|mins|minuto|minutos|seg|segs|sec|secs|hora|horas|hour|hours|dia|dias|day|days|ano|anos|year|years|mês|meses|month|months)\b/.test(
        lower
      )
    ) {
      return null;
    }
    // Rejeita sufixo minúsculo de unidade de tempo/comprimento ("2,8m", "28m", "48h", "60s")
    if (/\d\s*[hms]\b/.test(trimmed) && !/\d\s*M\b/.test(trimmed) && !/\bmi\b|\bmilhões\b|\bmillion\b/i.test(lower)) {
      return null;
    }

    const hasUpperM = /\d\s*M\b/.test(trimmed);
    const hasUpperB = /\d\s*B\b/.test(trimmed);
    const hasUpperK = /\d\s*K\b/.test(trimmed);

    let mult = 1;
    if (/\bbi\b|\bbilhões\b|\bbillion\b/.test(lower) || hasUpperB) mult = 1e9;
    else if (/\bmil\b/.test(lower) || hasUpperK || /\d\s*k\b/i.test(trimmed)) mult = 1e3;
    else if (/\bmi\b|\bmilhões\b|\bmillion\b/.test(lower) || hasUpperM) mult = 1e6;

    const m = lower.match(/([+-]?\d+(?:[.,]\d+)*)/);
    if (!m) return null;
    const token = m[1];
    if (mult > 1) {
      const normalized = token.replace(",", ".");
      const val = parseFloat(normalized);
      return Number.isFinite(val) && val >= 0 ? Math.round(val * mult) : null;
    }
    const digits = token.replace(/[^\d]/g, "");
    const n = parseInt(digits, 10);
    return Number.isFinite(n) && n >= 0 ? n : null;
  }

  function parsePercent(raw) {
    if (isEmptyOrDash(raw) || isDeltaOrComparisonText(raw)) return null;
    const m = raw.match(/(\d+(?:[.,]\d+)?)\s*%/);
    if (!m) return null;
    const v = parseFloat(m[1].replace(",", "."));
    return Number.isFinite(v) && v >= 0 && v <= 1000 ? v : null;
  }

  function parseCtrPercent(raw) {
    const v = parsePercent(raw);
    return v !== null && v <= 100 ? v : null;
  }

  function parseDecimalHours(raw) {
    if (isEmptyOrDash(raw) || isDeltaOrComparisonText(raw)) return null;
    const lower = raw.trim().toLowerCase();
    const compact = parseCompactNumber(raw);
    if (
      compact !== null &&
      (/\bmil\b|\bmi\b|\bbi\b|\d\s*[KMB]\b/.test(raw))
    ) {
      return compact;
    }
    const m = lower.match(/(\d+(?:[.,]\d+)*)/);
    if (!m) return null;
    let tok = m[1];
    if (tok.includes(".") && tok.includes(",")) {
      if (tok.lastIndexOf(",") > tok.lastIndexOf(".")) {
        tok = tok.replace(/\./g, "").replace(",", ".");
      } else {
        tok = tok.replace(/,/g, "");
      }
    } else if (tok.includes(",")) {
      tok = tok.replace(",", ".");
    }
    const v = parseFloat(tok);
    return Number.isFinite(v) && v >= 0 ? v : null;
  }

  function parseDurationMMSS(raw) {
    if (isEmptyOrDash(raw)) return null;
    const m = raw.match(/\b(\d{1,2}:\d{2}(?::\d{2})?)\b/);
    return m ? m[1] : null;
  }

  function looksLikeMoney(raw) {
    if (isEmptyOrDash(raw) || isDeltaOrComparisonText(raw)) return false;
    return /(?:r\$|us\$|\$|€|£|brl|usd)/i.test(raw) && /\d/.test(raw);
  }

  const SKIP_DEEP_TAGS = new Set(["SVG", "STYLE", "SCRIPT", "NOSCRIPT"]);

  function deepQuerySelectorAll(selector, root, maxNodes) {
    const out = [];
    const limit = maxNodes || 30000;
    const stack = [root || document];
    let visited = 0;
    while (stack.length > 0 && visited < limit) {
      const node = stack.pop();
      if (!node) continue;
      if (node.nodeType === 1 && SKIP_DEEP_TAGS.has((node.tagName || "").toUpperCase())) {
        continue;
      }
      visited += 1;
      if (node.nodeType === 1) {
        try {
          if (node.matches && node.matches(selector)) {
            out.push(node);
          }
        } catch (_e) {}
        if (node.shadowRoot) {
          stack.push(node.shadowRoot);
        }
      }
      const kids = node.children;
      if (kids && kids.length) {
        for (let i = kids.length - 1; i >= 0; i--) {
          stack.push(kids[i]);
        }
      }
    }
    return out;
  }

  function collectShadowText(node, depth) {
    if (!node || depth > 16) return "";
    if (node.nodeType === 1 && SKIP_DEEP_TAGS.has((node.tagName || "").toUpperCase())) {
      return "";
    }
    let acc = "";
    if (node.nodeType === 3) {
      return node.nodeValue || "";
    }
    if (node.nodeType === 1 || node.nodeType === 11) {
      if (node.shadowRoot) {
        acc += " " + collectShadowText(node.shadowRoot, depth + 1);
      }
      const kids = node.childNodes;
      if (kids && kids.length) {
        for (let i = 0; i < kids.length; i++) {
          const piece = collectShadowText(kids[i], depth + 1);
          if (piece) acc += (kids[i].nodeType === 1 ? "\n" : " ") + piece;
        }
      }
    }
    return acc;
  }

  function normalizeMetricText(txt) {
    if (!txt || typeof txt !== "string") return "";
    return txt
      .replace(/[\u200B-\u200D\uFEFF]/g, "")
      .replace(/(\d(?:[\d.,]*\d)?)[ \t\u00A0]*\r?\n+[ \t\u00A0]*%/g, "$1%")
      .trim();
  }

  function normalizeSplitMetricLines(lines) {
    if (!Array.isArray(lines) || lines.length === 0) return [];
    const out = [];
    for (let i = 0; i < lines.length; i++) {
      const cur = (lines[i] || "").trim();
      if (!cur) continue;
      if (cur === "%" && out.length > 0 && /\d$/.test(out[out.length - 1])) {
        out[out.length - 1] = out[out.length - 1] + "%";
        continue;
      }
      out.push(cur);
    }
    return out;
  }

  function readNodeText(el) {
    if (!el) return "";
    let txt = "";
    try {
      txt = el.innerText || "";
    } catch (_e) {
      txt = "";
    }
    if (!txt || !txt.trim()) {
      txt = el.shadowRoot ? collectShadowText(el, 0) : (el.textContent || "");
    } else if (el.shadowRoot) {
      const shTxt = collectShadowText(el.shadowRoot, 0).trim();
      if (shTxt && !txt.includes(shTxt.slice(0, 20))) {
        txt = txt + "\n" + shTxt;
      }
    }
    return normalizeMetricText(txt);
  }

  function collectDeepLines(rootEl, excludeEls) {
    const seen = new Set();
    const lines = [];
    const pushLines = (txt) => {
      if (!txt) return;
      const parts = txt.split(/\r?\n/);
      for (let i = 0; i < parts.length; i++) {
        const clean = parts[i].trim();
        if (clean) lines.push(clean);
      }
    };

    const scope = rootEl || document.body || document;
    const bodyTxt = readNodeText(scope);
    if (bodyTxt) {
      pushLines(bodyTxt);
    }

    const deepContainers = deepQuerySelectorAll(
      "ytcp-metric-card, yta-key-metric-block, yta-metric-card, yta-key-metric-card, yta-overview-card, yta-deep-dive-card, yta-realtime-card, yta-funnel-card, yta-reach-funnel-card, yta-explore-table, yta-table-card, yta-entity-table, tp-yt-paper-tab, [role='tab']",
      scope,
      6000
    );
    for (const el of deepContainers) {
      let excluded = false;
      if (excludeEls) {
        for (const ex of excludeEls) {
          if (ex && (el === ex || ex.contains(el))) {
            excluded = true;
            break;
          }
        }
      }
      if (excluded || seen.has(el)) continue;
      seen.add(el);
      const t = readNodeText(el);
      if (t) pushLines(t);
    }
    return normalizeSplitMetricLines(lines);
  }

  function extractChannelAndVideoFromUrl() {
    const path = window.location.pathname || "";
    const search = window.location.search || "";
    const chMatch = path.match(/\/channel\/(UC[a-zA-Z0-9_-]{18,})/);
    const vidMatch = path.match(/\/video\/([a-zA-Z0-9_-]{11})/);
    const isAnalyticsPage = path.includes("/analytics");
    const isExplorePage = path.includes("/explore");
    const isContentTab = path.includes("tab-content") && !isExplorePage;
    const isLifetimeExplore = isExplorePage && /[?&]time_period=lifetime\b/i.test(search);
    const isReachOrContentTab =
      path.includes("tab-reach") ||
      path.includes("tab-content") ||
      path.includes("tab-overview") ||
      path.includes("tab-interest");

    let isDefault28dPeriod = !isAnalyticsPage;
    if (isAnalyticsPage && !vidMatch) {
      if (/[?&]time_period=(?:lifetime|year|365_days|90_days|7_days|month|quarter)/i.test(search)) {
        isDefault28dPeriod = false;
      } else if (/[?&]time_period=(?:4_weeks|28_days)/i.test(search)) {
        isDefault28dPeriod = true;
      } else if (/\/period-(?:default|28_days|4_weeks)/i.test(path)) {
        isDefault28dPeriod = true;
      } else if (/\/period-/i.test(path)) {
        isDefault28dPeriod = false;
      } else {
        const pickers = deepQuerySelectorAll(
          "yta-time-period-picker, [id*='period-picker'], [aria-label*='período'], [aria-label*='period']",
          document,
          2500
        );
        const pickerTxt = pickers.map((p) => readNodeText(p).toLowerCase()).join(" ");
        if (
          pickerTxt &&
          !pickerTxt.includes("28 dias") &&
          !pickerTxt.includes("28 days") &&
          /(?:7 dias|90 dias|365 dias|todo o período|desde a criação|7 days|90 days|365 days|lifetime)/.test(pickerTxt)
        ) {
          isDefault28dPeriod = false;
        } else {
          isDefault28dPeriod = true;
        }
      }
    }

    return {
      channelId: chMatch ? chMatch[1] : null,
      videoIdOnPage: vidMatch ? vidMatch[1] : null,
      isAnalyticsPage: isAnalyticsPage,
      isExplorePage: isExplorePage,
      isContentTab: isContentTab,
      isLifetimeExplore: isLifetimeExplore,
      isReachOrContentTab: isReachOrContentTab,
      isDefault28dPeriod: isDefault28dPeriod
    };
  }

  function detectContentSubtab() {
    const selectedNodes = deepQuerySelectorAll(
      "ytcp-chip[selected], ytcp-chip[aria-selected='true'], yt-chip-cloud-chip-renderer[selected], [role='tab'][aria-selected='true'], [role='tab'][selected], tp-yt-paper-tab[aria-selected='true'], tp-yt-paper-tab.iron-selected, button[aria-pressed='true'], button[aria-selected='true']",
      document,
      2500
    );
    const topNavLabels = new Set([
      "visão geral",
      "overview",
      "conteúdo",
      "content",
      "público",
      "audience",
      "receita",
      "revenue",
      "tendências",
      "trends",
      "inspiração",
      "inspiration",
      "alcance",
      "reach",
      "engajamento",
      "engagement"
    ]);
    for (const el of selectedNodes) {
      const txt = readNodeText(el)
        .split(/\r?\n/)[0]
        .trim()
        .toLowerCase();
      if (!txt || topNavLabels.has(txt)) continue;
      if (txt === "todos" || txt === "all") return "all";
      if (txt === "vídeos" || txt === "videos") return "videos";
      if (txt === "shorts") return "shorts";
      if (txt === "ao vivo" || txt === "live" || txt.includes("transmiss")) return "live";
      if (txt === "postagens" || txt === "posts") return "posts";
    }
    return "unknown";
  }

  function matchesAnyLabel(text, labelPatterns) {
    const lower = (text || "").trim().toLowerCase();
    if (!lower) return false;
    return labelPatterns.some((pat) => {
      if (lower === pat) return true;
      if (!lower.startsWith(pat)) return false;
      const nextCh = lower.charAt(pat.length);
      return !nextCh || /[\s:|•–\-(]/.test(nextCh);
    });
  }

  function extractTrailingCandidate(line, labelPatterns, validator) {
    const trimmed = (line || "").trim();
    if (!trimmed) return null;
    const lower = trimmed.toLowerCase();
    for (let k = 0; k < labelPatterns.length; k++) {
      const pat = labelPatterns[k];
      const idx = lower.indexOf(pat);
      const validStart = idx === 0 || (idx > 0 && /[\s:|•–-]/.test(lower.charAt(idx - 1)));
      const afterPos = idx + pat.length;
      const validEnd = idx >= 0 && (afterPos >= lower.length || /[\s:|•–\-(]/.test(lower.charAt(afterPos)));
      if (idx >= 0 && validStart && validEnd) {
        const restRaw = trimmed.slice(afterPos).replace(/^[\s:|•–-]+/, "").trim();
        const rest = stripComparisonSuffix(restRaw);
        if (rest && !isEmptyOrDash(rest) && !isDeltaOrComparisonText(rest) && /\d/.test(rest) && (!validator || validator(rest))) {
          return rest;
        }
        if (idx > 0) {
          const beforeRaw = trimmed.slice(0, idx).replace(/[\s:|•–-]+$/, "").trim();
          const before = stripComparisonSuffix(beforeRaw);
          if (before && !isEmptyOrDash(before) && !isDeltaOrComparisonText(before) && /\d/.test(before) && (!validator || validator(before))) {
            return before;
          }
        }
      }
    }
    return null;
  }

  function isLikelyMetricLabelLine(line) {
    const low = (line || "").trim().toLowerCase();
    if (!low || low.length > 80) return false;
    if (isDeltaOrComparisonText(low)) return false;
    return /^(?:impressões|impressions|taxa de cliques|click-through|ctr|visualizações|views|tempo de exibição|watch time|duração média|average view|porcentagem média|percentual médio|retenção média|average percentage|inscritos|subscribers|receita|revenue|rpm|tempo real|em tempo real|realtime|últimas 48 horas|last 48 hours)\b/i.test(
      low
    ) || /\b(?:últimas 48 horas|last 48 hours|últimas 60 minutos|last 60 minutes)\b/i.test(low);
  }

  function findValueAfterLabel(lines, labelPatterns, validator) {
    const normLines = normalizeSplitMetricLines(lines);
    for (let i = 0; i < normLines.length; i++) {
      const sameLine = extractTrailingCandidate(normLines[i], labelPatterns, validator);
      if (sameLine) return sameLine;

      if (matchesAnyLabel(normLines[i], labelPatterns)) {
        for (let j = i + 1; j <= Math.min(i + 4, normLines.length - 1); j++) {
          if (isLikelyMetricLabelLine(normLines[j]) && !matchesAnyLabel(normLines[j], labelPatterns)) {
            break;
          }
          const cand = stripComparisonSuffix(normLines[j].trim());
          if (isEmptyOrDash(cand) || isDeltaOrComparisonText(cand)) continue;
          if (cand.length <= 48 && /\d/.test(cand)) {
            if (!validator || validator(cand)) {
              return cand;
            }
          }
        }
      }
    }
    return null;
  }

  function findValueAroundLabel(lines, labelPatterns, validator, maxLookBehind = 2) {
    const afterHit = findValueAfterLabel(lines, labelPatterns, validator);
    if (afterHit) return afterHit;
    const normLines = normalizeSplitMetricLines(lines);
    for (let i = 0; i < normLines.length; i++) {
      if (matchesAnyLabel(normLines[i], labelPatterns)) {
        for (let j = i - 1; j >= Math.max(0, i - maxLookBehind); j--) {
          if (isLikelyMetricLabelLine(normLines[j]) && !matchesAnyLabel(normLines[j], labelPatterns)) {
            break;
          }
          const cand = stripComparisonSuffix(normLines[j].trim());
          if (isEmptyOrDash(cand) || isDeltaOrComparisonText(cand)) continue;
          if (cand.length <= 48 && /\d/.test(cand) && (!validator || validator(cand))) {
            return cand;
          }
        }
      }
    }
    return null;
  }

  function isContainedInAny(el, excludeList) {
    if (!excludeList || excludeList.length === 0) return false;
    for (let i = 0; i < excludeList.length; i++) {
      const ex = excludeList[i];
      if (ex && (el === ex || ex.contains(el))) return true;
    }
    return false;
  }

  function extractFromSingleBlock(block, labelPatterns, validator) {
    const cardAria = (block.getAttribute && block.getAttribute("aria-label")) || "";
    const ariaSameLine = extractTrailingCandidate(cardAria, labelPatterns, validator);
    if (ariaSameLine) return ariaSameLine;

    const ariaNodes = deepQuerySelectorAll("[aria-label]", block, 300);
    for (const an of ariaNodes) {
      const al = an.getAttribute("aria-label") || "";
      const hit = extractTrailingCandidate(al, labelPatterns, validator);
      if (hit) return hit;
    }

    const labelEls = deepQuerySelectorAll(
      "#metric-label, .metric-label, #label, [id*='metric-title'], .metric-title, .title, #title, .label, #step-label, .step-label",
      block,
      300
    );
    const labelTexts = labelEls.map((el) => readNodeText(el)).filter(Boolean);
    const blockText = readNodeText(block);
    const blockLines = normalizeSplitMetricLines(
      blockText
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean)
    );

    const matchedLabelEl = labelEls.find((el) => matchesAnyLabel(readNodeText(el), labelPatterns));
    const labelMatched =
      Boolean(matchedLabelEl) ||
      labelTexts.some((lt) => matchesAnyLabel(lt, labelPatterns)) ||
      blockLines.some((ln) => matchesAnyLabel(ln, labelPatterns) || Boolean(extractTrailingCandidate(ln, labelPatterns, validator)));

    if (!labelMatched) return null;

    if (matchedLabelEl && matchedLabelEl.parentElement) {
      const sibs = matchedLabelEl.parentElement.children || [];
      for (let i = 0; i < sibs.length; i++) {
        if (sibs[i] === matchedLabelEl) continue;
        const sibTxt = stripComparisonSuffix(readNodeText(sibs[i]));
        if (sibTxt && !isEmptyOrDash(sibTxt) && !isDeltaOrComparisonText(sibTxt) && /\d/.test(sibTxt) && (!validator || validator(sibTxt))) {
          return sibTxt;
        }
      }
    }

    const valueEls = deepQuerySelectorAll(
      "#metric-total, .metric-total, #metric-value, .metric-value, #primary-value, .primary-value, .funnel-value, [class*='metric-total'], [id*='total-value'], .value, #value, #step-value, .step-value, yta-metric-value, yta-formatted-string",
      block,
      300
    );

    for (const valueEl of valueEls) {
      const rawVal = stripComparisonSuffix(readNodeText(valueEl));
      if (!isEmptyOrDash(rawVal) && !isDeltaOrComparisonText(rawVal) && /\d/.test(rawVal) && (!validator || validator(rawVal))) {
        return rawVal;
      }
    }

    const aroundHit = findValueAroundLabel(blockLines, labelPatterns, validator, 2);
    if (aroundHit) return aroundHit;
    return null;
  }

  function readMetricFromCards(labelPatterns, rootEl, excludeElOrList, validator, cardCache) {
    const scope = rootEl || document;
    const excludeList = Array.isArray(excludeElOrList)
      ? excludeElOrList.filter(Boolean)
      : excludeElOrList
        ? [excludeElOrList]
        : [];
    const atomicSelectors = [
      "ytcp-metric-card",
      "yta-key-metric-block",
      "yta-metric-card",
      "yta-key-metric-card",
      "ytcp-analytics-metric-row",
      ".metric-row",
      "yta-funnel-step",
      "[class*='funnel-step']",
      "[class*='step-container']",
      "tp-yt-paper-tab",
      "[role='tab']",
      "[id*='metric-block']",
      "[id*='metric-card']"
    ].join(", ");

    const atomicCards =
      cardCache && scope === document
        ? (cardCache.atomic || (cardCache.atomic = deepQuerySelectorAll(atomicSelectors, scope, 8000)))
        : deepQuerySelectorAll(atomicSelectors, scope, 8000);
    for (const card of atomicCards) {
      if (isContainedInAny(card, excludeList)) continue;
      const hit = extractFromSingleBlock(card, labelPatterns, validator);
      if (hit) return hit;
    }

    const compoundSelectors = [
      "yta-reach-funnel-card",
      "yta-funnel-card",
      "yta-overview-card",
      "yta-deep-dive-card",
      "yta-comparison-card"
    ].join(", ");

    const compoundCards =
      cardCache && scope === document
        ? (cardCache.compound || (cardCache.compound = deepQuerySelectorAll(compoundSelectors, scope, 3000)))
        : deepQuerySelectorAll(compoundSelectors, scope, 3000);
    for (const card of compoundCards) {
      if (isContainedInAny(card, excludeList)) continue;

      const ariaNodes = deepQuerySelectorAll("[aria-label]", card, 400);
      for (const an of ariaNodes) {
        const hit = extractTrailingCandidate(an.getAttribute("aria-label") || "", labelPatterns, validator);
        if (hit) return hit;
      }

      const subBlocks = deepQuerySelectorAll("div, section, [class*='step'], [class*='metric'], [class*='row']", card, 600);
      for (const sb of subBlocks) {
        const quickTxt = (sb.textContent || "").trim();
        if (!quickTxt || quickTxt.length > 320) continue;
        const sbText = readNodeText(sb);
        if (!sbText) continue;
        const sbLines = sbText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
        if (sbLines.length > 0 && sbLines.length <= 6) {
          const hit = extractFromSingleBlock(sb, labelPatterns, validator);
          if (hit) return hit;
        }
      }

      const cardLines = normalizeSplitMetricLines(
        readNodeText(card)
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean)
      );
      const fallbackFromCard = findValueAroundLabel(cardLines, labelPatterns, validator, 2);
      if (fallbackFromCard) return fallbackFromCard;
    }
    return null;
  }

  function extractLinesExcluding(fullLines, excludedEl) {
    if (!excludedEl) return fullLines;
    const exText = readNodeText(excludedEl);
    if (!exText) return fullLines;
    const exLines = exText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    if (exLines.length === 0) return fullLines;

    const out = [];
    let i = 0;
    while (i < fullLines.length) {
      let matchedBlock = true;
      if (i + exLines.length <= fullLines.length) {
        for (let k = 0; k < exLines.length; k++) {
          if (fullLines[i + k] !== exLines[k]) {
            matchedBlock = false;
            break;
          }
        }
      } else {
        matchedBlock = false;
      }
      if (matchedBlock) {
        i += exLines.length;
      } else {
        out.push(fullLines[i]);
        i += 1;
      }
    }
    return out;
  }

  function readRealtime48h(channelLines, excludeEls) {
    const isStoppedPrevLine = (raw) =>
      /tempo real|realtime|atualizando|updating|inscrit|subscrib|28\s*dias|28\s*days|60\s*minutos|60\s*minutes|tempo de exibição|watch time|duração/i.test(
        raw || ""
      );
    const isStoppedNextLine = (raw) =>
      /60\s*(?:m|min|minutos|minutes)|melhores conteúdos|top content|inscrit|subscrib/i.test(raw || "");

    const rtCards = deepQuerySelectorAll(
      "yta-realtime-card, yta-realtime-entity-card, [id*='realtime'], [class*='realtime']",
      document,
      4000
    );
    for (const card of rtCards) {
      if (isContainedInAny(card, excludeEls)) continue;
      const lines = normalizeSplitMetricLines(
        readNodeText(card)
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean)
      );
      for (let i = 0; i < lines.length; i++) {
        const l = lines[i].toLowerCase();
        if (l.includes("últimas 48 horas") || l.includes("last 48 hours")) {
          // 1) Busca imediatamente ACIMA de "Últimas 48 horas" dentro do card "Em tempo real"
          for (let j = i - 1; j >= Math.max(0, i - 3); j--) {
            const cand = lines[j];
            if (isStoppedPrevLine(cand)) break;
            if (/48\s*(?:h|hora|horas|hour|hours)|60\s*(?:m|min)/i.test(cand)) continue;
            const n = parseCompactNumber(cand);
            if (n !== null) return n;
          }
          // 2) Busca imediatamente ABAIXO de "Últimas 48 horas" (respeitando limite antes de 60m/vídeos)
          for (let j = i; j <= Math.min(lines.length - 1, i + 3); j++) {
            const cand = lines[j];
            if (j > i && isStoppedNextLine(cand)) break;
            if (/48\s*(?:h|hora|horas|hour|hours)|60\s*(?:m|min)|inscrit|subscrib/i.test(cand)) continue;
            const n = parseCompactNumber(cand);
            if (n !== null) return n;
          }
        }
      }
      const totalNodes = deepQuerySelectorAll("#total-count, .metric-total, #metric-value, yta-formatted-string", card, 200);
      for (const tn of totalNodes) {
        let inRow = false;
        let p = tn.parentElement;
        while (p && p !== card) {
          const pTag = (p.tagName || "").toLowerCase();
          const pRole = (p.getAttribute && p.getAttribute("role")) || "";
          if (pTag === "yta-table-row" || pRole === "row" || pTag === "tr") {
            inRow = true;
            break;
          }
          p = p.parentElement;
        }
        if (inRow) continue;
        const raw = readNodeText(tn);
        if (/48\s*(?:h|hora|horas|hour|hours)|60\s*(?:m|min)|inscrit|subscrib/i.test(raw)) continue;
        const n = parseCompactNumber(raw);
        if (n !== null) return n;
      }
    }

    const normChannelLines = normalizeSplitMetricLines(channelLines);
    for (let i = 0; i < normChannelLines.length; i++) {
      const l = normChannelLines[i].toLowerCase();
      if (l.includes("últimas 48 horas") || l.includes("last 48 hours")) {
        for (let j = i - 1; j >= Math.max(0, i - 3); j--) {
          const lineCand = normChannelLines[j];
          if (isStoppedPrevLine(lineCand)) break;
          if (/48\s*(?:h|hora|horas|hour|hours)|60\s*(?:m|min)/i.test(lineCand)) continue;
          const n = parseCompactNumber(lineCand);
          if (n !== null) return n;
        }
        for (let j = i + 1; j <= Math.min(normChannelLines.length - 1, i + 3); j++) {
          const lineCand = normChannelLines[j];
          if (isStoppedNextLine(lineCand)) break;
          if (/48\s*(?:h|hora|horas|hour|hours)|60\s*(?:m|min)|inscrit|subscrib/i.test(lineCand)) continue;
          const n = parseCompactNumber(lineCand);
          if (n !== null) return n;
        }
      }
    }
    return null;
  }

  function readPassiveStudioMetrics() {
    const {
      channelId,
      videoIdOnPage,
      isAnalyticsPage,
      isExplorePage,
      isContentTab,
      isLifetimeExplore,
      isDefault28dPeriod
    } = extractChannelAndVideoFromUrl();
    const subtabDetected = isContentTab ? detectContentSubtab() : "unknown";
    const isPartialContentSubtab = isContentTab && subtabDetected !== "all";
    const rawLines = isExplorePage ? [] : collectDeepLines(document.body || document, null);
    if (!isExplorePage && (!rawLines || rawLines.length < 3)) return null;

    let channelTitle = null;
    const titleEls = deepQuerySelectorAll(
      "#entity-name, ytcp-channel-selector #channel-title, #channel-title",
      document,
      4000
    );
    for (const el of titleEls) {
      const cleanedTitle = readNodeText(el);
      if (cleanedTitle.length > 0) {
        channelTitle = cleanedTitle;
        break;
      }
    }

    const snapshotEl = (!videoIdOnPage && !isAnalyticsPage)
      ? deepQuerySelectorAll("ytcp-video-snapshot", document, 4000)[0] ||
        deepQuerySelectorAll("ytcp-analytics-section, ytcp-card, yta-overview-card", document, 2500).find((el) => {
          const quickTxt = (el.textContent || "").toLowerCase();
          if (quickTxt.length <= 30 || quickTxt.length >= 3500) return false;
          return (
            quickTxt.includes("desempenho do vídeo mais recente") ||
            quickTxt.includes("latest video performance") ||
            quickTxt.includes("classificação por visualizações") ||
            quickTxt.includes("ranking by views")
          );
        }) ||
        null
      : null;

    const tableExcludes = (!videoIdOnPage && !isExplorePage)
      ? deepQuerySelectorAll(
          "ytcp-video-row, yta-table-card, yta-explore-table, yta-table, yta-entity-table, [role='table'], [role='grid'], yta-line-chart, yta-bar-chart, yta-chart-container, yta-hovercard, tp-yt-paper-tooltip",
          document,
          25000
        )
      : [];
    const excludeCards = [snapshotEl].concat(tableExcludes).filter(Boolean);

    let channelLines = rawLines;
    if (!videoIdOnPage && !isExplorePage) {
      for (let exIdx = 0; exIdx < excludeCards.length; exIdx++) {
        channelLines = extractLinesExcluding(channelLines, excludeCards[exIdx]);
      }
    }
    const cardCache = { atomic: null, compound: null };

    const LABELS_SUBS = ["inscritos atuais", "current subscribers"];
    const LABELS_VIEWS = ["visualizações", "views"];
    const LABELS_WATCH_TIME = [
      "tempo de exibição (horas)",
      "tempo de exibição",
      "watch time (hours)",
      "watch time"
    ];
    const LABELS_REVENUE = [
      "receita estimada",
      "sua receita estimada",
      "estimated revenue",
      "your estimated revenue"
    ];
    const LABELS_RPM = ["rpm"];
    const LABELS_CTR = [
      "taxa de cliques de impressões (ctr)",
      "taxa de cliques das impressões (ctr)",
      "taxa de cliques das impressões de vídeo",
      "taxa de cliques de impressões",
      "taxa de cliques das impressões",
      "taxa de cliques (impressões)",
      "taxa de cliques (ctr)",
      "ctr de impressões de vídeo",
      "ctr de impressões",
      "ctr das impressões",
      "cliques por impressão",
      "impressions click-through rate (ctr)",
      "impressions click-through rate",
      "impressions click-through",
      "click-through rate",
      "impressions ctr",
      "taxa de cliques",
      "ctr"
    ];
    const LABELS_IMPRESSIONS = ["impressões", "impressions"];
    const LABELS_AVG_DUR = [
      "duração média da visualização",
      "duração média de visualização",
      "average view duration",
      "avg. view duration"
    ];
    const LABELS_AVG_PCT = [
      "porcentagem média visualizada",
      "percentual médio visualizado",
      "porcentagem média de visualização",
      "porcentagem média reproduzida",
      "percentual médio de visualização",
      "porcentagem média de reprodução",
      "visualização média (%)",
      "média de visualização (%)",
      "retenção de público média",
      "retenção média",
      "retencao media",
      "média visualizada",
      "average percentage viewed",
      "avg. percentage viewed",
      "avg percentage viewed",
      "average viewed",
      "average retention"
    ];

    const subRaw = (!videoIdOnPage && !isExplorePage)
      ? readMetricFromCards(LABELS_SUBS, document, excludeCards, null, cardCache) ||
        findValueAfterLabel(channelLines, LABELS_SUBS)
      : null;
    const subscribers = !videoIdOnPage ? parseCompactNumber(subRaw) : null;

    let subscribersDelta28d = null;
    if (!videoIdOnPage && !isExplorePage && isDefault28dPeriod) {
      for (let i = 0; i < channelLines.length; i++) {
        const low = channelLines[i].toLowerCase();
        if (low.includes("inscritos atuais") || low.includes("current subscribers")) {
          const windowSlice = channelLines.slice(i, i + 6).join(" | ");
          const dm = windowSlice.match(/([+-]\s*\d[\d.,]*\s*(?:mil|mi|k|m)?)\s*(?:nos últimos 28 dias|in last 28 days)/i);
          if (dm) subscribersDelta28d = dm[1].trim();
          break;
        }
      }
    }

    const canEmit28d = !videoIdOnPage && isDefault28dPeriod;
    const canEmitWholeChannelVolume28d = canEmit28d && !isPartialContentSubtab;
    const canEmitCard28d = canEmit28d && !isExplorePage;
    const canEmitCardPrivate28d = canEmitCard28d && isAnalyticsPage;
    const LABELS_CTR_STRICT = LABELS_CTR.filter((p) => p !== "taxa de cliques" && p !== "ctr");
    const views28Raw = (canEmitCard28d && !isPartialContentSubtab)
      ? readMetricFromCards(LABELS_VIEWS, document, excludeCards, null, cardCache) ||
        findValueAfterLabel(channelLines, LABELS_VIEWS)
      : null;
    const watchTime28Raw = (canEmitCard28d && !isPartialContentSubtab)
      ? readMetricFromCards(LABELS_WATCH_TIME, document, excludeCards, null, cardCache) ||
        findValueAfterLabel(channelLines, LABELS_WATCH_TIME)
      : null;
    const revenue28Raw = (canEmitCard28d && !isPartialContentSubtab && isAnalyticsPage)
      ? readMetricFromCards(LABELS_REVENUE, document, excludeCards, looksLikeMoney, cardCache) ||
        findValueAfterLabel(channelLines, LABELS_REVENUE, looksLikeMoney)
      : null;
    const rpm28Raw = (canEmitCard28d && !isPartialContentSubtab && isAnalyticsPage)
      ? readMetricFromCards(LABELS_RPM, document, excludeCards, looksLikeMoney, cardCache) ||
        findValueAfterLabel(channelLines, LABELS_RPM, looksLikeMoney)
      : null;
    const ctrRaw =
      (canEmitCardPrivate28d || videoIdOnPage)
        ? readMetricFromCards(LABELS_CTR, document, excludeCards, (c) => parseCtrPercent(c) !== null, cardCache) ||
          findValueAfterLabel(channelLines, LABELS_CTR_STRICT, (c) => parseCtrPercent(c) !== null)
        : null;
    const impressionsRaw =
      (canEmitCardPrivate28d || videoIdOnPage)
        ? readMetricFromCards(
            LABELS_IMPRESSIONS,
            document,
            excludeCards,
            (c) => !c.includes("%") && parseCompactNumber(c) !== null,
            cardCache
          ) ||
          findValueAfterLabel(
            channelLines,
            LABELS_IMPRESSIONS,
            (c) => !c.includes("%") && parseCompactNumber(c) !== null
          )
        : null;
    const avgDurRaw =
      (canEmitCardPrivate28d || videoIdOnPage)
        ? readMetricFromCards(LABELS_AVG_DUR, document, excludeCards, (c) => parseDurationMMSS(c) !== null, cardCache) ||
          findValueAfterLabel(channelLines, LABELS_AVG_DUR, (c) => parseDurationMMSS(c) !== null)
        : null;
    const avgPctRaw =
      (canEmitCardPrivate28d || videoIdOnPage)
        ? readMetricFromCards(LABELS_AVG_PCT, document, excludeCards, (c) => parsePercent(c) !== null, cardCache) ||
          findValueAfterLabel(channelLines, LABELS_AVG_PCT, (c) => parsePercent(c) !== null) ||
          (parsePercent(avgDurRaw) !== null ? avgDurRaw : null) ||
          readMetricFromCards(LABELS_AVG_DUR, document, excludeCards, (c) => parsePercent(c) !== null, cardCache) ||
          findValueAfterLabel(channelLines, LABELS_AVG_DUR, (c) => parsePercent(c) !== null)
        : null;

    const parsedViews28 = canEmit28d ? parseCompactNumber(views28Raw) : null;
    let realtime48h = (!videoIdOnPage && !isExplorePage) ? readRealtime48h(channelLines, excludeCards) : null;
    if (
      realtime48h !== null &&
      parsedViews28 !== null &&
      parsedViews28 > 0 &&
      (subscribers === null || subscribers < 10000) &&
      realtime48h > Math.max(parsedViews28 * 25, 50000)
    ) {
      realtime48h = null;
    }

    let latestVideo = null;
    const recentVideos = [];
    let tableTotalRow = null;

    if (videoIdOnPage) {
      const vTitle = channelTitle || document.title.replace(/\s*-\s*YouTube Studio.*$/i, "").trim();
      const vViewsRaw =
        readMetricFromCards(LABELS_VIEWS, document, null) ||
        findValueAfterLabel(rawLines, LABELS_VIEWS);
      const vWtRaw =
        readMetricFromCards(LABELS_WATCH_TIME, document, null) ||
        findValueAfterLabel(rawLines, LABELS_WATCH_TIME);
      const vRevRaw =
        readMetricFromCards(LABELS_REVENUE, document, null, looksLikeMoney) ||
        findValueAfterLabel(rawLines, LABELS_REVENUE, looksLikeMoney);
      const vRpmRaw =
        readMetricFromCards(LABELS_RPM, document, null, looksLikeMoney) ||
        findValueAfterLabel(rawLines, LABELS_RPM, looksLikeMoney);
      const vRt = readRealtime48h(rawLines, []);

      latestVideo = {
        videoId: videoIdOnPage,
        title: vTitle || `Vídeo ${videoIdOnPage}`,
        url: `https://www.youtube.com/watch?v=${videoIdOnPage}`,
        thumbnailUrl: `https://i.ytimg.com/vi/${videoIdOnPage}/hqdefault.jpg`,
        views: parseCompactNumber(vViewsRaw),
        viewsText: vViewsRaw,
        impressions: parseCompactNumber(impressionsRaw),
        ctrPercent: parsePercent(ctrRaw),
        avgViewDuration: parseDurationMMSS(avgDurRaw),
        avgPercentageViewed: parsePercent(avgPctRaw) ?? parsePercent(avgDurRaw),
        watchTimeHours: parseDecimalHours(vWtRaw),
        estimatedRevenue: vRevRaw,
        rpm: vRpmRaw,
        realtimeViews48h: vRt
      };
    } else {
      if (snapshotEl) {
        const snapLines = readNodeText(snapshotEl)
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter(Boolean);

        let vidId = "";
        const linkEl = snapshotEl.querySelector('a[href*="/video/"]');
        if (linkEl) {
          const href = linkEl.getAttribute("href") || "";
          const m = href.match(/\/video\/([a-zA-Z0-9_-]{11})/);
          if (m) vidId = m[1];
        }
        const imgEl = snapshotEl.querySelector('img[src*="ytimg.com"]');
        let thumbUrl = imgEl ? imgEl.getAttribute("src") : null;
        if (!vidId && thumbUrl) {
          const m = thumbUrl.match(/\/vi\/([a-zA-Z0-9_-]{11})\//);
          if (m) vidId = m[1];
        }

        let vTitle = "";
        const titleEl =
          snapshotEl.querySelector("#video-title") ||
          snapshotEl.querySelector(".video-title") ||
          snapshotEl.querySelector("a[href*='/video/']");
        if (titleEl && titleEl.textContent && titleEl.textContent.trim().length > 2) {
          vTitle = titleEl.textContent.trim();
        } else {
          for (const sl of snapLines) {
            const low = sl.toLowerCase();
            if (
              !low.includes("desempenho do vídeo") &&
              !low.includes("latest video") &&
              !low.includes("primeiros") &&
              !low.includes("first ") &&
              !low.includes("classificação") &&
              !low.includes("visualizações") &&
              sl.length > 3
            ) {
              vTitle = sl;
              break;
            }
          }
        }

        const rankRaw = findValueAfterLabel(snapLines, [
          "classificação por visualizações",
          "ranking by views"
        ]);
        const lvViewsRaw =
          readMetricFromCards(LABELS_VIEWS, snapshotEl, null) ||
          findValueAfterLabel(snapLines, LABELS_VIEWS);
        const lvImpRaw =
          readMetricFromCards(LABELS_IMPRESSIONS, snapshotEl, null, (c) => !c.includes("%")) ||
          findValueAfterLabel(snapLines, LABELS_IMPRESSIONS, (c) => !c.includes("%"));
        const lvCtrRaw =
          readMetricFromCards(LABELS_CTR, snapshotEl, null, (c) => parsePercent(c) !== null) ||
          findValueAfterLabel(snapLines, LABELS_CTR, (c) => parsePercent(c) !== null);
        const lvDurRaw =
          readMetricFromCards(LABELS_AVG_DUR, snapshotEl, null, (c) => parseDurationMMSS(c) !== null) ||
          findValueAfterLabel(snapLines, LABELS_AVG_DUR, (c) => parseDurationMMSS(c) !== null);
        const lvPctRaw =
          readMetricFromCards(LABELS_AVG_PCT, snapshotEl, null, (c) => parsePercent(c) !== null) ||
          findValueAfterLabel(snapLines, LABELS_AVG_PCT, (c) => parsePercent(c) !== null);

        if (vTitle || vidId || lvViewsRaw || lvCtrRaw) {
          latestVideo = {
            videoId: vidId || `studio-${(vTitle || "latest").slice(0, 24)}`,
            title: vTitle || "Último Vídeo (YouTube Studio)",
            url: vidId ? `https://www.youtube.com/watch?v=${vidId}` : null,
            thumbnailUrl: thumbUrl || (vidId ? `https://i.ytimg.com/vi/${vidId}/hqdefault.jpg` : null),
            views: parseCompactNumber(lvViewsRaw),
            viewsText: lvViewsRaw,
            impressions: parseCompactNumber(lvImpRaw),
            ctrPercent: parsePercent(lvCtrRaw),
            avgViewDuration: parseDurationMMSS(lvDurRaw),
            avgPercentageViewed: parsePercent(lvPctRaw) ?? parsePercent(lvDurRaw),
            rankingByViews: rankRaw
          };
        }
      }

      const pushRecentVideo = (candidate) => {
        if (!candidate || (!candidate.videoId && !candidate.title)) return;
        const existingIdx = recentVideos.findIndex((rv) => {
          const sameRealId =
            rv.videoId &&
            candidate.videoId &&
            !rv.videoId.startsWith("row-") &&
            !candidate.videoId.startsWith("row-") &&
            !rv.videoId.startsWith("studio-") &&
            !candidate.videoId.startsWith("studio-") &&
            rv.videoId === candidate.videoId;
          if (sameRealId) return true;
          const a = (rv.title || "").trim().toLowerCase();
          const b = (candidate.title || "").trim().toLowerCase();
          return Boolean(a && b && a === b);
        });
        if (existingIdx >= 0) {
          const prev = recentVideos[existingIdx];
          recentVideos[existingIdx] = {
            ...prev,
            videoId:
              candidate.videoId && !candidate.videoId.startsWith("row-") && !candidate.videoId.startsWith("studio-")
                ? candidate.videoId
                : prev.videoId,
            title: candidate.title || prev.title,
            publishedAt: candidate.publishedAt ?? prev.publishedAt ?? null,
            url: candidate.url ?? prev.url ?? null,
            thumbnailUrl: candidate.thumbnailUrl ?? prev.thumbnailUrl ?? null,
            views: candidate.views ?? prev.views ?? null,
            viewsText: candidate.viewsText ?? prev.viewsText ?? null,
            impressions: candidate.impressions ?? prev.impressions ?? null,
            ctrPercent: candidate.ctrPercent ?? prev.ctrPercent ?? null,
            avgViewDuration: candidate.avgViewDuration ?? prev.avgViewDuration ?? null,
            avgPercentageViewed: candidate.avgPercentageViewed ?? prev.avgPercentageViewed ?? null,
            watchTimeHours: candidate.watchTimeHours ?? prev.watchTimeHours ?? null,
            subscribersGained: candidate.subscribersGained ?? prev.subscribersGained ?? null,
            comments: candidate.comments ?? prev.comments ?? null,
            likes: candidate.likes ?? prev.likes ?? null
          };
        } else if (recentVideos.length < 60) {
          recentVideos.push(candidate);
        }
      };

      const dedupeTopLevelNodes = (nodes) => {
        if (!nodes || nodes.length <= 1) return nodes || [];
        return nodes.filter((el, idx) => {
          for (let j = 0; j < nodes.length; j++) {
            if (j === idx) continue;
            const other = nodes[j];
            if (other && other.contains && other.contains(el)) return false;
          }
          return true;
        });
      };

      const queryFirstNonEmptyCascade = (root, selectorList, maxVisits) => {
        for (let i = 0; i < selectorList.length; i++) {
          const found = dedupeTopLevelNodes(deepQuerySelectorAll(selectorList[i], root, maxVisits));
          if (found.length > 0) return found;
        }
        return [];
      };

      const parseSignedIntCell = (raw) => {
        if (!raw || typeof raw !== "string") return null;
        const t = raw.trim();
        if (!t || /[:%]/.test(t) || isEmptyOrDash(t)) return null;
        const m = t.match(/^([+-])\s*(.+)$/);
        const sign = m && m[1] === "-" ? -1 : 1;
        const unsigned = m ? m[2].trim() : t;
        const n = parseCompactNumber(unsigned);
        return n !== null ? sign * n : null;
      };

      const classifyTableCol = (hdrText) => {
        const h = (hdrText || "").trim().toLowerCase();
        if (!h) return null;
        if (h.includes("impress") && (h.includes("ctr") || h.includes("clique") || h.includes("click"))) return "ctr";
        if (h === "ctr" || h.includes("taxa de cliques") || h.includes("click-through")) return "ctr";
        if (h.includes("impress")) return "impressions";
        if (h.includes("inscrit") || h.includes("subscrib")) return "subscribers";
        if (
          h.includes("porcentagem") ||
          h.includes("percentual") ||
          h.includes("percentage viewed") ||
          h.includes("avg. %") ||
          h.includes("avg %") ||
          h.includes("visualização (%)") ||
          h.includes("visualização média") ||
          h.includes("retenção")
        ) return "avgPct";
        if (h.includes("duração média") || h.includes("average view duration") || h.includes("avg. view duration")) return "avgDur";
        if (h.includes("tempo de exibição") || h.includes("watch time")) return "watchTime";
        if (h.includes("visualizaç") || h === "views" || h.startsWith("views")) return "views";
        return null;
      };

      const resolveColKind = (ci, cellsLen, colKinds) => {
        if (!colKinds || colKinds.length === 0) return null;
        if (cellsLen === colKinds.length) return colKinds[ci] || null;
        if (cellsLen > colKinds.length) {
          const offset = cellsLen - colKinds.length;
          return ci >= offset ? (colKinds[ci - offset] || null) : null;
        }
        const metricOnly = colKinds.filter((k) => k !== null);
        if (metricOnly.length > 0 && cellsLen >= metricOnly.length) {
          const offset = cellsLen - metricOnly.length;
          return ci >= offset ? (metricOnly[ci - offset] || null) : null;
        }
        return colKinds[ci] || null;
      };

      const stripTrailingSharePercent = (raw) => {
        if (!raw || typeof raw !== "string") return "";
        return raw
          .trim()
          .replace(/[\s\u00A0\t]+\(?\d+(?:[.,]\d+)?\s*%\)?\s*$/, "")
          .trim();
      };

      const isNumericOrMetricOnlyText = (raw) => {
        const t = (raw || "").trim();
        if (!t || isEmptyOrDash(t)) return true;
        return /^[+-]?[\d.,\s:%]+(?:\s*(?:mil|mi|bi|k|m|b|h|hrs?|horas?))?$/i.test(t);
      };

      const extractColKindsFromUrl = () => {
        try {
          const search = (window.location && window.location.search) || "";
          if (!search) return [];
          const kinds = [];
          const re = /[?&]t_metrics=([^&]+)/gi;
          let m;
          while ((m = re.exec(search)) !== null) {
            const code = decodeURIComponent(m[1] || "").toUpperCase();
            if (code.includes("IMPRESSIONS_VTR") || code.includes("CTR")) kinds.push("ctr");
            else if (code.includes("IMPRESSIONS")) kinds.push("impressions");
            else if (code.includes("WATCH_TIME")) kinds.push("watchTime");
            else if (code.includes("SUBSCRIBER")) kinds.push("subscribers");
            else if (code.includes("AVERAGE_WATCH_PERCENT") || code.includes("PERCENTAGE")) kinds.push("avgPct");
            else if (code.includes("AVERAGE_WATCH_DURATION") || code.includes("VIEW_DURATION")) kinds.push("avgDur");
            else if (code.includes("VIEWS")) kinds.push("views");
            else kinds.push(null);
          }
          return kinds;
        } catch (_e) {
          return [];
        }
      };

      const parseCellMetricBlock = (cells, colKinds, colKindByAriaIndex) => {
        const effectiveCells = cells.slice();
        while (
          colKinds &&
          effectiveCells.length > colKinds.length &&
          effectiveCells.length > 0 &&
          !(effectiveCells[effectiveCells.length - 1].getAttribute && effectiveCells[effectiveCells.length - 1].getAttribute("aria-colindex")) &&
          !readNodeText(effectiveCells[effectiveCells.length - 1])
        ) {
          effectiveCells.pop();
        }
        let viewsVal = null;
        let viewsTxt = null;
        let impVal = null;
        let ctrVal = null;
        let avgDurVal = null;
        let avgPctVal = null;
        let wtVal = null;
        let subsGainedVal = null;

        for (let ci = 0; ci < effectiveCells.length; ci++) {
          const cellAriaIdx = effectiveCells[ci].getAttribute && effectiveCells[ci].getAttribute("aria-colindex");
          const kind =
            cellAriaIdx &&
            /^\d+$/.test(String(cellAriaIdx).trim()) &&
            colKindByAriaIndex.has(Number(String(cellAriaIdx).trim()))
              ? colKindByAriaIndex.get(Number(String(cellAriaIdx).trim()))
              : resolveColKind(ci, effectiveCells.length, colKinds);
          if (!kind) continue;
          const cText = readNodeText(effectiveCells[ci]);
          if (!cText || isEmptyOrDash(cText)) continue;
          const cLines = normalizeSplitMetricLines(
            cText
              .split(/\r?\n/)
              .map((l) => l.trim())
              .filter(Boolean)
          );
          const firstLineRaw = cLines.find((l) => l && !isDeltaOrComparisonText(l)) || cLines[0] || cText;
          const firstLine = stripComparisonSuffix(firstLineRaw);
          const strippedFirst = stripTrailingSharePercent(firstLine);
          const nonPctRaw =
            cLines.find((l) => l && !isDeltaOrComparisonText(l) && !l.includes("%") && /\d/.test(l)) ||
            (strippedFirst && !strippedFirst.includes("%") && /\d/.test(strippedFirst) ? strippedFirst : firstLine);
          const nonPctLine = stripTrailingSharePercent(stripComparisonSuffix(nonPctRaw));
          if (kind === "views" && viewsVal === null && !nonPctLine.includes("%")) {
            viewsVal = parseCompactNumber(nonPctLine);
            viewsTxt = nonPctLine;
          } else if (kind === "impressions" && impVal === null && !nonPctLine.includes("%")) {
            impVal = parseCompactNumber(nonPctLine);
          } else if (kind === "ctr" && ctrVal === null) {
            const pctLine = cLines.find((l) => l && !isDeltaOrComparisonText(l) && parseCtrPercent(l) !== null) || firstLine;
            ctrVal = parseCtrPercent(pctLine);
          } else if (kind === "subscribers" && subsGainedVal === null) {
            const subLine =
              cLines.find((l) => l && !l.includes("%") && /\d/.test(l)) ||
              stripTrailingSharePercent(firstLineRaw);
            subsGainedVal = parseSignedIntCell(stripTrailingSharePercent(subLine));
          } else if (kind === "avgDur" && avgDurVal === null) {
            avgDurVal = parseDurationMMSS(firstLine);
            if (avgPctVal === null) {
              const pctLine = cLines.find((l) => l && !isDeltaOrComparisonText(l) && parsePercent(l) !== null);
              if (pctLine) avgPctVal = parsePercent(pctLine);
            }
          } else if (kind === "avgPct" && avgPctVal === null) {
            avgPctVal = parsePercent(firstLine);
          } else if (kind === "watchTime" && wtVal === null && !nonPctLine.includes("%")) {
            wtVal = parseDecimalHours(nonPctLine);
          }
        }
        return {
          viewsVal,
          viewsTxt,
          impVal,
          ctrVal,
          avgDurVal,
          avgPctVal,
          wtVal,
          subsGainedVal,
          hasAny:
            viewsVal !== null ||
            impVal !== null ||
            ctrVal !== null ||
            avgDurVal !== null ||
            avgPctVal !== null ||
            wtVal !== null ||
            subsGainedVal !== null
        };
      };

      const TABLE_SELECTORS =
        "yta-explore-table, yta-table, yta-table-card, yta-entity-table, [role='table'], [role='grid'], table";
      let exploreLightRoots = [];
      let analyticsTables = [];
      if (isExplorePage && typeof document.querySelectorAll === "function") {
        try {
          exploreLightRoots = Array.from(
            document.querySelectorAll("yta-explore-dialog, yta-explore-page, yta-explore-deep-dive, yta-explore-table, yta-table")
          );
          for (let ri = 0; ri < exploreLightRoots.length; ri++) {
            const sub = deepQuerySelectorAll(TABLE_SELECTORS, exploreLightRoots[ri], 60000);
            for (let si = 0; si < sub.length; si++) analyticsTables.push(sub[si]);
          }
          analyticsTables = dedupeTopLevelNodes(analyticsTables);
        } catch (_e) {
          analyticsTables = [];
        }
      }
      if (analyticsTables.length === 0) {
        analyticsTables = dedupeTopLevelNodes(
          deepQuerySelectorAll(TABLE_SELECTORS, document, 60000)
        );
      }

      const urlColKinds = isExplorePage ? extractColKindsFromUrl() : [];
      const splitEntityRows = [];
      const splitMetricRows = [];
      let lastEffectiveColKinds = urlColKinds;

      for (const tbl of analyticsTables) {
        if (recentVideos.length >= 60) break;
        const hdrEls = queryFirstNonEmptyCascade(
          tbl,
          [
            "[role='columnheader']",
            "th",
            "yta-table-header-cell, yta-explore-table-header-cell",
            ".header-cell, .column-header, [class*='header-cell']",
            "#header-text, #column-header"
          ],
          8000
        );
        let colKinds = hdrEls.map((hEl) => {
          const hTxt =
            readNodeText(hEl) ||
            (hEl.getAttribute && (hEl.getAttribute("aria-label") || hEl.getAttribute("title"))) ||
            "";
          return classifyTableCol(hTxt);
        });
        if (colKinds.filter(Boolean).length === 0 && urlColKinds.length > 0) {
          colKinds = urlColKinds.slice();
        }
        if (colKinds.filter(Boolean).length > 0) {
          lastEffectiveColKinds = colKinds;
        }
        const colKindByAriaIndex = new Map();
        for (let hi = 0; hi < hdrEls.length; hi++) {
          const hEl = hdrEls[hi];
          const aIdx = hEl.getAttribute && hEl.getAttribute("aria-colindex");
          if (aIdx && /^\d+$/.test(String(aIdx).trim())) {
            colKindByAriaIndex.set(Number(String(aIdx).trim()), colKinds[hi] || null);
          }
        }
        const rows = queryFirstNonEmptyCascade(
          tbl,
          [
            "yta-explore-table-row, yta-table-row",
            "[role='row']",
            "tr",
            "#row-container, .table-row, .totals-row, [class*='table-row'], [row-type]"
          ],
          35000
        );
        let rowNum = 0;
        for (const row of rows) {
          if (recentVideos.length >= 60) break;
          if (deepQuerySelectorAll("[role='columnheader'], th, yta-table-header-cell, yta-explore-table-header-cell", row, 60).length > 0) continue;
          const rawCells = queryFirstNonEmptyCascade(
            row,
            [
              "[role='cell'], [role='gridcell']",
              "td",
              "yta-explore-table-cell, yta-table-cell",
              ".metric-column, .metric-cell, .cell, [class*='table-cell'], [class*='metric-col']"
            ],
            1500
          );
          const cells = rawCells.filter((c) => {
            const roleAttr = c.getAttribute && c.getAttribute("role");
            return String(roleAttr || "").toLowerCase() !== "rowheader";
          });

          const links = deepQuerySelectorAll("a[href*='/video/']", row, 150);
          const linkEl = links[0] || null;
          const href = linkEl ? (linkEl.getAttribute("href") || "") : "";
          const m = href.match(/\/video\/([a-zA-Z0-9_-]{11})/);
          let vidId = m ? m[1] : "";
          if (!vidId) {
            const imgs = deepQuerySelectorAll("img[src*='ytimg.com']", row, 80);
            const src = imgs[0] ? (imgs[0].getAttribute("src") || "") : "";
            const im = src.match(/\/vi\/([a-zA-Z0-9_-]{11})\//);
            if (im) vidId = im[1];
          }
          if (!vidId) {
            const attrCand =
              (row.getAttribute && (row.getAttribute("entity-id") || row.getAttribute("data-entity-id") || row.getAttribute("video-id"))) ||
              "";
            if (/^[a-zA-Z0-9_-]{11}$/.test(attrCand.trim())) {
              vidId = attrCand.trim();
            } else {
              const idNode = deepQuerySelectorAll("[entity-id], [data-entity-id], [video-id]", row, 80)[0];
              const subAttr = idNode
                ? (idNode.getAttribute("entity-id") || idNode.getAttribute("data-entity-id") || idNode.getAttribute("video-id") || "")
                : "";
              if (/^[a-zA-Z0-9_-]{11}$/.test(subAttr.trim())) {
                vidId = subAttr.trim();
              }
            }
          }
          const rowHeaderEl = deepQuerySelectorAll("[role='rowheader'], th[scope='row']", row, 80)[0] || null;
          const titleNode =
            deepQuerySelectorAll("#entity-title-value, #video-title, .video-title, #entity-name, a[href*='/video/']", row, 150)[0] ||
            rowHeaderEl ||
            cells[0] ||
            row;
          const titleLines = readNodeText(titleNode)
            .split(/\r?\n/)
            .map((s) => s.trim())
            .filter(Boolean);
          const titleRaw =
            titleLines.find((s) => !/^\d{1,2}:\d{2}(?::\d{2})?$/.test(s)) ||
            titleLines[0] ||
            "";
          const rowTypeAttr =
            ((row.getAttribute && (row.getAttribute("row-type") || row.getAttribute("data-row-type"))) || "")
              .trim()
              .toLowerCase();
          const hasTotalsClass = Boolean(
            (row.matches && row.matches(".totals-row, [row-type='total'], [is-totals-row]")) ||
              deepQuerySelectorAll(".totals-row, [row-type='total'], [is-totals-row]", row, 25).length > 0
          );
          const isTotalRow =
            !vidId &&
            (rowTypeAttr === "total" ||
              rowTypeAttr === "totals" ||
              hasTotalsClass ||
              /^(?:total|totais|totals?)$/i.test(titleRaw));

          const parsed = cells.length > 0 ? parseCellMetricBlock(cells, colKinds, colKindByAriaIndex) : { hasAny: false };

          if (isTotalRow) {
            if (parsed.hasAny) {
              if (canEmit28d && (parsed.viewsVal !== null || parsed.impVal !== null || parsed.ctrVal !== null || parsed.avgPctVal !== null || parsed.avgDurVal !== null || parsed.wtVal !== null)) {
                tableTotalRow = {
                  views: parsed.viewsVal,
                  viewsText: parsed.viewsTxt,
                  impressions: parsed.impVal,
                  ctrPercent: parsed.ctrVal,
                  avgViewDuration: parsed.avgDurVal,
                  avgPercentageViewed: parsed.avgPctVal,
                  watchTimeHours: parsed.wtVal
                };
              }
            } else if (isExplorePage && splitEntityRows.length < 65) {
              splitEntityRows.push({ isTotalRow: true, vidId: "", title: "Total" });
            }
            continue;
          }

          if (vidId && !parsed.hasAny) {
            if (isExplorePage && splitEntityRows.length < 65) {
              splitEntityRows.push({ isTotalRow: false, vidId, title: titleRaw || `Vídeo ${vidId}` });
            }
            continue;
          }

          if (!vidId && parsed.hasAny && isNumericOrMetricOnlyText(titleRaw)) {
            if (isExplorePage && splitMetricRows.length < 65) {
              splitMetricRows.push(parsed);
            }
            continue;
          }

          if (!vidId && (!titleRaw || /^(?:vídeo|video|conteúdo|content)$/i.test(titleRaw))) continue;

          if (parsed.hasAny) {
            pushRecentVideo({
              videoId: vidId || `studio-row-${rowNum}`,
              title: titleRaw || `Vídeo #${rowNum + 1}`,
              url: vidId ? `https://www.youtube.com/watch?v=${vidId}` : null,
              thumbnailUrl: vidId ? `https://i.ytimg.com/vi/${vidId}/hqdefault.jpg` : null,
              views: parsed.viewsVal,
              viewsText: parsed.viewsTxt,
              impressions: parsed.impVal,
              ctrPercent: parsed.ctrVal,
              avgViewDuration: parsed.avgDurVal,
              avgPercentageViewed: parsed.avgPctVal,
              watchTimeHours: parsed.wtVal,
              subscribersGained: parsed.subsGainedVal
            });
            rowNum += 1;
          }
        }
      }

      // Tier 2: Split-pane Explore table pairing (frozen left entity rows + scrollable right metric rows)
      if (isExplorePage && recentVideos.length === 0 && splitEntityRows.length > 0 && splitMetricRows.length > 0) {
        let metricOffset = 0;
        if (!splitEntityRows[0].isTotalRow && splitMetricRows.length === splitEntityRows.length + 1) {
          const totM = splitMetricRows[0];
          if (canEmit28d && !tableTotalRow && totM.hasAny) {
            tableTotalRow = {
              views: totM.viewsVal,
              viewsText: totM.viewsTxt,
              impressions: totM.impVal,
              ctrPercent: totM.ctrVal,
              avgViewDuration: totM.avgDurVal,
              avgPercentageViewed: totM.avgPctVal,
              watchTimeHours: totM.wtVal
            };
          }
          metricOffset = 1;
        }
        const pairCount = Math.min(splitEntityRows.length, splitMetricRows.length - metricOffset);
        for (let pi = 0; pi < pairCount; pi++) {
          const ent = splitEntityRows[pi];
          const met = splitMetricRows[pi + metricOffset];
          if (!ent || !met || !met.hasAny) continue;
          if (ent.isTotalRow) {
            if (canEmit28d && !tableTotalRow) {
              tableTotalRow = {
                views: met.viewsVal,
                viewsText: met.viewsTxt,
                impressions: met.impVal,
                ctrPercent: met.ctrVal,
                avgViewDuration: met.avgDurVal,
                avgPercentageViewed: met.avgPctVal,
                watchTimeHours: met.wtVal
              };
            }
          } else {
            pushRecentVideo({
              videoId: ent.vidId || `studio-row-${pi}`,
              title: ent.title || `Vídeo #${pi + 1}`,
              url: ent.vidId ? `https://www.youtube.com/watch?v=${ent.vidId}` : null,
              thumbnailUrl: ent.vidId ? `https://i.ytimg.com/vi/${ent.vidId}/hqdefault.jpg` : null,
              views: met.viewsVal,
              viewsText: met.viewsTxt,
              impressions: met.impVal,
              ctrPercent: met.ctrVal,
              avgViewDuration: met.avgDurVal,
              avgPercentageViewed: met.avgPctVal,
              watchTimeHours: met.wtVal,
              subscribersGained: met.subsGainedVal
            });
          }
        }
      }

      // Tier 3: Anchor-based Explore fallback (custom Polymer divs without standard row/cell attributes)
      if (isExplorePage && recentVideos.length === 0) {
        const fallbackScope = exploreLightRoots[0] || analyticsTables[0] || document;
        const fallbackKinds = lastEffectiveColKinds.filter(Boolean).length > 0 ? lastEffectiveColKinds : urlColKinds;
        if (fallbackKinds.length > 0) {
          const anchors = deepQuerySelectorAll(
            "a[href*='/video/'], img[src*='ytimg.com'], [entity-id], [data-entity-id], [video-id]",
            fallbackScope,
            40000
          );
          const extractIdFromAnchor = (el) => {
            if (!el || !el.getAttribute) return "";
            const href = el.getAttribute("href") || "";
            const hm = href.match(/\/video\/([a-zA-Z0-9_-]{11})/);
            if (hm) return hm[1];
            const src = el.getAttribute("src") || "";
            const sm = src.match(/\/vi\/([a-zA-Z0-9_-]{11})\//);
            if (sm) return sm[1];
            const attr = el.getAttribute("entity-id") || el.getAttribute("data-entity-id") || el.getAttribute("video-id") || "";
            return /^[a-zA-Z0-9_-]{11}$/.test(attr.trim()) ? attr.trim() : "";
          };
          const seenVids = new Set();
          const videoRowEls = [];
          for (let ai = 0; ai < anchors.length && seenVids.size < 60; ai++) {
            const vidId = extractIdFromAnchor(anchors[ai]);
            if (!vidId || seenVids.has(vidId)) continue;
            seenVids.add(vidId);
            let cur = anchors[ai];
            let bestRow = cur;
            for (let up = 0; up < 6 && cur && cur.parentElement; up++) {
              const parent = cur.parentElement;
              const parentIds = new Set();
              const subAnchors = deepQuerySelectorAll(
                "a[href*='/video/'], img[src*='ytimg.com'], [entity-id], [data-entity-id], [video-id]",
                parent,
                250
              );
              for (let si = 0; si < subAnchors.length; si++) {
                const sid = extractIdFromAnchor(subAnchors[si]);
                if (sid) parentIds.add(sid);
                if (parentIds.size > 1) break;
              }
              if (parentIds.size > 1) break;
              bestRow = parent;
              cur = parent;
            }
            videoRowEls.push({ vidId, anchor: anchors[ai], rowEl: bestRow });
          }

          const parseRowChildrenAsMetrics = (containerEl) => {
            if (!containerEl) return null;
            const leafCandidates = Array.from(containerEl.children || []).filter((ch) => {
              const t = readNodeText(ch);
              return Boolean(t);
            });
            const metricCells = leafCandidates.filter((ch) => {
              const t = readNodeText(ch);
              const lines = t.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
              return lines.length > 0 && lines.every((ln) => isNumericOrMetricOnlyText(stripTrailingSharePercent(ln)));
            });
            if (metricCells.length === 0) return null;
            return parseCellMetricBlock(metricCells, fallbackKinds, new Map());
          };

          if (canEmit28d && !tableTotalRow && videoRowEls.length > 0 && videoRowEls[0].rowEl && videoRowEls[0].rowEl.parentElement) {
            const sibs = Array.from(videoRowEls[0].rowEl.parentElement.children || []);
            for (let si = 0; si < sibs.length; si++) {
              if (sibs[si] === videoRowEls[0].rowEl) break;
              const st = readNodeText(sibs[si]);
              if (/\b(?:total|totais|totals?)\b/i.test(st)) {
                const totParsed = parseRowChildrenAsMetrics(sibs[si]);
                if (totParsed && totParsed.hasAny) {
                  tableTotalRow = {
                    views: totParsed.viewsVal,
                    viewsText: totParsed.viewsTxt,
                    impressions: totParsed.impVal,
                    ctrPercent: totParsed.ctrVal,
                    avgViewDuration: totParsed.avgDurVal,
                    avgPercentageViewed: totParsed.avgPctVal,
                    watchTimeHours: totParsed.wtVal
                  };
                  break;
                }
              }
            }
          }

          for (let vi = 0; vi < videoRowEls.length; vi++) {
            const { vidId, anchor, rowEl } = videoRowEls[vi];
            const parsed = parseRowChildrenAsMetrics(rowEl);
            if (!parsed || !parsed.hasAny) continue;
            const titleNode =
              deepQuerySelectorAll("#entity-title-value, #video-title, .video-title, #entity-name, a[href*='/video/']", rowEl, 80)[0] ||
              anchor;
            const tLines = readNodeText(titleNode)
              .split(/\r?\n/)
              .map((s) => s.trim())
              .filter(Boolean);
            const titleRaw = tLines.find((s) => !/^\d{1,2}:\d{2}(?::\d{2})?$/.test(s)) || tLines[0] || `Vídeo ${vidId}`;
            pushRecentVideo({
              videoId: vidId,
              title: titleRaw,
              url: `https://www.youtube.com/watch?v=${vidId}`,
              thumbnailUrl: `https://i.ytimg.com/vi/${vidId}/hqdefault.jpg`,
              views: parsed.viewsVal,
              viewsText: parsed.viewsTxt,
              impressions: parsed.impVal,
              ctrPercent: parsed.ctrVal,
              avgViewDuration: parsed.avgDurVal,
              avgPercentageViewed: parsed.avgPctVal,
              watchTimeHours: parsed.wtVal,
              subscribersGained: parsed.subsGainedVal
            });
          }
        }
      }

      const videoRows = isExplorePage ? [] : deepQuerySelectorAll("ytcp-video-row", document, 3500);
      videoRows.forEach((row, idx) => {
        if (idx >= 60) return;
        const aEl = row.querySelector('a#video-title, a[href*="/video/"]');
        const href = aEl ? aEl.getAttribute("href") || "" : "";
        const m = href.match(/\/video\/([a-zA-Z0-9_-]{11})/);
        const vidId = m ? m[1] : "";
        const title = aEl && aEl.textContent ? aEl.textContent.trim() : "";
        if (!vidId && !title) return;

        const dateCell = row.querySelector(".tablecell-date, #date-text");
        const viewsCell = row.querySelector(".tablecell-views, [aria-label*='visualiza'], [aria-label*='view']");
        const commentsCell = row.querySelector(".tablecell-comments");
        const likesCell = row.querySelector(".tablecell-likes, .likes-label");
        const rowCtrCell = row.querySelector("[class*='ctr'], [aria-label*='ctr'], [aria-label*='cliques']");
        const rowImpCell = row.querySelector("[class*='impression'], [aria-label*='impress']");

        const item = {
          videoId: vidId || `row-${idx}`,
          title: title || `Vídeo #${idx + 1}`,
          publishedAt: dateCell && dateCell.textContent ? dateCell.textContent.trim().split("\n")[0].trim() : null,
          url: vidId ? `https://www.youtube.com/watch?v=${vidId}` : null,
          thumbnailUrl: vidId ? `https://i.ytimg.com/vi/${vidId}/hqdefault.jpg` : null,
          views: viewsCell ? parseCompactNumber(viewsCell.textContent || "") : null,
          viewsText: viewsCell && viewsCell.textContent ? viewsCell.textContent.trim() : null,
          impressions: rowImpCell ? parseCompactNumber(rowImpCell.textContent || "") : null,
          ctrPercent: rowCtrCell ? parsePercent(rowCtrCell.textContent || "") : null,
          comments: commentsCell ? parseCompactNumber(commentsCell.textContent || "") : null,
          likes: likesCell ? parseCompactNumber(likesCell.textContent || "") : null
        };
        pushRecentVideo(item);
      });
      if (!latestVideo && recentVideos.length > 0) {
        latestVideo = recentVideos[0];
      }
    }

    function buildPassiveSweepDiagnostics(
      snap,
      diagSubtab,
      diagExploreCount,
      diagIsExplore,
      diagIs28d,
      diagIsLifetime
    ) {
      const watchedFields = [
        "views28d",
        "watchTimeHours28d",
        "impressions28d",
        "ctr28dPercent",
        "avgViewDuration28d",
        "avgPercentageViewed28d",
        "realtimeViews48h"
      ];
      const capturedFields = [];
      const missingFields = [];
      for (let i = 0; i < watchedFields.length; i++) {
        const f = watchedFields[i];
        if (snap && snap[f] != null) capturedFields.push(f);
        else missingFields.push(f);
      }
      const recent = Array.isArray(snap && snap.recentVideos) ? snap.recentVideos : [];
      const videosWithPrivateMetrics = recent.filter(
        (v) => v && (v.impressions != null || v.ctrPercent != null || v.avgPercentageViewed != null || v.watchTimeHours != null)
      ).length;
      return {
        mode: "native_tab_fallback",
        collectorVersion: COLLECTOR_VERSION,
        stepsPlanned: 4,
        stepsCompleted: 1,
        stepsTimedOut: 0,
        abortedReason: null,
        tabRestored: false,
        durationMs: Math.min(Math.max(0, Date.now() - routeEnteredAt), 120000),
        subtabDetected: diagSubtab || "unknown",
        exploreRows28d: diagIsExplore && diagIs28d ? diagExploreCount : 0,
        exploreRowsLifetime: diagIsLifetime ? diagExploreCount : 0,
        videosWithPrivateMetrics: videosWithPrivateMetrics,
        capturedFields: capturedFields,
        missingFields: missingFields
      };
    }

    const exploreRowsCount = isExplorePage ? recentVideos.length : 0;
    const isOutdatedSw = Boolean(swOutdated);
    const activeSwVer = isOutdatedSw
      ? (detectedSwVersion || "1.0.0")
      : (detectedSwVersion || COLLECTOR_VERSION);
    const snapshot = {
      collectedAt: new Date().toISOString(),
      source: "studio_extension",
      collectorVersion: COLLECTOR_VERSION,
      extensionSwStatus: isOutdatedSw ? "outdated_v1_fallback" : "active_v3",
      collectMode: isOutdatedSw ? "native_tab_fallback" : (isCollectorTab ? "mv3_visible_tab" : "passive"),
      extensionSwVersion: activeSwVer,
      expectedExtensionVersion: COLLECTOR_VERSION,
      swOutdated: isOutdatedSw,
      channelId: channelId,
      channelTitle: !videoIdOnPage ? channelTitle : null,
      subscribers: subscribers,
      subscribersText: !videoIdOnPage ? subRaw : null,
      subscribersDelta28d: subscribersDelta28d,
      views28d: parsedViews28 ?? (canEmitWholeChannelVolume28d && tableTotalRow ? tableTotalRow.views : null),
      views28dText: canEmitWholeChannelVolume28d ? (views28Raw ?? (tableTotalRow ? tableTotalRow.viewsText : null)) : null,
      watchTimeHours28d: canEmitWholeChannelVolume28d ? (parseDecimalHours(watchTime28Raw) ?? (tableTotalRow ? tableTotalRow.watchTimeHours : null)) : null,
      watchTimeHours28dText: canEmitWholeChannelVolume28d ? watchTime28Raw : null,
      impressions28d: canEmit28d ? (parseCompactNumber(impressionsRaw) ?? (tableTotalRow ? tableTotalRow.impressions : null)) : null,
      ctr28dPercent: canEmit28d ? (parseCtrPercent(ctrRaw) ?? (tableTotalRow ? tableTotalRow.ctrPercent : null)) : null,
      avgViewDuration28d: canEmit28d ? (parseDurationMMSS(avgDurRaw) ?? (tableTotalRow ? tableTotalRow.avgViewDuration : null)) : null,
      avgPercentageViewed28d: canEmit28d ? (parsePercent(avgPctRaw) ?? parsePercent(avgDurRaw) ?? (tableTotalRow ? tableTotalRow.avgPercentageViewed : null)) : null,
      estimatedRevenue28d: canEmitWholeChannelVolume28d ? revenue28Raw : null,
      rpm28d: canEmitWholeChannelVolume28d ? rpm28Raw : null,
      realtimeViews48h: !videoIdOnPage ? realtime48h : null,
      latestVideo: latestVideo,
      recentVideos: recentVideos,
      _routeDiag: {
        subtabDetected: subtabDetected,
        isPartialContentSubtab: isPartialContentSubtab,
        exploreRows28d: isExplorePage && isDefault28dPeriod ? exploreRowsCount : 0,
        exploreRowsLifetime: isLifetimeExplore ? exploreRowsCount : 0
      }
    };
    if (isOutdatedSw) {
      snapshot.sweepDiagnostics = buildPassiveSweepDiagnostics(
        snapshot,
        subtabDetected,
        exploreRowsCount,
        isExplorePage,
        isDefault28dPeriod,
        isLifetimeExplore
      );
    }

    const hasUsefulData =
      snapshot.channelId ||
      snapshot.subscribers !== null ||
      snapshot.views28d !== null ||
      snapshot.impressions28d !== null ||
      snapshot.ctr28dPercent !== null ||
      snapshot.avgPercentageViewed28d !== null ||
      snapshot.realtimeViews48h !== null ||
      snapshot.latestVideo !== null ||
      snapshot.recentVideos.length > 0;

    return hasUsefulData ? snapshot : null;
  }

  function buildSnapHash(snap) {
    return JSON.stringify({
      swOut: Boolean(snap.swOutdated),
      c: snap.channelId,
      s: snap.subscribers,
      v28: snap.views28d,
      w28: snap.watchTimeHours28d,
      imp28: snap.impressions28d,
      ctr28: snap.ctr28dPercent,
      avgDur28: snap.avgViewDuration28d,
      avgPct28: snap.avgPercentageViewed28d,
      rev28: snap.estimatedRevenue28d,
      rpm28: snap.rpm28d,
      rt: snap.realtimeViews48h,
      lv: snap.latestVideo,
      rv: (snap.recentVideos || []).slice(0, 60).map((v) => ({
        id: v.videoId,
        v: v.views,
        i: v.impressions,
        c: v.ctrPercent,
        d: v.avgViewDuration,
        p: v.avgPercentageViewed,
        w: v.watchTimeHours,
        sg: v.subscribersGained
      }))
    });
  }

  function sendSnapshotIfChanged() {
    const snap = readPassiveStudioMetrics();
    if (!snap) return null;
    const hashPayload = buildSnapHash(snap);
    if (hashPayload === lastSentHash) return { snap, sent: false };
    lastSentHash = hashPayload;
    chrome.runtime.sendMessage({
      type: "STUDIO_ANALYTICS_SNAPSHOT",
      payload: snap
    });
    return { snap, sent: true };
  }

  function checkAndSendPassively() {
    try {
      if (document.visibilityState === "visible") {
        seenVisibleOnRoute = true;
      }
      const path = (window.location && window.location.pathname) || "";
      const inFreshFallbackRoute =
        Boolean(swOutdated) &&
        path.includes("/analytics") &&
        seenVisibleOnRoute &&
        Date.now() - routeEnteredAt <= 25000;
      if (
        !isCollectorTab &&
        !inFreshFallbackRoute &&
        document.visibilityState &&
        document.visibilityState !== "visible"
      ) {
        return;
      }
      sendSnapshotIfChanged();
    } catch (_err) {
      // Silencioso para zero interferência
    }
  }

  function routeHasTargetMetrics(snap, path) {
    if (!snap) return false;
    if (path.includes("/explore")) {
      const privCount = (snap.recentVideos || []).filter(
        (v) => v && (v.impressions !== null || v.ctrPercent !== null || v.avgPercentageViewed !== null || v.watchTimeHours !== null)
      ).length;
      return privCount >= 3;
    }
    if (path.includes("/video/")) {
      const lv = snap.latestVideo;
      if (!lv) return false;
      if (path.includes("tab-reach")) return lv.impressions !== null || lv.ctrPercent !== null;
      if (path.includes("tab-interest")) return lv.avgPercentageViewed !== null || lv.avgViewDuration !== null;
      return lv.views !== null || lv.watchTimeHours !== null;
    }
    if (path.includes("tab-reach")) {
      return snap.impressions28d !== null && snap.ctr28dPercent !== null;
    }
    if (path.includes("tab-content")) {
      const hasTablePriv = (snap.recentVideos || []).some((v) => v && (v.impressions !== null || v.ctrPercent !== null));
      return (snap.impressions28d !== null && snap.ctr28dPercent !== null) || hasTablePriv;
    }
    if (path.includes("tab-interest")) {
      return snap.avgPercentageViewed28d !== null || snap.avgViewDuration28d !== null;
    }
    return snap.views28d !== null || snap.watchTimeHours28d !== null;
  }

  function runCollectorLoop() {
    if (collectorTimer) clearTimeout(collectorTimer);
    let attempts = 0;
    let prevHash = "";
    let stableCount = 0;

    const tick = () => {
      attempts += 1;
      const elapsed = Date.now() - routeEnteredAt;
      const path = (window.location && window.location.pathname) || "";
      const isExplore = path.includes("/explore");
      const maxAttempts = isExplore ? 18 : 13;
      try {
        if (elapsed >= (isExplore ? 1800 : 1300)) {
          const res = sendSnapshotIfChanged();
          const snap = res ? res.snap : null;
          const h = snap ? buildSnapHash(snap) : "";
          if (h && h === prevHash) {
            stableCount += 1;
          } else {
            stableCount = 0;
            prevHash = h;
          }
          const isStillLoading = deepQuerySelectorAll("yta-loading-placeholder, [is-loading], tp-yt-paper-spinner[active]", document, 1500).length > 0;
          const cardsLoaded = deepQuerySelectorAll("yta-explore-table, yta-table, yta-explore-table-row, yta-table-row, yta-explore-dialog, #row-container, yta-key-metric-block, ytcp-metric-card, yta-metric-card, yta-reach-funnel-card, yta-funnel-card, yta-overview-card, yta-table-card, [role='tab'], [role='grid']", document, 25000).length > 0;
          const doneByMetrics = routeHasTargetMetrics(snap, path) && stableCount >= (isExplore ? 2 : 1);
          const doneBySettled = cardsLoaded && !isStillLoading && stableCount >= (isExplore ? 4 : 3) && attempts >= (isExplore ? 7 : 5);
          if (doneByMetrics || doneBySettled || attempts >= maxAttempts) {
            let finished = false;
            const finishStep = () => {
              if (finished) return;
              finished = true;
              try {
                chrome.runtime.sendMessage({
                  type: "SWEEP_ROUTE_DONE",
                  url: window.location.href
                });
              } catch (_e) {}
            };
            if (snap) {
              setTimeout(finishStep, 2500);
              try {
                chrome.runtime.sendMessage(
                  { type: "STUDIO_ANALYTICS_SNAPSHOT", payload: snap },
                  () => finishStep()
                );
              } catch (_e) {
                finishStep();
              }
            } else {
              finishStep();
            }
            return;
          }
        }
      } catch (_err) {
        if (attempts >= maxAttempts) {
          try {
            chrome.runtime.sendMessage({
              type: "SWEEP_ROUTE_DONE",
              url: window.location.href
            });
          } catch (_e) {}
          return;
        }
      }
      collectorTimer = setTimeout(tick, 700);
    };
    collectorTimer = setTimeout(tick, 900);
  }

  function clearPassiveTimers() {
    for (let i = 0; i < passiveTimerIds.length; i++) {
      clearTimeout(passiveTimerIds[i]);
    }
    passiveTimerIds = [];
  }

  function schedulePassiveBurst() {
    clearPassiveTimers();
    const delays = [1200, 2200, 3200, 4500, 7000, 10500];
    for (let i = 0; i < delays.length; i++) {
      const tid = setTimeout(checkAndSendPassively, delays[i]);
      passiveTimerIds.push(tid);
    }
  }

  function onUrlChanged() {
    const cur = window.location.href;
    if (cur === lastHref) return;
    lastHref = cur;
    lastSentHash = "";
    routeEnteredAt = Date.now();
    seenVisibleOnRoute = !document.visibilityState || document.visibilityState === "visible";
    if (isCollectorTab) {
      runCollectorLoop();
    } else {
      schedulePassiveBurst();
    }
  }

  window.addEventListener("popstate", onUrlChanged);
  window.addEventListener("yt-navigate-finish", onUrlChanged);
  setInterval(onUrlChanged, 500);

  function evaluateSwReply(resp, fromHeartbeat = false) {
    try {
      void (chrome && chrome.runtime && chrome.runtime.lastError);
    } catch (_e) {}
    if (!resp || typeof resp !== "object") {
      swOutdated = true;
      if (!detectedSwVersion) detectedSwVersion = "1.0.0";
      return false;
    }
    const ver =
      typeof resp.collectorVersion === "string" && resp.collectorVersion.trim()
        ? resp.collectorVersion.trim()
        : null;
    if (!ver) {
      if (!fromHeartbeat || !detectedSwVersion) {
        swOutdated = true;
        if (!detectedSwVersion) detectedSwVersion = "1.0.0";
      }
      return false;
    }
    detectedSwVersion = ver;
    swOutdated = compareSemver(ver, COLLECTOR_VERSION) < 0;
    return !swOutdated;
  }

  function sendStudioHeartbeatPing() {
    try {
      chrome.runtime.sendMessage({ type: "STUDIO_HEARTBEAT_PING" }, (resp) => {
        evaluateSwReply(resp, true);
      });
    } catch (_e) {}
  }

  try {
    chrome.runtime.sendMessage({ type: "GET_TAB_ROLE" }, (role) => {
      evaluateSwReply(role, false);
      if (role && role.isCollectorTab) {
        isCollectorTab = true;
        routeEnteredAt = Date.now();
        runCollectorLoop();
      } else {
        sendStudioHeartbeatPing();
        setInterval(sendStudioHeartbeatPing, 5000);
        schedulePassiveBurst();
        setInterval(checkAndSendPassively, 10000);
      }
    });
  } catch (_e) {
    swOutdated = true;
    detectedSwVersion = detectedSwVersion || "1.0.0";
    schedulePassiveBurst();
    setInterval(checkAndSendPassively, 12000);
  }
})();
"###;
    fs::write(ext_dir.join("content.js"), content_js)
        .map_err(|e| format!("Erro ao gravar content.js: {e}"))?;

    let popup_html = format!(
        r#"<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8" />
  <style>
    body {{
      width: 330px;
      margin: 0;
      padding: 14px;
      background: #0b0f13;
      color: #f8fafc;
      font-family: "Segoe UI", system-ui, sans-serif;
      font-size: 12px;
    }}
    .hdr {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      border-bottom: 2px solid {color};
      padding-bottom: 8px;
      margin-bottom: 10px;
    }}
    .title {{ font-weight: 900; font-size: 13px; }}
    .badge {{
      background: rgba(82,242,29,0.15);
      border: 1px solid #52f21d;
      color: #86efac;
      padding: 2px 7px;
      border-radius: 99px;
      font-size: 10px;
      font-weight: 800;
    }}
    .box {{
      background: #141c24;
      border: 1px solid rgba(255,255,255,0.08);
      border-radius: 8px;
      padding: 9px 10px;
      margin-bottom: 8px;
    }}
    .lbl {{ font-size: 10px; color: #94a3b8; text-transform: uppercase; font-weight: 700; }}
    .val {{ font-size: 13px; font-weight: 800; margin-top: 2px; color: #f8fafc; }}
    .btn {{
      width: 100%;
      padding: 8px 10px;
      border-radius: 8px;
      border: 1px solid #52f21d;
      background: rgba(82,242,29,0.16);
      color: #dcfce7;
      font-weight: 800;
      font-size: 12px;
      cursor: pointer;
    }}
    .btn:disabled {{ opacity: 0.5; cursor: wait; }}
  </style>
</head>
<body>
  <div class="hdr">
    <div class="title">{name}</div>
    <span class="badge">ZERO-PEGADA v3.1</span>
  </div>
  <div id="status" class="box">
    <div class="lbl">Status da Coleta Automática (Painel + VideoForge2)</div>
    <div id="sync-msg" class="val" style="font-size:11px;color:#86efac;">Abra o YouTube Studio para iniciar varredura automática</div>
  </div>
  <div id="metrics" class="box">
    <div class="lbl">Resumo Capturado (Canal + Vídeos)</div>
    <div id="latest-video" class="val" style="font-size:12px;">Aguardando leitura do Studio...</div>
  </div>
  <button id="force-btn" class="btn" type="button">Forçar Coleta Completa Agora</button>
  <script src="popup.js"></script>
</body>
</html>"#,
        color = profile.color_hex,
        name = safe_name
    );
    fs::write(ext_dir.join("popup.html"), popup_html)
        .map_err(|e| format!("Erro ao gravar popup.html: {e}"))?;

    let popup_js = r#"function renderStatus(res) {
  if (!res) return;
  const syncEl = document.getElementById("sync-msg");
  const vidEl = document.getElementById("latest-video");
  const btn = document.getElementById("force-btn");
  if (btn) btn.disabled = Boolean(res.sweepRunning);
  if (res.sweepRunning) {
    syncEl.textContent = "🔄 Coleta segura ativa (aba visível com restauração automática)...";
  } else if (res.lastSnapshot && res.lastSnapshot.studioSweepStatus === "auth_required") {
    syncEl.textContent = "🔒 Login necessário no YouTube Studio (coleta abortada com segurança).";
  } else if (res.lastSnapshot && res.lastSnapshot.studioSweepStatus === "aborted") {
    syncEl.textContent = "⏹️ Coleta interrompida com segurança.";
  } else if (res.lastSnapshot && res.lastSnapshot.studioSweepStatus === "partial") {
    syncEl.textContent = "⚠️ Coleta parcial concluída (tente novamente para completar).";
  } else if (res.lastSyncAt) {
    syncEl.textContent = (res.lastSyncOk ? "✅ " : "⚠️ ") + (res.lastSyncMsg || res.lastSyncAt);
  }
  const snap = res.lastSnapshot;
  if (snap) {
    const parts = [];
    if (snap.impressions28d != null) parts.push(`Imp: ${snap.impressions28d}`);
    if (snap.ctr28dPercent != null) parts.push(`CTR: ${snap.ctr28dPercent}%`);
    if (snap.avgPercentageViewed28d != null) parts.push(`Ret: ${snap.avgPercentageViewed28d}%`);
    const rvPriv = Array.isArray(snap.recentVideos)
      ? snap.recentVideos.filter((v) => v && (v.impressions != null || v.ctrPercent != null || v.avgPercentageViewed != null)).length
      : 0;
    parts.push(`Vídeos privados: ${rvPriv}/${Array.isArray(snap.recentVideos) ? snap.recentVideos.length : 0}`);
    if (snap.latestVideo) {
      const lv = snap.latestVideo;
      parts.push(`Último: ${lv.title || lv.videoId}`);
    }
    vidEl.textContent = parts.join(" • ");
  }
}

chrome.runtime.sendMessage({ type: "GET_EXT_STATUS" }, renderStatus);

const forceBtn = document.getElementById("force-btn");
if (forceBtn) {
  forceBtn.addEventListener("click", () => {
    forceBtn.disabled = true;
    const syncEl = document.getElementById("sync-msg");
    if (syncEl) syncEl.textContent = "🔄 Iniciando varredura completa do Studio...";
    chrome.runtime.sendMessage({ type: "FORCE_SWEEP_NOW" }, (resp) => {
      if (syncEl) {
        syncEl.textContent = resp && resp.ok
          ? "🔄 Varredura iniciada! Aguarde ~15-30s e clique em Sincronizar no VideoForge."
          : "⚠️ " + ((resp && resp.error) || "Abra studio.youtube.com neste perfil.");
      }
      if (!resp || !resp.ok) forceBtn.disabled = false;
    });
  });
}
"#;
    fs::write(ext_dir.join("popup.js"), popup_js)
        .map_err(|e| format!("Erro ao gravar popup.js: {e}"))?;

    Ok(ext_dir)
}

/// Valida que a URL do webhook do VideoForge2 aponta estritamente para loopback (`127.0.0.1`, `localhost` ou `[::1]`),
/// bloqueando qualquer tentativa de SSRF, credenciais embutidas (`@`) ou esquema inválido.
pub fn is_loopback_webhook_url(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed.contains('\r')
        || trimmed.contains('\n')
        || trimmed.contains(' ')
    {
        return false;
    }
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else {
        return false;
    };

    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('?') || authority.contains('#') {
        return false;
    }

    let host_only = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((inside, after_close)) = after_open.split_once(']') else {
            return false;
        };
        if !after_close.is_empty() {
            let Some(port) = after_close.strip_prefix(':') else {
                return false;
            };
            if port.parse::<u16>().is_err() {
                return false;
            }
        }
        inside
    } else if let Some((h, port)) = authority.rsplit_once(':') {
        if port.parse::<u16>().is_err() {
            return false;
        }
        h
    } else {
        authority
    };

    matches!(
        host_only.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1"
    )
}

/// Extrai o `path` (sem query/fragment) de uma URL HTTP(S) para compor a string canônica do HMAC-SHA256.
pub fn extract_webhook_path(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    let without_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    let path_part = match without_scheme.find('/') {
        Some(idx) => &without_scheme[idx..],
        None => "/",
    };
    let path_no_query = path_part.split(&['?', '#'][..]).next().unwrap_or("/");
    if path_no_query.is_empty() {
        "/".to_string()
    } else {
        path_no_query.to_string()
    }
}

/// Calcula HMAC-SHA256 (RFC 2104) em hexadecimal minúsculo usando `sha2::Sha256`,
/// 100% compatível com Python `hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()`.
pub fn compute_hmac_sha256_hex(secret: &str, message: &str) -> String {
    const BLOCK_SIZE: usize = 64;
    let key_bytes = secret.as_bytes();
    let mut key_block = [0u8; BLOCK_SIZE];
    if key_bytes.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key_bytes);
        key_block[..digest.len()].copy_from_slice(&digest);
    } else {
        key_block[..key_bytes.len()].copy_from_slice(key_bytes);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message.as_bytes());
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VideoForgeWebhookPayload {
    pub schema_version: &'static str,
    pub event_type: String,
    pub event_id: String,
    pub occurred_at: String,
    pub profile: IntegrationChannelRecord,
}

#[derive(Debug, Clone)]
pub struct SignedWebhookRequest {
    pub url: String,
    pub timestamp: String,
    pub nonce: String,
    pub signature: String,
    pub body_json: String,
}

/// Constrói envelope sanitizado + cabeçalhos assinados HMAC-SHA256 para o webhook do VideoForge2.
/// String canônica: `"{ts}.{nonce}.POST.{path}.{sha256_hex(raw_body)}"`.
pub fn build_signed_webhook_request(
    secret: &str,
    raw_url: &str,
    event_type: &str,
    profile: &AccountProfileRecord,
    timestamp_secs: i64,
    nonce: &str,
) -> Result<SignedWebhookRequest, String> {
    if !is_loopback_webhook_url(raw_url) {
        return Err("URL de webhook não-loopback bloqueada (SSRF guard).".to_string());
    }
    let clean_secret = secret.trim();
    if clean_secret.is_empty() {
        return Err("Segredo HMAC ausente para assinatura do webhook.".to_string());
    }

    let payload = VideoForgeWebhookPayload {
        schema_version: "1.0",
        event_type: event_type.to_string(),
        event_id: Uuid::new_v4().to_string(),
        occurred_at: Utc::now().to_rfc3339(),
        profile: sanitize_profile_for_integration(profile),
    };
    let body_json = serde_json::to_string(&payload)
        .map_err(|e| format!("Falha ao serializar payload sanitizado do webhook: {e}"))?;
    let body_sha256 = hex::encode(Sha256::digest(body_json.as_bytes()));
    let path = extract_webhook_path(raw_url);
    let ts_str = timestamp_secs.to_string();
    let canonical = format!("{ts_str}.{nonce}.POST.{path}.{body_sha256}");
    let signature = compute_hmac_sha256_hex(clean_secret, &canonical);

    Ok(SignedWebhookRequest {
        url: raw_url.trim().to_string(),
        timestamp: ts_str,
        nonce: nonce.to_string(),
        signature,
        body_json,
    })
}

fn post_signed_webhook_once(req: &SignedWebhookRequest) -> bool {
    use std::io::Write;
    use std::process::Stdio;

    let ts_hdr = format!("X-Antidetect-Timestamp: {}", req.timestamp);
    let nonce_hdr = format!("X-Antidetect-Nonce: {}", req.nonce);
    let sig_hdr = format!("X-Antidetect-Signature: {}", req.signature);

    let mut cmd = Command::new("curl.exe");
    hide_console_window(&mut cmd);
    cmd.args([
        "-s",
        "-S",
        "--max-time",
        "3",
        "--connect-timeout",
        "2",
        "-X",
        "POST",
        "-H",
        "Content-Type: application/json",
        "-H",
        &ts_hdr,
        "-H",
        &nonce_hdr,
        "-H",
        &sig_hdr,
        "--data-binary",
        "@-",
        "-o",
        "NUL",
        "-w",
        "%{http_code}",
        &req.url,
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());

    let Ok(mut child) = cmd.spawn() else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(req.body_json.as_bytes());
    }
    let Ok(out) = child.wait_with_output() else {
        return false;
    };
    let code: u16 = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .unwrap_or(0);
    (200..300).contains(&code)
}

/// Dispara evento sanitizado e assinado (HMAC-SHA256) para o VideoForge2 em thread separada
/// (estritamente loopback, timeout <= 3s, 1 retry após 500ms, NUNCA bloqueia abertura do Chrome ou ingestão).
pub fn dispatch_videoforge_profile_event_async(
    settings: &LauncherSettings,
    event_type: &str,
    profile: &AccountProfileRecord,
) {
    if !settings.videoforge_webhook_enabled {
        return;
    }
    let raw_url = settings.videoforge_webhook_url.trim().to_string();
    if !is_loopback_webhook_url(&raw_url) {
        return;
    }
    let secret = if !settings.videoforge_webhook_secret.trim().is_empty() {
        settings.videoforge_webhook_secret.trim().to_string()
    } else {
        std::env::var("ANTIDETECT_WEBHOOK_SECRET")
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    if secret.is_empty() {
        return;
    }

    let event_type_owned = event_type.to_string();
    let profile_clone = profile.clone();
    let _ = std::thread::Builder::new()
        .name("vf-webhook".to_string())
        .spawn(move || {
            for attempt in 0..2 {
                let ts = Utc::now().timestamp();
                let nonce = Uuid::new_v4().to_string();
                let Ok(req) = build_signed_webhook_request(
                    &secret,
                    &raw_url,
                    &event_type_owned,
                    &profile_clone,
                    ts,
                    &nonce,
                ) else {
                    return;
                };
                if post_signed_webhook_once(&req) {
                    return;
                }
                if attempt == 0 {
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_human_count_pt_en_handles_mil_mi_and_thousands() {
        assert_eq!(parse_human_count_pt_en("14,2 mil inscritos"), Some(14_200));
        assert_eq!(parse_human_count_pt_en("1,5 mi visualizações"), Some(1_500_000));
        assert_eq!(parse_human_count_pt_en("12.345"), Some(12_345));
        assert_eq!(parse_human_count_pt_en("842"), Some(842));
        assert_eq!(parse_human_count_pt_en("Nenhum inscrito"), Some(0));
    }

    #[test]
    fn test_parse_youtube_feed_xml_extracts_latest_video_and_stats() {
        let sample_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns:yt="http://www.youtube.com/xml/schemas/2015" xmlns:media="http://search.yahoo.com/mrss/">
  <title>Canal Mistérios</title>
  <entry>
    <yt:videoId>dQw4w9WgXcQ</yt:videoId>
    <title>O Segredo do Oceano &amp; Abismo</title>
    <published>2026-11-15T18:00:00+00:00</published>
    <media:group>
      <media:thumbnail url="https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg"/>
      <media:community>
        <media:starRating count="1420" average="5.00" min="1" max="5"/>
        <media:statistics views="28450"/>
      </media:community>
    </media:group>
  </entry>
</feed>"#;
        let (title, videos) = parse_youtube_feed_xml(sample_xml);
        assert_eq!(title.as_deref(), Some("Canal Mistérios"));
        assert_eq!(videos.len(), 1);
        assert_eq!(videos[0].video_id, "dQw4w9WgXcQ");
        assert_eq!(videos[0].title, "O Segredo do Oceano & Abismo");
        assert_eq!(videos[0].views, Some(28_450));
        assert_eq!(videos[0].likes, Some(1_420));
    }

    #[test]
    fn test_merge_analytics_snapshot_preserves_public_and_studio_private_fields() {
        let public_snap = ChannelAnalyticsSnapshot {
            collected_at: "2026-11-16T12:00:00Z".to_string(),
            source: "public_collector".to_string(),
            channel_id: Some("UC1234567890123456789012".to_string()),
            channel_handle: Some("@canal01".to_string()),
            channel_title: Some("Canal 01".to_string()),
            subscribers: Some(12_500),
            total_views: Some(450_000),
            latest_video: Some(VideoAnalyticsRecord {
                video_id: "abc12345678".to_string(),
                title: "Meu Último Vídeo".to_string(),
                published_at: Some("2026-11-15T18:00:00Z".to_string()),
                views: Some(9_800),
                likes: Some(920),
                ..Default::default()
            }),
            ..Default::default()
        };

        let studio_snap = ChannelAnalyticsSnapshot {
            collected_at: "2026-11-16T12:05:00Z".to_string(),
            source: "studio_extension".to_string(),
            views_28d: Some(85_000),
            watch_time_hours_28d: Some(6_420.5),
            realtime_views_48h: Some(4_120),
            latest_video: Some(VideoAnalyticsRecord {
                video_id: "abc12345678".to_string(),
                title: "Meu Último Vídeo".to_string(),
                views: Some(10_150),
                ctr_percent: Some(9.6),
                avg_view_duration: Some("05:14".to_string()),
                avg_percentage_viewed: Some(58.4),
                ranking_by_views: Some("1 de 10".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };

        let merged = merge_analytics_snapshot(Some(&public_snap), studio_snap);
        assert_eq!(merged.subscribers, Some(12_500));
        assert_eq!(merged.views_28d, Some(85_000));
        assert_eq!(merged.watch_time_hours_28d, Some(6_420.5));
        let lv = merged.latest_video.unwrap();
        assert_eq!(lv.video_id, "abc12345678");
        assert_eq!(lv.views, Some(10_150));
        assert_eq!(lv.likes, Some(920)); // Preservou likes públicos!
        assert_eq!(lv.ctr_percent, Some(9.6)); // Adicionou CTR privado do Studio!
        assert_eq!(lv.avg_view_duration.as_deref(), Some("05:14"));
        assert_eq!(lv.ranking_by_views.as_deref(), Some("1 de 10"));
    }

    #[test]
    fn test_managet_metric_conversion_helpers() {
        assert_eq!(parse_duration_to_seconds("05:14"), Some(314.0));
        assert_eq!(parse_duration_to_seconds("1:02:10"), Some(3730.0));
        assert_eq!(parse_money_to_f64("R$ 1.850,42"), Some(1850.42));
        assert_eq!(parse_money_to_f64("$12.50"), Some(12.50));
        assert_eq!(
            valid_iso_timestamp(Some("2026-11-16")).as_deref(),
            Some("2026-11-16T00:00:00Z")
        );
        assert_eq!(valid_iso_timestamp(Some("há 2 dias")), None);
    }

    #[test]
    fn test_merge_analytics_snapshot_impressions_and_avg_pct_28d() {
        let first = ChannelAnalyticsSnapshot {
            collected_at: "2026-11-25T10:00:00Z".to_string(),
            source: "studio_extension".to_string(),
            subscribers: Some(500),
            impressions_28d: Some(120_000),
            ctr_28d_percent: Some(6.8),
            avg_percentage_viewed_28d: Some(48.5),
            ..Default::default()
        };
        // Snapshot parcial do Dashboard sem CTR/Impressões não sobrescreve com None nem fabrica 0
        let second = ChannelAnalyticsSnapshot {
            collected_at: "2026-11-25T11:00:00Z".to_string(),
            source: "studio_extension".to_string(),
            subscribers: Some(512),
            views_28d: Some(9_400),
            ..Default::default()
        };
        let merged = merge_analytics_snapshot(Some(&first), second);
        assert_eq!(merged.subscribers, Some(512));
        assert_eq!(merged.views_28d, Some(9_400));
        assert_eq!(merged.impressions_28d, Some(120_000));
        assert_eq!(merged.ctr_28d_percent, Some(6.8));
        assert_eq!(merged.avg_percentage_viewed_28d, Some(48.5));

        let serialized = serde_json::to_value(&merged).unwrap();
        assert_eq!(serialized["impressions28d"], 120_000);
        assert_eq!(serialized["avgPercentageViewed28d"], 48.5);
        assert!(serialized["estimatedRevenue28d"].is_null());

        let sql = generate_supabase_sql_schema(&SupabaseConfig::default());
        assert!(sql.contains("impressions_28d"));
        assert!(sql.contains("avg_percentage_viewed_28d"));
    }

    #[test]
    fn test_plan_managet_snapshot_revisions_idempotent_and_increments() {
        let mk = |vid: Option<&str>, metric: &str, val: f64, rev: i64| {
            serde_json::json!({
                "workspace_id": "ws-1",
                "channel_id": "ch-1",
                "video_id": vid,
                "metric_id": metric,
                "visibility_scope": "private_authorized",
                "source": "studio_extension",
                "source_revision": rev,
                "period_start": "2026-10-28",
                "period_end": "2026-11-25",
                "granularity": "period_total",
                "dimensions_json": {},
                "dimensions_hash": "{}",
                "availability": "available",
                "value_num": val,
                "is_estimate": false,
            })
        };

        // 1. Sem existentes -> revision 1 (e deduplica duplicata no mesmo lote)
        let first_batch = plan_managet_snapshot_revisions(
            &[],
            vec![
                mk(None, "yt.analytics.impressions", 420_000.0, 1),
                mk(None, "yt.analytics.impressions", 420_000.0, 1),
                mk(Some("vid-1"), "yt.analytics.impressions_ctr", 7.8, 1),
            ],
        );
        assert_eq!(first_batch.len(), 2);
        assert_eq!(first_batch[0]["source_revision"], 1);
        assert_eq!(first_batch[1]["source_revision"], 1);

        // 2. Repetição idêntica -> 0 inserts (idempotente, zero HTTP 409)
        let second_batch = plan_managet_snapshot_revisions(
            &first_batch,
            vec![
                mk(None, "yt.analytics.impressions", 420_000.0, 1),
                mk(Some("vid-1"), "yt.analytics.impressions_ctr", 7.8, 1),
            ],
        );
        assert!(second_batch.is_empty());

        // 3. Valor alterado -> incrementa para source_revision = max_rev + 1
        let mut existing_with_history = first_batch.clone();
        existing_with_history.push(mk(None, "yt.analytics.impressions", 425_000.0, 2));
        let third_batch = plan_managet_snapshot_revisions(
            &existing_with_history,
            vec![
                mk(None, "yt.analytics.impressions", 430_000.0, 1),
                mk(Some("vid-1"), "yt.analytics.impressions_ctr", 7.8, 1), // igual -> skip
            ],
        );
        assert_eq!(third_batch.len(), 1);
        assert_eq!(third_batch[0]["metric_id"], "yt.analytics.impressions");
        assert_eq!(third_batch[0]["source_revision"], 3);
        assert_eq!(third_batch[0]["value_num"], 430_000.0);
    }

    #[test]
    fn test_managet_monetary_visibility_scope() {
        // Verifica no próprio código-fonte/definições que receita/RPM jamais usam private_authorized
        let src = include_str!("analytics.rs");
        assert!(src.contains("\"yt.analytics.estimated_revenue\",\n            \"Receita estimada (USD)\",\n            \"private_monetary\""));
        assert!(src.contains("\"yt.analytics.rpm\",\n            \"RPM por mil views (USD)\",\n            \"private_monetary\""));
        assert!(src.contains("\"yt.analytics.estimated_revenue\", \"private_monetary\""));
        assert!(src.contains("\"yt.analytics.rpm\", \"private_monetary\""));
        assert!(!src.contains("\"yt.analytics.estimated_revenue\", \"private_authorized\""));
        assert!(!src.contains("\"yt.analytics.rpm\", \"private_authorized\""));
    }

    #[test]
    fn test_match_managet_channel_priority() {
        let rows = vec![
            serde_json::json!({
                "id": "uuid-by-name",
                "external_channel_id": null,
                "handle": null,
                "display_name": "Canal Mistérios"
            }),
            serde_json::json!({
                "id": "uuid-by-handle",
                "external_channel_id": null,
                "handle": "@MISTERIOS",
                "display_name": "Outro Nome"
            }),
            serde_json::json!({
                "id": "uuid-by-uc",
                "external_channel_id": "UC1234567890123456789012",
                "handle": "@outro",
                "display_name": "Outro 2"
            }),
            serde_json::json!({
                "id": "uuid-exact",
                "external_channel_id": "UC9999999999999999999999",
                "handle": "@exact",
                "display_name": "Exact"
            }),
        ];

        // 1. profile_uuid vence tudo
        assert_eq!(
            match_managet_channel_row(
                &rows,
                "uuid-exact",
                Some("UC1234567890123456789012"),
                Some("@misterios"),
                "Canal Mistérios",
                None
            )
            .as_deref(),
            Some("uuid-exact")
        );
        // 2. external_channel_id vence handle e display_name
        assert_eq!(
            match_managet_channel_row(
                &rows,
                "uuid-missing",
                Some("UC1234567890123456789012"),
                Some("@misterios"),
                "Canal Mistérios",
                None
            )
            .as_deref(),
            Some("uuid-by-uc")
        );
        // 3. handle normalizado vence display_name
        assert_eq!(
            match_managet_channel_row(
                &rows,
                "uuid-missing",
                None,
                Some("misterios"),
                "Canal Mistérios",
                None
            )
            .as_deref(),
            Some("uuid-by-handle")
        );
        // 4. display_name case-insensitive (profile ou snap.channel_title)
        assert_eq!(
            match_managet_channel_row(
                &rows,
                "uuid-missing",
                None,
                None,
                "Nome Local",
                Some("canal mistérios")
            )
            .as_deref(),
            Some("uuid-by-name")
        );
    }

    #[test]
    fn test_hmac_sha256_vector_matches_rfc2104() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = compute_hmac_sha256_hex("Jefe", "what do ya want for nothing?");
        assert_eq!(
            mac,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Chave maior que 64 bytes (testa hashing prévio da chave conforme RFC 2104)
        let long_key = "k".repeat(131);
        let mac_long = compute_hmac_sha256_hex(&long_key, "test-message");
        assert_eq!(mac_long.len(), 64);
    }

    #[test]
    fn test_webhook_url_ssrf_loopback_only() {
        assert!(is_loopback_webhook_url(
            "http://127.0.0.1:8000/api/v1/antidetect/webhook/profile-event"
        ));
        assert!(is_loopback_webhook_url(
            "http://localhost:8000/api/v1/antidetect/webhook/profile-event"
        ));
        assert!(is_loopback_webhook_url(
            "http://[::1]:8000/api/v1/antidetect/webhook/profile-event"
        ));
        assert!(!is_loopback_webhook_url("http://169.254.169.254/latest/meta-data/"));
        assert!(!is_loopback_webhook_url("https://evil.com/webhook"));
        assert!(!is_loopback_webhook_url("http://10.0.0.1:8000/hook"));
        assert!(!is_loopback_webhook_url("http://127.0.0.1@evil.com/hook"));
        assert!(!is_loopback_webhook_url("file:///C:/Windows/win.ini"));
        assert!(!is_loopback_webhook_url("http://0.0.0.0:8000/hook"));
        assert!(!is_loopback_webhook_url(""));
    }

    #[test]
    fn test_extension_zero_pegada_invariants_and_idempotent_rewrite() {
        let tmp = std::env::temp_dir().join(format!("antidetect-ext-test-{}", Uuid::new_v4()));
        let prof = AccountProfileRecord {
            id: "test-prof-01".to_string(),
            profile_uuid: Uuid::new_v4(),
            slot_in_cohort: 0,
            display_name: "Canal Teste".to_string(),
            google_email_hint: "secret@example.com".to_string(),
            recovery_phone_hint: "5511999999999".to_string(),
            channel_handle: "@canalteste".to_string(),
            group_id: "net-a".to_string(),
            color_hex: "#2563eb".to_string(),
            phase: "ativo".to_string(),
            warmup_day: 5,
            notes: "nota privada".to_string(),
            data_dir: tmp.to_string_lossy().to_string(),
            staging_dir: tmp.join("staging").to_string_lossy().to_string(),
            window_width: 1600,
            window_height: 900,
            export_preset_label: "preset".to_string(),
            video_crf: 19,
            video_gop: 30,
            video_fps: 30,
            audio_bitrate_kbps: 128,
            last_egress_ip: Some("203.0.113.42".to_string()),
            last_egress_ipv6_prefix: Some("2001:db8::/64".to_string()),
            last_opened_at: None,
            last_posted_at: None,
            created_at: Utc::now().to_rfc3339(),
            analytics_token: "adt-secret-token-123".to_string(),
            analytics: None,
        };

        // Regravar repetidas vezes sobre a mesma pasta é idempotente (Caos)
        let ext_dir1 = write_profile_analytics_extension(&prof, &tmp).unwrap();
        let ext_dir2 = write_profile_analytics_extension(&prof, &tmp).unwrap();
        assert_eq!(ext_dir1, ext_dir2);

        let manifest = fs::read_to_string(ext_dir2.join("manifest.json")).unwrap();
        assert!(!manifest.contains("web_accessible_resources"));
        assert!(manifest.contains("\"world\": \"ISOLATED\""));
        assert!(manifest.contains("http://127.0.0.1/*"));

        let content_js = fs::read_to_string(ext_dir2.join("content.js")).unwrap();
        // Zero mutação DOM, zero cliques sintéticos, zero rede externa na aba do YouTube
        assert!(!content_js.contains("innerHTML"));
        assert!(!content_js.contains("appendChild"));
        assert!(!content_js.contains(".click("));
        assert!(!content_js.contains("dispatchEvent"));
        assert!(!content_js.contains("fetch("));
        assert!(!content_js.contains("XMLHttpRequest"));
        // Captura de CTR, impressões, retenção e hashPayload completo
        assert!(content_js.contains("ctr28dPercent"));
        assert!(content_js.contains("impressions28d"));
        assert!(content_js.contains("avgPercentageViewed28d"));
        assert!(content_js.contains("avgViewDuration28d"));
        assert!(content_js.contains("imp28: snap.impressions28d"));
        assert!(content_js.contains("ctr28: snap.ctr28dPercent"));
        assert!(content_js.contains("avgPct28: snap.avgPercentageViewed28d"));
        assert!(content_js.contains("ytcp-metric-card"));
        assert!(content_js.contains("yta-key-metric-block"));
        assert!(content_js.contains("extractLinesExcluding"));

        // Segredo de webhook e PII nunca vão parar nos arquivos da extensão
        let bg_js = fs::read_to_string(ext_dir2.join("background.js")).unwrap();
        assert!(!bg_js.contains("secret@example.com"));
        assert!(!bg_js.contains("203.0.113.42"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_revision_planner_batch_stress() {
        let mut existing = Vec::with_capacity(500);
        let mut candidates = Vec::with_capacity(1_000);
        for i in 0..500usize {
            existing.push(serde_json::json!({
                "video_id": format!("vid-{i}"),
                "metric_id": "yt.analytics.views",
                "period_start": "2026-10-28",
                "period_end": "2026-11-25",
                "granularity": "period_total",
                "dimensions_hash": "{}",
                "source_revision": 1,
                "availability": "available",
                "value_num": (i as f64) * 10.0,
            }));
        }
        for i in 0..1_000usize {
            let val = if i < 250 {
                (i as f64) * 10.0 // idêntico -> skip
            } else if i < 500 {
                (i as f64) * 10.0 + 1.0 // alterado -> rev 2
            } else {
                (i as f64) * 10.0 // novo -> rev 1
            };
            candidates.push(serde_json::json!({
                "video_id": format!("vid-{i}"),
                "metric_id": "yt.analytics.views",
                "period_start": "2026-10-28",
                "period_end": "2026-11-25",
                "granularity": "period_total",
                "dimensions_hash": "{}",
                "source_revision": 1,
                "availability": "available",
                "value_num": val,
            }));
        }

        let start = std::time::Instant::now();
        let planned = plan_managet_snapshot_revisions(&existing, candidates);
        let elapsed = start.elapsed();

        assert_eq!(planned.len(), 750);
        assert_eq!(planned[0]["source_revision"], 2);
        assert_eq!(planned[250]["source_revision"], 1);
        assert!(
            elapsed.as_millis() < 500,
            "Planejamento de 1.000 métricas excedeu limite: {:?}",
            elapsed
        );
    }

    #[test]
    fn test_webhook_missing_secret_fails_safe_and_signed_payload_redacts_secrets() {
        let prof = AccountProfileRecord {
            id: "prof-sec-01".to_string(),
            profile_uuid: Uuid::new_v4(),
            slot_in_cohort: 0,
            display_name: "Canal Seguro".to_string(),
            google_email_hint: "private-mail@example.com".to_string(),
            recovery_phone_hint: "+5511988887777".to_string(),
            channel_handle: "@canalseguro".to_string(),
            group_id: "net-a".to_string(),
            color_hex: "#2563eb".to_string(),
            phase: "ativo".to_string(),
            warmup_day: 3,
            notes: "segredo-nas-notas".to_string(),
            data_dir: "D:\\secret\\data".to_string(),
            staging_dir: "D:\\secret\\staging".to_string(),
            window_width: 1600,
            window_height: 900,
            export_preset_label: "preset".to_string(),
            video_crf: 19,
            video_gop: 30,
            video_fps: 30,
            audio_bitrate_kbps: 128,
            last_egress_ip: Some("198.51.100.99".to_string()),
            last_egress_ipv6_prefix: Some("2001:db8:abcd::/64".to_string()),
            last_opened_at: Some("2026-11-25T18:00:00Z".to_string()),
            last_posted_at: None,
            created_at: "2026-11-20T10:00:00Z".to_string(),
            analytics_token: "adt-super-secret-token".to_string(),
            analytics: Some(ChannelAnalyticsSnapshot {
                collected_at: "2026-11-25T18:01:00Z".to_string(),
                source: "studio_extension".to_string(),
                subscribers: Some(900),
                impressions_28d: Some(50_000),
                ctr_28d_percent: Some(7.5),
                avg_percentage_viewed_28d: Some(51.2),
                last_supabase_sync_at: Some("2026-11-25T18:01:05Z".to_string()),
                last_supabase_sync_status: Some("erro: https://leak.supabase.co sb_secret_xyz".to_string()),
                ..Default::default()
            }),
        };

        // Sem segredo -> recusa assinar (fail-safe)
        let err = build_signed_webhook_request(
            "",
            "http://127.0.0.1:8000/api/v1/antidetect/webhook/profile-event",
            "profile_opened",
            &prof,
            1_700_000_000,
            "nonce-123",
        );
        assert!(err.is_err());

        // Com segredo -> assina com HMAC-SHA256 canônico e redige todos os segredos/PII
        let signed = build_signed_webhook_request(
            "shared-hmac-secret",
            "http://127.0.0.1:8000/api/v1/antidetect/webhook/profile-event",
            "profile_opened",
            &prof,
            1_700_000_000,
            "11111111-2222-4333-8444-555555555555",
        )
        .unwrap();

        let body_sha = hex::encode(Sha256::digest(signed.body_json.as_bytes()));
        let expected_canonical = format!(
            "1700000000.11111111-2222-4333-8444-555555555555.POST./api/v1/antidetect/webhook/profile-event.{body_sha}"
        );
        assert_eq!(
            signed.signature,
            compute_hmac_sha256_hex("shared-hmac-secret", &expected_canonical)
        );

        for forbidden in [
            "private-mail@example.com",
            "+5511988887777",
            "segredo-nas-notas",
            "D:\\\\secret\\\\data",
            "D:\\\\secret\\\\staging",
            "198.51.100.99",
            "2001:db8:abcd::/64",
            "adt-super-secret-token",
            "sb_secret_xyz",
            "googleEmailHint",
            "recoveryPhoneHint",
            "analyticsToken",
            "lastEgressIp",
            "lastEgressIpv6Prefix",
            "dataDir",
            "stagingDir",
            "lastSupabaseSyncStatus",
            "lastSupabaseSyncAt",
        ] {
            assert!(
                !signed.body_json.contains(forbidden),
                "Webhook payload vazou dado proibido: {forbidden}"
            );
        }
    }

    #[test]
    fn test_extension_v2_auto_sweep_and_zero_pegada_sast() {
        let tmp = std::env::temp_dir().join(format!("antidetect-ext-v2-{}", Uuid::new_v4()));
        let prof = AccountProfileRecord {
            id: "test-v2-01".to_string(),
            profile_uuid: Uuid::new_v4(),
            slot_in_cohort: 0,
            display_name: "Canal Auto Sweep".to_string(),
            google_email_hint: "hidden@example.com".to_string(),
            recovery_phone_hint: "5511900001111".to_string(),
            channel_handle: "@autosweep".to_string(),
            group_id: "net-a".to_string(),
            color_hex: "#22c55e".to_string(),
            phase: "novo".to_string(),
            warmup_day: 1,
            notes: "".to_string(),
            data_dir: tmp.to_string_lossy().to_string(),
            staging_dir: tmp.join("staging").to_string_lossy().to_string(),
            window_width: 1600,
            window_height: 900,
            export_preset_label: "preset".to_string(),
            video_crf: 19,
            video_gop: 30,
            video_fps: 30,
            audio_bitrate_kbps: 128,
            last_egress_ip: None,
            last_egress_ipv6_prefix: None,
            last_opened_at: None,
            last_posted_at: None,
            created_at: Utc::now().to_rfc3339(),
            analytics_token: "adt-v2-tok".to_string(),
            analytics: None,
        };

        let ext_dir = write_profile_analytics_extension(&prof, &tmp).unwrap();
        let manifest = fs::read_to_string(ext_dir.join("manifest.json")).unwrap();
        let manifest_val: serde_json::Value = serde_json::from_str(&manifest).unwrap();
        assert_eq!(manifest_val["version"], "3.1.0");
        assert_eq!(manifest_val["content_scripts"][0]["world"], "ISOLATED");
        let perms = manifest_val["permissions"].as_array().unwrap();
        assert!(perms.iter().any(|v| v == "tabs"));
        assert!(perms.iter().any(|v| v == "storage"));
        assert!(perms.iter().any(|v| v == "alarms"));
        assert!(!manifest.contains("web_accessible_resources"));
        assert!(!manifest.contains("debugger"));
        assert!(!manifest.contains("MAIN"));

        let bg_js = fs::read_to_string(ext_dir.join("background.js")).unwrap();
        assert!(bg_js.contains("const COLLECTOR_VERSION = \"3.1.0\""));
        assert!(bg_js.contains("compareSemver"));
        assert!(bg_js.contains("maybeAutoReloadExtension"));
        assert!(bg_js.contains("lastAutoReloadAt"));
        assert!(bg_js.contains("X-Antidetect-Collector-Version"));
        assert!(bg_js.contains("analytics/hub_overview/explore"));
        assert!(bg_js.contains("metrics_computation_type=DELTA"));
        assert!(bg_js.contains("t_metrics=EXTERNAL_VIEWS"));
        assert!(bg_js.contains("t_metrics=EXTERNAL_WATCH_TIME"));
        assert!(bg_js.contains("t_metrics=SUBSCRIBERS_NET_CHANGE"));
        assert!(bg_js.contains("t_metrics=VIDEO_THUMBNAIL_IMPRESSIONS"));
        assert!(bg_js.contains("extensionSwStatus"));
        assert!(bg_js.contains("collectMode"));
        assert!(bg_js.contains("expectedExtensionVersion"));
        assert!(bg_js.contains("tab-overview/period-default"));
        assert!(bg_js.contains("tab-reach_viewers/period-default"));
        assert!(bg_js.contains("tab-content/period-default"));
        assert!(bg_js.contains("tab-interest_viewers/period-default"));
        assert!(bg_js.contains("buildExploreVideosUrl"));
        assert!(bg_js.contains("VIDEO_THUMBNAIL_IMPRESSIONS_VTR"));
        assert!(bg_js.contains("FORCE_SWEEP_NOW"));
        assert!(bg_js.contains("hasPrivateRecentVideos"));
        assert!(bg_js.contains("mergeLocalRecentVideos"));
        assert!(bg_js.contains("isSensitiveStudioOrAuthUrl"));
        assert!(bg_js.contains("isAllowedStudioCollectorUrl"));
        assert!(bg_js.contains("accounts.google.com"));
        assert!(bg_js.contains("chrome.tabs.remove"));
        assert!(bg_js.contains("active: true"));
        assert!(bg_js.contains("previousActiveTabId"));
        assert!(bg_js.contains("humanDelayMs"));
        assert!(bg_js.contains("collect-command"));
        assert!(bg_js.contains("X-Antidetect-Analytics-Token"));
        assert!(!bg_js.contains("active: false"));
        assert!(!bg_js.contains("chrome.debugger"));
        assert!(!bg_js.contains("playwright"));
        assert!(!bg_js.contains("puppeteer"));
        assert!(!bg_js.contains("selenium"));
        assert!(!bg_js.contains(".click("));
        assert!(!bg_js.contains("dispatchEvent("));

        let content_js = fs::read_to_string(ext_dir.join("content.js")).unwrap();
        assert!(content_js.contains("const COLLECTOR_VERSION = \"3.1.0\""));
        assert!(content_js.contains("normalizeMetricText"));
        assert!(content_js.contains("stripComparisonSuffix"));
        assert!(content_js.contains("findValueAroundLabel"));
        assert!(content_js.contains("buildPassiveSweepDiagnostics"));
        assert!(content_js.contains("outdated_v1_fallback"));
        assert!(content_js.contains("native_tab_fallback"));
        assert!(content_js.contains("row-type='total'"));
        assert!(content_js.contains("aria-colindex"));
        assert!(content_js.contains("schedulePassiveBurst"));
        assert!(content_js.contains("STUDIO_HEARTBEAT_PING"));
        assert!(content_js.contains("deepQuerySelectorAll"));
        assert!(content_js.contains("dedupeTopLevelNodes"));
        assert!(content_js.contains("resolveColKind"));
        assert!(content_js.contains("tableTotalRow"));
        assert!(content_js.contains("shadowRoot"));
        assert!(content_js.contains("isDefault28dPeriod"));
        assert!(content_js.contains("isDeltaOrComparisonText"));
        assert!(content_js.contains("extractFromSingleBlock"));
        assert!(content_js.contains("yta-reach-funnel-card"));
        assert!(content_js.contains("yta-overview-card"));
        assert!(content_js.contains("yta-table-card"));
        assert!(content_js.contains("classifyTableCol"));
        assert!(content_js.contains("readRealtime48h"));
        assert!(content_js.contains("SWEEP_ROUTE_DONE"));
        let popup_html = fs::read_to_string(ext_dir.join("popup.html")).unwrap();
        assert!(popup_html.contains("ZERO-PEGADA v3.1"));
        for forbidden_dom_or_net in [
            "chrome.debugger",
            "innerHTML",
            "appendChild",
            "setAttribute(",
            ".click(",
            "dispatchEvent(",
            "fetch(",
            "XMLHttpRequest",
            "WebSocket",
        ] {
            assert!(
                !content_js.contains(forbidden_dom_or_net),
                "content.js violou Zero-Pegada contendo '{forbidden_dom_or_net}'"
            );
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_merge_analytics_snapshot_sanitizes_corrupted_realtime_48h_and_preserves_sweep_state() {
        let corrupted_old = ChannelAnalyticsSnapshot {
            collected_at: "2026-11-26T13:18:51Z".to_string(),
            source: "studio_extension".to_string(),
            channel_id: Some("UCf6Ox9rzQbIkDeE94to9AEQ".to_string()),
            subscribers: Some(143),
            views_28d: Some(7600),
            watch_time_hours_28d: Some(111.9),
            realtime_views_48h: Some(2_800_000),
            ..Default::default()
        };
        let clean_v2 = ChannelAnalyticsSnapshot {
            collected_at: "2026-11-26T13:25:00Z".to_string(),
            source: "studio_extension".to_string(),
            collector_version: Some("2.0.0".to_string()),
            channel_id: Some("UCf6Ox9rzQbIkDeE94to9AEQ".to_string()),
            views_28d: Some(912),
            watch_time_hours_28d: Some(31.9),
            impressions_28d: Some(14_500),
            ctr_28d_percent: Some(5.4),
            avg_percentage_viewed_28d: Some(38.2),
            studio_sweep_status: Some("completed".to_string()),
            studio_sweep_completed_at: Some("2026-11-26T13:25:00Z".to_string()),
            studio_auth_required: Some(false),
            ..Default::default()
        };

        let merged = merge_analytics_snapshot(Some(&corrupted_old), clean_v2);
        assert_eq!(merged.realtime_views_48h, None);
        assert_eq!(merged.views_28d, Some(912));
        assert_eq!(merged.watch_time_hours_28d, Some(31.9));
        assert_eq!(merged.impressions_28d, Some(14_500));
        assert_eq!(merged.ctr_28d_percent, Some(5.4));
        assert_eq!(merged.avg_percentage_viewed_28d, Some(38.2));
        assert_eq!(merged.studio_sweep_status.as_deref(), Some("completed"));
        assert_eq!(merged.studio_auth_required, Some(false));
        assert_eq!(merged.collector_version.as_deref(), Some("2.0.0"));
    }

    #[test]
    fn test_merge_analytics_snapshot_stress_1000_iterations() {
        let mut acc = ChannelAnalyticsSnapshot {
            collected_at: "2026-11-26T10:00:00Z".to_string(),
            source: "studio_extension".to_string(),
            subscribers: Some(500),
            views_28d: Some(1200),
            ..Default::default()
        };
        let start = std::time::Instant::now();
        for i in 0..1_000u64 {
            let inc = ChannelAnalyticsSnapshot {
                collected_at: format!("2026-11-26T10:00:{:02}Z", i % 60),
                source: "studio_extension".to_string(),
                impressions_28d: if i % 2 == 0 { Some(10_000 + i) } else { None },
                ctr_28d_percent: if i % 3 == 0 { Some(6.2) } else { None },
                realtime_views_48h: Some(45 + (i % 10)),
                collector_version: Some("2.0.0".to_string()),
                ..Default::default()
            };
            acc = merge_analytics_snapshot(Some(&acc), inc);
        }
        let elapsed = start.elapsed();
        assert_eq!(acc.subscribers, Some(500));
        assert!(acc.impressions_28d.is_some());
        assert_eq!(acc.ctr_28d_percent, Some(6.2));
        assert!(elapsed.as_millis() < 200, "Merge stress demorou {:?}", elapsed);
    }

    #[test]
    fn test_sub02_merge_studio_then_public_preserves_authority_and_fuzzy_matches_truncated_video() {
        let studio_snap = ChannelAnalyticsSnapshot {
            collected_at: "2026-11-26T14:00:00Z".to_string(),
            source: "studio_extension".to_string(),
            collector_version: Some("2.0.0".to_string()),
            channel_id: Some("UCf6Ox9rzQbIkDeE94to9AEQ".to_string()),
            channel_title: Some("Canal - O Outro lado".to_string()),
            subscribers: Some(143),
            views_28d: Some(912),
            watch_time_hours_28d: Some(31.9),
            impressions_28d: Some(14_500),
            ctr_28d_percent: Some(5.4),
            avg_view_duration_28d: Some("3:21".to_string()),
            avg_percentage_viewed_28d: Some(38.2),
            studio_sweep_status: Some("completed".to_string()),
            studio_sweep_completed_at: Some("2026-11-26T14:00:00Z".to_string()),
            studio_auth_required: Some(false),
            latest_video: Some(VideoAnalyticsRecord {
                video_id: "studio-legacy-0".to_string(),
                title: "TROUXERAM UM GIGANTE CHINÊS DE 156 METR...".to_string(),
                impressions: Some(999),
                ctr_percent: Some(4.1),
                avg_view_duration: Some("02:55".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };

        let public_snap = ChannelAnalyticsSnapshot {
            collected_at: "2026-11-26T14:00:05Z".to_string(),
            source: "public_collector".to_string(),
            channel_id: Some("UCf6Ox9rzQbIkDeE94to9AEQ".to_string()),
            channel_handle: Some("@ooutrolado".to_string()),
            channel_title: Some("O Outro Lado".to_string()),
            subscribers: Some(140),
            total_views: Some(25_400),
            total_videos: Some(18),
            latest_video: Some(VideoAnalyticsRecord {
                video_id: "dQw4w9WgXcQ".to_string(),
                title: "TROUXERAM UM GIGANTE CHINÊS DE 156 METROS DE ALTURA".to_string(),
                published_at: Some("2026-11-20T18:00:00+00:00".to_string()),
                views: Some(750),
                likes: Some(64),
                duration_seconds: Some(492),
                ..Default::default()
            }),
            recent_videos: vec![VideoAnalyticsRecord {
                video_id: "dQw4w9WgXcQ".to_string(),
                title: "TROUXERAM UM GIGANTE CHINÊS DE 156 METROS DE ALTURA".to_string(),
                published_at: Some("2026-11-20T18:00:00+00:00".to_string()),
                views: Some(750),
                ..Default::default()
            }],
            ..Default::default()
        };

        let merged = merge_analytics_snapshot(Some(&studio_snap), public_snap);
        assert_eq!(merged.source, "studio_extension");
        assert_eq!(merged.subscribers, Some(143));
        assert_eq!(merged.channel_handle.as_deref(), Some("@ooutrolado"));
        assert_eq!(merged.total_views, Some(25_400));
        assert_eq!(merged.total_videos, Some(18));
        assert_eq!(merged.impressions_28d, Some(14_500));
        assert_eq!(merged.ctr_28d_percent, Some(5.4));
        assert_eq!(merged.studio_sweep_status.as_deref(), Some("completed"));
        assert_eq!(merged.studio_auth_required, Some(false));
        assert_eq!(merged.collector_version.as_deref(), Some("2.0.0"));
        assert_eq!(merged.recent_videos.len(), 1);

        let lv = merged.latest_video.as_ref().unwrap();
        assert_eq!(lv.video_id, "dQw4w9WgXcQ");
        assert_eq!(lv.title, "TROUXERAM UM GIGANTE CHINÊS DE 156 METROS DE ALTURA");
        assert_eq!(lv.impressions, Some(999));
        assert_eq!(lv.ctr_percent, Some(4.1));
        assert_eq!(lv.likes, Some(64));
        assert_eq!(lv.duration_seconds, Some(492));
        assert_eq!(
            lv.published_at.as_deref(),
            Some("2026-11-20T18:00:00+00:00")
        );

        let sanitized = sanitize_analytics_for_integration(&merged);
        let val = serde_json::to_value(&sanitized).unwrap();
        assert_eq!(val["studioSweepStatus"], "completed");
        assert_eq!(val["studioAuthRequired"], false);
        assert_eq!(val["collectorVersion"], "2.0.0");
        assert_eq!(val.as_object().unwrap().len(), 33);
    }

    #[test]
    fn test_sanitize_stored_analytics_and_catalog_load_cleans_corrupt_realtime_48h() {
        let mut corrupt = ChannelAnalyticsSnapshot {
            collected_at: "2026-11-26T14:16:53Z".to_string(),
            source: "studio_extension".to_string(),
            subscribers: Some(143),
            views_28d: Some(7_700),
            realtime_views_48h: Some(2_800_000),
            latest_video: Some(VideoAnalyticsRecord {
                video_id: "Y0-DqHSY2Ng".to_string(),
                title: "Video Teste".to_string(),
                realtime_views_48h: Some(2_800_000),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(sanitize_stored_analytics_snapshot(&mut corrupt));
        assert_eq!(corrupt.realtime_views_48h, None);
        assert_eq!(corrupt.latest_video.as_ref().unwrap().realtime_views_48h, None);
        assert_eq!(corrupt.subscribers, Some(143));
        assert_eq!(corrupt.views_28d, Some(7_700));
        assert!(!sanitize_stored_analytics_snapshot(&mut corrupt));

        // sanitize_analytics_for_integration também protege mesmo sem ter saneado antes
        let raw_corrupt = ChannelAnalyticsSnapshot {
            collected_at: "2026-11-26T14:16:53Z".to_string(),
            source: "studio_extension".to_string(),
            subscribers: Some(143),
            views_28d: Some(7_700),
            realtime_views_48h: Some(2_800_000),
            ..Default::default()
        };
        let integration_safe = sanitize_analytics_for_integration(&raw_corrupt);
        assert_eq!(integration_safe.realtime_views_48h, None);

        // ProfileCatalogStore::load_or_init limpa no boot e preserva videoforgeWebhookSecret
        let tmp = std::env::temp_dir().join(format!("antidetect-sanitize-boot-{}", Uuid::new_v4()));
        let cat_dir = tmp.join("catalog");
        fs::create_dir_all(&cat_dir).unwrap();
        let prof_uuid = Uuid::new_v4();
        let catalog_json = serde_json::json!({
            "settings": {
                "browserExecutable": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
                "ffmpegExecutable": "ffmpeg",
                "dataRoot": tmp.to_string_lossy(),
                "blockCrossGroupSameIp": true,
                "videoforgeWebhookEnabled": true,
                "videoforgeWebhookUrl": "http://127.0.0.1:8000/api/v1/antidetect/webhook/profile-event",
                "videoforgeWebhookSecret": "keep-this-hmac-secret-safe"
            },
            "groupLastIp": {},
            "groupProxies": {},
            "profiles": [{
                "id": "canal-teste-saneado",
                "profileUuid": prof_uuid,
                "slotInCohort": 0,
                "displayName": "Canal Teste",
                "googleEmailHint": "",
                "recoveryPhoneHint": "",
                "channelHandle": "@teste",
                "groupId": "net-a",
                "colorHex": "#52f21d",
                "phase": "novo",
                "warmupDay": 1,
                "notes": "",
                "dataDir": tmp.join("profiles").join("canal-teste-saneado").to_string_lossy(),
                "stagingDir": tmp.join("staging").join("canal-teste-saneado").to_string_lossy(),
                "windowWidth": 1600,
                "windowHeight": 900,
                "exportPresetLabel": "preset",
                "videoCrf": 19,
                "videoGop": 30,
                "videoFps": 30,
                "audioBitrateKbps": 128,
                "createdAt": "2026-11-20T10:00:00Z",
                "analyticsToken": "tok-boot-01",
                "analytics": {
                    "collectedAt": "2026-11-26T14:16:53Z",
                    "source": "studio_extension",
                    "subscribers": 143,
                    "views28d": 7700,
                    "realtimeViews48h": 2800000
                }
            }]
        });
        fs::write(
            cat_dir.join("profiles.json"),
            serde_json::to_string_pretty(&catalog_json).unwrap(),
        )
        .unwrap();

        let loaded = crate::store::ProfileCatalogStore::load_or_init(&tmp).unwrap();
        assert_eq!(
            loaded.state().settings.videoforge_webhook_secret,
            "keep-this-hmac-secret-safe"
        );
        let prof = loaded.get_profile("canal-teste-saneado").unwrap();
        let a = prof.analytics.as_ref().unwrap();
        assert_eq!(a.realtime_views_48h, None);
        assert_eq!(a.subscribers, Some(143));
        assert_eq!(a.views_28d, Some(7_700));

        // Confirma que persistiu no profiles.json do temp_dir
        let persisted_raw = fs::read_to_string(cat_dir.join("profiles.json")).unwrap();
        let persisted_val: serde_json::Value = serde_json::from_str(&persisted_raw).unwrap();
        assert!(persisted_val["profiles"][0]["analytics"]["realtimeViews48h"].is_null());
        assert_eq!(
            persisted_val["settings"]["videoforgeWebhookSecret"],
            "keep-this-hmac-secret-safe"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_merge_analytics_snapshot_merges_recent_videos_complementary_fields() {
        let studio_table_snap = ChannelAnalyticsSnapshot {
            collected_at: "2026-11-26T15:00:00Z".to_string(),
            source: "studio_extension".to_string(),
            collector_version: Some("2.1.0".to_string()),
            recent_videos: vec![VideoAnalyticsRecord {
                video_id: "Y0-DqHSY2Ng".to_string(),
                title: "Video Privado 1".to_string(),
                impressions: Some(2_300),
                ctr_percent: Some(6.8),
                avg_view_duration: Some("06:02".to_string()),
                avg_percentage_viewed: Some(46.0),
                watch_time_hours: Some(12.3),
                ..Default::default()
            }],
            ..Default::default()
        };

        let public_snap = ChannelAnalyticsSnapshot {
            collected_at: "2026-11-26T15:00:05Z".to_string(),
            source: "public_collector".to_string(),
            recent_videos: vec![VideoAnalyticsRecord {
                video_id: "Y0-DqHSY2Ng".to_string(),
                title: "Video Privado 1".to_string(),
                published_at: Some("2026-11-18T12:00:00Z".to_string()),
                views: Some(320),
                likes: Some(41),
                ..Default::default()
            }],
            ..Default::default()
        };

        let merged = merge_analytics_snapshot(Some(&studio_table_snap), public_snap);
        assert_eq!(merged.recent_videos.len(), 1);
        let v = &merged.recent_videos[0];
        assert_eq!(v.video_id, "Y0-DqHSY2Ng");
        assert_eq!(v.impressions, Some(2_300));
        assert_eq!(v.ctr_percent, Some(6.8));
        assert_eq!(v.avg_percentage_viewed, Some(46.0));
        assert_eq!(v.published_at.as_deref(), Some("2026-11-18T12:00:00Z"));
        assert_eq!(v.views, Some(320));
        assert_eq!(v.likes, Some(41));
    }

    #[test]
    fn test_sanitize_stored_analytics_stress_1000_profiles() {
        let mut snaps: Vec<ChannelAnalyticsSnapshot> = (0..1_000)
            .map(|i| ChannelAnalyticsSnapshot {
                collected_at: "2026-11-26T15:00:00Z".to_string(),
                source: "studio_extension".to_string(),
                subscribers: Some(150),
                views_28d: Some(7_000),
                realtime_views_48h: if i % 2 == 0 { Some(2_800_000) } else { Some(120) },
                ..Default::default()
            })
            .collect();
        let start = std::time::Instant::now();
        let mut cleaned = 0usize;
        for s in &mut snaps {
            if sanitize_stored_analytics_snapshot(s) {
                cleaned += 1;
            }
        }
        assert_eq!(cleaned, 500);
        assert!(start.elapsed().as_millis() < 50);
    }

    #[test]
    fn test_sub01_token_eq_and_collect_helpers() {
        assert!(constant_time_token_eq("adt-1234567890", "adt-1234567890"));
        assert!(!constant_time_token_eq("adt-1234567890", "adt-1234567891"));
        assert!(!constant_time_token_eq("adt-1234567890", "adt-12345"));
        assert!(!constant_time_token_eq("", ""));

        assert_eq!(
            sanitize_collect_reason(Some("videoforge_sync_now")),
            "videoforge_sync_now"
        );
        assert_eq!(
            sanitize_collect_reason(Some("sync\r\n<script>alert(1)</script>")),
            "syncscriptalert1script"
        );
        assert_eq!(sanitize_collect_reason(Some("   ")), "videoforge_sync_now");
        assert_eq!(sanitize_collect_reason(None), "videoforge_sync_now");

        assert!(is_valid_youtube_channel_id("UC1234567890123456789012"));
        assert!(!is_valid_youtube_channel_id("bad-id"));
        assert!(!is_valid_youtube_channel_id("UC1234567890123456789012/../../"));
    }

    #[test]
    fn test_sub02_total_views_protection_about_parser_and_boot_sanitize() {
        // 1. parse_channel_about_html PT-BR e EN-US (`aboutChannelViewModel`)
        let html_pt = r#"{"aboutChannelViewModel":{"viewCountText":"49.800 visualizações","videoCountText":"68 vídeos"}}"#;
        assert_eq!(parse_channel_about_html(html_pt), (Some(49_800), Some(68)));

        let html_en = r#"{"aboutChannelViewModel":{"viewCountText":"1.2M views","videoCountText":"142 videos"}}"#;
        assert_eq!(parse_channel_about_html(html_en), (Some(1_200_000), Some(142)));

        let html_missing = r#"<html><title>Sem dados</title></html>"#;
        assert_eq!(parse_channel_about_html(html_missing), (None, None));

        // 2. merge_analytics_snapshot NUNCA deixa total_views parcial (5652 < views_28d=7700 ou < 49800) sobrescrever real
        let existing_valid = ChannelAnalyticsSnapshot {
            collected_at: "2026-11-26T14:00:00Z".to_string(),
            source: "studio_extension".to_string(),
            views_28d: Some(7_700),
            total_views: Some(49_800),
            ..Default::default()
        };
        let partial_rss = ChannelAnalyticsSnapshot {
            collected_at: "2026-11-26T14:05:00Z".to_string(),
            source: "public_collector".to_string(),
            total_views: Some(5_652),
            ..Default::default()
        };
        let merged = merge_analytics_snapshot(Some(&existing_valid), partial_rss);
        assert_eq!(merged.total_views, Some(49_800));
        assert_eq!(merged.views_28d, Some(7_700));

        // 3. Mesmo sem old.total_views, incoming total_views < views_28d é anulado (None, nunca 5652 nem 0)
        let mut corrupt_partial = ChannelAnalyticsSnapshot {
            collected_at: "2026-11-26T14:53:00Z".to_string(),
            source: "studio_extension".to_string(),
            views_28d: Some(7_700),
            total_views: Some(5_652),
            ..Default::default()
        };
        assert!(sanitize_stored_analytics_snapshot(&mut corrupt_partial));
        assert_eq!(corrupt_partial.total_views, None);
        assert_eq!(corrupt_partial.views_28d, Some(7_700));

        // 4. Regressão de total_views válido por public_collector menor (ex: 12000 < 49800) preserva 49800
        let lower_public = ChannelAnalyticsSnapshot {
            collected_at: "2026-11-26T14:06:00Z".to_string(),
            source: "public_collector".to_string(),
            total_views: Some(12_000),
            ..Default::default()
        };
        let merged2 = merge_analytics_snapshot(Some(&existing_valid), lower_public);
        assert_eq!(merged2.total_views, Some(49_800));
    }

    #[test]
    fn test_sub02_sweep_diagnostics_14_fields_zero_pii_and_integration_29_fields() {
        let dirty_diag = SweepDiagnostics {
            mode: Some("visible_active_tab".to_string()),
            collector_version: Some("3.0.0".to_string()),
            steps_planned: Some(6),
            steps_completed: Some(6),
            steps_timed_out: Some(0),
            aborted_reason: Some("https://evil.com/leak?token=sb_secret_abc".to_string()),
            tab_restored: Some(true),
            duration_ms: Some(21_450),
            subtab_detected: Some("all".to_string()),
            explore_rows_28d: Some(42),
            explore_rows_lifetime: Some(60),
            videos_with_private_metrics: Some(58),
            captured_fields: vec![
                "views28d".to_string(),
                "ctr28dPercent".to_string(),
                "email@gmail.com".to_string(),
                "https://studio.youtube.com/secret".to_string(),
                "adt-secret-token".to_string(),
            ],
            missing_fields: vec!["realtimeViews48h".to_string(), "free DOM text!".to_string()],
        };
        let snap = ChannelAnalyticsSnapshot {
            collected_at: "2026-11-26T15:00:00Z".to_string(),
            source: "studio_extension".to_string(),
            collector_version: Some("3.0.0".to_string()),
            studio_sweep_status: Some("running".to_string()),
            sweep_diagnostics: Some(dirty_diag),
            ..Default::default()
        };
        let integ = sanitize_analytics_for_integration(&snap);
        let val = serde_json::to_value(&integ).unwrap();
        assert_eq!(val.as_object().unwrap().len(), 33);
        assert_eq!(val["studioSweepStatus"], "running");

        let diag_obj = val["sweepDiagnostics"].as_object().unwrap();
        assert_eq!(diag_obj.len(), 14);
        assert_eq!(diag_obj["mode"], "visible_active_tab");
        assert_eq!(diag_obj["collectorVersion"], "3.0.0");
        assert!(diag_obj["abortedReason"].is_null());
        assert_eq!(diag_obj["subtabDetected"], "all");
        assert_eq!(diag_obj["exploreRows28d"], 42);
        assert_eq!(diag_obj["exploreRowsLifetime"], 60);
        assert_eq!(diag_obj["videosWithPrivateMetrics"], 58);

        let raw_json = val.to_string();
        for forbidden in ["evil.com", "sb_secret", "email@gmail.com", "adt-secret", "free DOM"] {
            assert!(!raw_json.contains(forbidden), "sweepDiagnostics vazou {forbidden}");
        }
        assert_eq!(
            diag_obj["capturedFields"],
            serde_json::json!(["views28d", "ctr28dPercent"])
        );
        assert_eq!(
            diag_obj["missingFields"],
            serde_json::json!(["realtimeViews48h"])
        );
    }

    #[test]
    fn test_sub02_60_videos_1000_merges_stress() {
        let make_batch = |offset: usize, with_priv: bool| -> Vec<VideoAnalyticsRecord> {
            (0..60)
                .map(|i| {
                    let idx = (i + offset) % 60;
                    VideoAnalyticsRecord {
                        video_id: format!("vid{:08}", idx),
                        title: format!("Video Stress {idx}"),
                        views: Some(500 + idx as u64),
                        impressions: if with_priv { Some(10_000 + idx as u64) } else { None },
                        ctr_percent: if with_priv { Some(6.4) } else { None },
                        avg_percentage_viewed: if with_priv { Some(44.5) } else { None },
                        watch_time_hours: if with_priv { Some(18.2) } else { None },
                        published_at: if !with_priv {
                            Some("2026-11-15T12:00:00Z".to_string())
                        } else {
                            None
                        },
                        ..Default::default()
                    }
                })
                .collect()
        };

        let mut acc = ChannelAnalyticsSnapshot {
            collected_at: "2026-11-26T15:00:00Z".to_string(),
            source: "studio_extension".to_string(),
            views_28d: Some(7_700),
            total_views: Some(49_800),
            recent_videos: make_batch(0, true),
            ..Default::default()
        };

        let start = std::time::Instant::now();
        for iter in 0..1_000usize {
            let inc = ChannelAnalyticsSnapshot {
                collected_at: "2026-11-26T15:01:00Z".to_string(),
                source: if iter % 3 == 0 {
                    "public_collector".to_string()
                } else {
                    "studio_extension".to_string()
                },
                total_views: if iter % 3 == 0 { Some(5_652) } else { None },
                recent_videos: make_batch(iter % 15, iter % 3 != 0),
                ..Default::default()
            };
            acc = merge_analytics_snapshot(Some(&acc), inc);
        }
        let elapsed = start.elapsed();
        assert_eq!(acc.recent_videos.len(), 60);
        assert_eq!(acc.total_views, Some(49_800));
        assert!(acc
            .recent_videos
            .iter()
            .all(|v| v.impressions.is_some() && v.ctr_percent == Some(6.4) && v.published_at.is_some()));
        assert!(
            elapsed.as_millis() < 2_000,
            "60 vídeos x 1000 merges excedeu 2000ms (debug): {:?}",
            elapsed
        );
    }

    #[test]
    fn test_sub01_v31_secure_preferences_sw_inspector_and_url_allowlist() {
        let tmp = std::env::temp_dir().join(format!("antidetect-secprefs-{}", Uuid::new_v4()));
        let default_dir = tmp.join("Default");
        fs::create_dir_all(&default_dir).unwrap();

        // 1. Diretório sem Secure Preferences -> ("unknown", None)
        assert_eq!(
            inspect_chrome_secure_preferences_sw(&tmp),
            ("unknown".to_string(), None)
        );

        // 2. Secure Preferences real Chrome 158 com SW congelado v1.0.0 (granted_permissions.api = ["storage"])
        let sp_path = default_dir.join("Secure Preferences");
        let ext_disk = tmp.join("antidetect-analytics-ext");
        let sp_v1_obj = serde_json::json!({
            "extensions": {
                "settings": {
                    "gamdgmelkaagiankdeadccnfhogcahhn": {
                        "location": 4,
                        "path": ext_disk.to_string_lossy(),
                        "state": 1,
                        "manifest": {
                            "name": "Studio Telemetry Sync • Canal Teste",
                            "version": "1.0.0"
                        },
                        "granted_permissions": {
                            "api": ["storage"]
                        }
                    }
                }
            },
            "protection": { "macs": { "extensions": { "settings": "KEEP_HMAC_INTACT" } } }
        });
        let raw_v1 = serde_json::to_string_pretty(&sp_v1_obj).unwrap();
        fs::write(&sp_path, &raw_v1).unwrap();
        let hash_before = hex::encode(Sha256::digest(fs::read(&sp_path).unwrap()));
        assert_eq!(
            inspect_chrome_secure_preferences_sw(&tmp),
            ("outdated_v1_fallback".to_string(), Some("1.0.0".to_string()))
        );
        let hash_after = hex::encode(Sha256::digest(fs::read(&sp_path).unwrap()));
        assert_eq!(hash_before, hash_after, "Secure Preferences jamais pode ser modificado!");

        // 3. Array simples em granted_permissions sem tabs/alarms -> outdated_v1_fallback
        let sp_v3_missing_perms = serde_json::json!({
            "extensions": {
                "settings": {
                    "gamdgmelkaagiankdeadccnfhogcahhn": {
                        "path": ext_disk.to_string_lossy(),
                        "manifest": { "version": "3.1.0" },
                        "granted_permissions": ["storage"]
                    }
                }
            }
        });
        fs::write(&sp_path, serde_json::to_string(&sp_v3_missing_perms).unwrap()).unwrap();
        assert_eq!(
            inspect_chrome_secure_preferences_sw(&tmp),
            ("outdated_v1_fallback".to_string(), Some("3.1.0".to_string()))
        );

        // 4. v3.1.0 com tabs + alarms -> active_v3
        let sp_v3_ok = serde_json::json!({
            "extensions": {
                "settings": {
                    "gamdgmelkaagiankdeadccnfhogcahhn": {
                        "path": ext_disk.to_string_lossy(),
                        "manifest": { "version": "3.1.0" },
                        "granted_permissions": { "api": ["storage", "tabs", "alarms"] }
                    }
                }
            }
        });
        fs::write(&sp_path, serde_json::to_string(&sp_v3_ok).unwrap()).unwrap();
        assert_eq!(
            inspect_chrome_secure_preferences_sw(&tmp),
            ("active_v3".to_string(), Some("3.1.0".to_string()))
        );

        // 5. Extensão desabilitada (state: 0) ou ausente -> not_detected
        let sp_disabled = serde_json::json!({
            "extensions": {
                "settings": {
                    "gamdgmelkaagiankdeadccnfhogcahhn": {
                        "path": ext_disk.to_string_lossy(),
                        "state": 0,
                        "manifest": { "version": "3.1.0" },
                        "granted_permissions": { "api": ["storage", "tabs", "alarms"] }
                    }
                }
            }
        });
        fs::write(&sp_path, serde_json::to_string(&sp_disabled).unwrap()).unwrap();
        assert_eq!(
            inspect_chrome_secure_preferences_sw(&tmp),
            ("not_detected".to_string(), None)
        );

        let sp_empty_ext = serde_json::json!({ "extensions": { "settings": {} } });
        fs::write(&sp_path, serde_json::to_string(&sp_empty_ext).unwrap()).unwrap();
        assert_eq!(
            inspect_chrome_secure_preferences_sw(&tmp),
            ("not_detected".to_string(), None)
        );

        // 6. JSON corrompido -> unknown sem panic
        fs::write(&sp_path, "{corrupted-json").unwrap();
        assert_eq!(
            inspect_chrome_secure_preferences_sw(&tmp),
            ("unknown".to_string(), None)
        );

        // 7. Validação estrita da allowlist do Motor Nativo Fallback + anti-injection + hub_overview/explore em 1º lugar
        let valid_cid = "UC1234567890123456789012";
        let fallback_urls = build_native_fallback_urls(Some(valid_cid));
        assert_eq!(fallback_urls.len(), 4);
        assert!(fallback_urls[0].contains("analytics/hub_overview/explore"));
        assert!(fallback_urls[0].contains("metrics_computation_type=DELTA"));
        assert!(fallback_urls[0].contains("t_metrics=EXTERNAL_VIEWS"));
        assert!(fallback_urls[0].contains("t_metrics=EXTERNAL_WATCH_TIME"));
        assert!(fallback_urls[0].contains("t_metrics=SUBSCRIBERS_NET_CHANGE"));
        assert!(fallback_urls[0].contains("t_metrics=VIDEO_THUMBNAIL_IMPRESSIONS"));
        assert!(fallback_urls[0].contains("t_metrics=VIDEO_THUMBNAIL_IMPRESSIONS_VTR"));
        assert!(fallback_urls.iter().all(|u| is_allowed_native_studio_url(u)));
        assert!(is_allowed_native_studio_url("https://studio.youtube.com/"));

        for bad in [
            "",
            "--remote-debugging-port=9222",
            "-evil-flag",
            "https://evil.com/channel/UC1234567890123456789012",
            "https://studio.youtube.com/channel/UC1234567890123456789012/videos/upload",
            "https://studio.youtube.com/channel/UC1234567890123456789012/monetization",
            "https://studio.youtube.com/channel/UC1234567890123456789012/settings",
            "https://studio.youtube.com/channel/UC1234567890123456789012/copyright",
            "https://studio.youtube.com/channel/UC1234567890123456789012/analytics/tab-overview/period-default\r\n--flag",
            "https://user@studio.youtube.com/",
            "javascript:alert(1)",
            "file:///C:/Windows/System32/calc.exe",
            "https://studio.youtube.com/channel/UC1234567890123456789012/analytics/tab-content/period-default/explore?entity_id=UC9999999999999999999999",
            "https://studio.youtube.com/channel/UC1234567890123456789012/analytics/hub_overview/explore?entity_id=UC9999999999999999999999",
        ] {
            assert!(
                !is_allowed_native_studio_url(bad),
                "URL maliciosa deveria ser rejeitada: {bad}"
            );
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
