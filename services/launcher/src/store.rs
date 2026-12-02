//! Catálogo local persistente de contas/perfis isolados, proxies por linha e configurações do Launcher.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use antidetect_core::media::derive_channel_export_profile;
use antidetect_core::profile::{allocate_profile_data_dir, validate_profile_id};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::analytics::{
    merge_analytics_snapshot, sanitize_stored_analytics_snapshot, ChannelAnalyticsSnapshot,
    SupabaseConfig,
};

/// Limite recomendado da topologia 5+5+5 por linha/grupo de rede (ALT-001 D-01).
pub const MAX_PROFILES_PER_GROUP: usize = 5;

/// Paleta padrão de cores inspirada nos badges industriais do painel (azul, verde-lima, âmbar, coral, ciano, roxo).
pub const DEFAULT_PROFILE_COLORS: &[&str] = &[
    "#2563eb", // Azul (Packing)
    "#4df018", // Verde Neon (Labelling)
    "#eab308", // Âmbar (Riveting)
    "#ea580c", // Coral/Laranja (Cutting)
    "#06b6d4", // Ciano
    "#8b5cf6", // Roxo
    "#ec4899", // Rosa
    "#10b981", // Esmeralda
];

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("Nome da conta não pode ser vazio.")]
    EmptyDisplayName,

    #[error("Linha de rede inválida '{0}'. Use 'net-a' (Line 1), 'net-b' (Line 2) ou 'net-c' (Line 3).")]
    InvalidGroup(String),

    #[error("A linha '{group_id}' já atingiu o limite de {MAX_PROFILES_PER_GROUP} perfis (regra 5+5+5). Crie este perfil na próxima linha.")]
    GroupFull { group_id: String },

    #[error("O canal '{channel}' já está vinculado ao perfil '{existing_name}'. Nunca vincule o mesmo canal a dois perfis (R-ACC-01).")]
    DuplicateChannel {
        channel: String,
        existing_name: String,
    },

    #[error("O e-mail '{email}' já está anotado no perfil '{existing_name}'. Cada caixinha deve ter sua própria conta Google.")]
    DuplicateEmail {
        email: String,
        existing_name: String,
    },

    #[error("Limite máximo de 15 slots do painel atingido (3 linhas x 5 perfis).")]
    CatalogFull,

    #[error("Perfil '{0}' não encontrado.")]
    ProfileNotFound(String),

    #[error("Configuração de proxy inválida: {0}")]
    InvalidProxy(String),

    #[error("Configuração de rede 4G inválida: {0}")]
    InvalidNet4GConfig(String),

    #[error("Falha ao criar pasta isolada do perfil: {0}")]
    ProfileDir(String),

    #[error("Falha de I/O no catálogo local: {0}")]
    Io(String),
}

/// Modo de saída de rede de uma Linha (`Line 1`, `Line 2`, `Line 3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupProxyConfig {
    pub group_id: String,
    pub label: String,
    /// `"system"` (Internet Local / VPN do Windows), `"http"` ou `"socks5"`.
    pub mode: String,
    /// Ex.: `"177.54.10.20:8080"`. Vazio quando `mode == "system"`.
    pub host_port: String,
    pub username: String,
    pub password: String,
}

impl GroupProxyConfig {
    pub fn default_for_group(group_id: &str) -> Self {
        let label = match group_id {
            "net-a" => "Line 01 • Internet Local",
            "net-b" => "Line 02 • Proxy BR 01",
            "net-c" => "Line 03 • Proxy BR 02",
            _ => "Line",
        };
        Self {
            group_id: group_id.to_string(),
            label: label.to_string(),
            mode: "system".to_string(),
            host_port: String::new(),
            username: String::new(),
            password: String::new(),
        }
    }

    pub fn is_explicit_proxy(&self) -> bool {
        matches!(self.mode.as_str(), "http" | "socks5") && !self.host_port.trim().is_empty()
    }

    /// URL usada pelo `curl.exe` para testar o IP de saída passando pela proxy da linha.
    pub fn curl_proxy_url(&self) -> Option<String> {
        if !self.is_explicit_proxy() {
            return None;
        }
        let scheme = if self.mode == "socks5" {
            "socks5h"
        } else {
            "http"
        };
        let hp = self.host_port.trim();
        if !self.username.trim().is_empty() {
            Some(format!(
                "{scheme}://{}:{}@{hp}",
                self.username.trim(),
                self.password
            ))
        } else {
            Some(format!("{scheme}://{hp}"))
        }
    }

    /// Valor passado para `--proxy-server=...` do Chromium (sem credenciais embutidas, pois o Chromium exige `scheme://host:port`).
    pub fn chromium_proxy_server_arg(&self) -> Option<String> {
        if !self.is_explicit_proxy() {
            return None;
        }
        let scheme = if self.mode == "socks5" {
            "socks5"
        } else {
            "http"
        };
        Some(format!("{scheme}://{}", self.host_port.trim()))
    }
}

fn default_airplane_hold_seconds() -> u32 {
    15
}

fn default_preferred_4g_wifi_profile() -> String {
    "s24 plus".to_string()
}

fn default_true_setting() -> bool {
    true
}

fn default_videoforge_webhook_url() -> String {
    "http://127.0.0.1:8000/api/v1/antidetect/webhook/profile-event".to_string()
}

pub fn detect_default_adb_executable() -> String {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(local) = env::var("LOCALAPPDATA") {
        candidates.push(PathBuf::from(&local).join(r"Android\Sdk\platform-tools\adb.exe"));
    }
    if let Ok(userprofile) = env::var("USERPROFILE") {
        candidates.push(PathBuf::from(&userprofile).join(r"platform-tools\adb.exe"));
        candidates.push(PathBuf::from(&userprofile).join(r"adb\adb.exe"));
    }
    candidates.push(PathBuf::from(r"C:\platform-tools\adb.exe"));

    for candidate in candidates {
        if candidate.is_file() {
            return candidate.to_string_lossy().to_string();
        }
    }
    "adb".to_string()
}

/// Configurações globais do Painel Local de Perfis.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LauncherSettings {
    pub browser_executable: String,
    pub ffmpeg_executable: String,
    pub data_root: String,
    pub block_cross_group_same_ip: bool,
    #[serde(default)]
    pub blocked_home_ips: Vec<String>,
    #[serde(default = "detect_default_adb_executable")]
    pub adb_executable: String,
    #[serde(default = "default_airplane_hold_seconds")]
    pub airplane_hold_seconds: u32,
    #[serde(default = "default_preferred_4g_wifi_profile")]
    pub preferred_4g_wifi_profile: String,
    #[serde(default = "default_true_setting")]
    pub auto_switch_network_on_4g: bool,
    #[serde(default = "default_true_setting")]
    pub restore_ethernet_on_stop_4g: bool,
    #[serde(default = "default_true_setting")]
    pub auto_open_studio_on_profile_open: bool,
    #[serde(default)]
    pub supabase: SupabaseConfig,
    #[serde(default = "default_true_setting")]
    pub videoforge_webhook_enabled: bool,
    #[serde(default = "default_videoforge_webhook_url")]
    pub videoforge_webhook_url: String,
    #[serde(default)]
    pub videoforge_webhook_secret: String,
}

fn generate_default_analytics_token() -> String {
    format!("adt-{}", Uuid::new_v4().simple())
}

/// Registro persistente de uma conta/perfil isolado ("caixinha").
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountProfileRecord {
    pub id: String,
    pub profile_uuid: Uuid,
    pub slot_in_cohort: usize,
    pub display_name: String,
    pub google_email_hint: String,
    pub recovery_phone_hint: String,
    pub channel_handle: String,
    /// `"net-a"` (Line 1), `"net-b"` (Line 2) ou `"net-c"` (Line 3).
    pub group_id: String,
    pub color_hex: String,
    /// `"novo"`, `"aquecendo"`, `"ativo"` ou `"resfriando"`.
    pub phase: String,
    pub warmup_day: u32,
    pub notes: String,
    pub data_dir: String,
    pub staging_dir: String,
    pub window_width: u32,
    pub window_height: u32,
    pub export_preset_label: String,
    pub video_crf: u8,
    pub video_gop: u16,
    pub video_fps: u8,
    pub audio_bitrate_kbps: u16,
    pub last_egress_ip: Option<String>,
    #[serde(default)]
    pub last_egress_ipv6_prefix: Option<String>,
    pub last_opened_at: Option<String>,
    #[serde(default)]
    pub last_posted_at: Option<String>,
    pub created_at: String,
    #[serde(default = "generate_default_analytics_token")]
    pub analytics_token: String,
    #[serde(default)]
    pub analytics: Option<ChannelAnalyticsSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateProfileInput {
    pub display_name: String,
    pub google_email_hint: String,
    pub recovery_phone_hint: String,
    pub channel_handle: String,
    pub group_id: String,
    pub color_hex: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProfileInput {
    pub display_name: Option<String>,
    pub google_email_hint: Option<String>,
    pub recovery_phone_hint: Option<String>,
    pub channel_handle: Option<String>,
    pub color_hex: Option<String>,
    pub phase: Option<String>,
    pub warmup_day: Option<u32>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateGroupProxyInput {
    pub label: Option<String>,
    pub mode: String,
    pub host_port: String,
    pub username: Option<String>,
    pub password: Option<String>,
}

fn default_group_proxies() -> BTreeMap<String, GroupProxyConfig> {
    let mut map = BTreeMap::new();
    for g in ["net-a", "net-b", "net-c"] {
        map.insert(g.to_string(), GroupProxyConfig::default_for_group(g));
    }
    map
}

/// Estrutura persistida em `dados-perfis/catalog/profiles.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogDiskState {
    pub settings: LauncherSettings,
    #[serde(default)]
    pub group_last_ip: BTreeMap<String, String>,
    #[serde(default = "default_group_proxies")]
    pub group_proxies: BTreeMap<String, GroupProxyConfig>,
    pub profiles: Vec<AccountProfileRecord>,
}

pub fn detect_default_browser_executable() -> String {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(pf) = env::var("ProgramFiles") {
        candidates.push(PathBuf::from(&pf).join(r"Google\Chrome\Application\chrome.exe"));
        candidates.push(PathBuf::from(&pf).join(r"Chromium\Application\chrome.exe"));
        candidates.push(
            PathBuf::from(&pf).join(r"BraveSoftware\Brave-Browser\Application\brave.exe"),
        );
    }
    if let Ok(pfx86) = env::var("ProgramFiles(x86)") {
        candidates.push(PathBuf::from(&pfx86).join(r"Google\Chrome\Application\chrome.exe"));
    }
    if let Ok(local) = env::var("LOCALAPPDATA") {
        candidates.push(PathBuf::from(&local).join(r"Google\Chrome\Application\chrome.exe"));
        candidates.push(PathBuf::from(&local).join(r"Chromium\Application\chrome.exe"));
    }

    for candidate in candidates {
        if candidate.is_file() {
            return candidate.to_string_lossy().to_string();
        }
    }

    r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string()
}

pub fn detect_default_ffmpeg_executable() -> String {
    if let Ok(userprofile) = env::var("USERPROFILE") {
        let common = PathBuf::from(&userprofile)
            .join(r"ffmpeg\ffmpeg-8.1-essentials_build\bin\ffmpeg.exe");
        if common.is_file() {
            return common.to_string_lossy().to_string();
        }
    }
    "ffmpeg".to_string()
}

pub fn group_label_pt(group_id: &str) -> &'static str {
    match group_id {
        "net-a" => "Line 01 (Rede Local)",
        "net-b" => "Line 02 (Proxy BR 01)",
        "net-c" => "Line 03 (Proxy BR 02)",
        _ => "Linha Desconhecida",
    }
}

fn validate_group_id(group_id: &str) -> Result<(), StoreError> {
    match group_id {
        "net-a" | "net-b" | "net-c" => Ok(()),
        other => Err(StoreError::InvalidGroup(other.to_string())),
    }
}

fn viewport_for_slot(slot: usize) -> (u32, u32) {
    const VIEWPORTS: &[(u32, u32)] = &[
        (1600, 900),
        (1536, 864),
        (1440, 900),
        (1366, 768),
        (1680, 1050),
    ];
    VIEWPORTS[slot % VIEWPORTS.len()]
}

fn slugify_for_id(name: &str, short_uuid: &str) -> String {
    let mut slug = String::with_capacity(24);
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if (ch == ' ' || ch == '-' || ch == '_') && !slug.ends_with('-') && !slug.is_empty()
        {
            slug.push('-');
        }
        if slug.len() >= 18 {
            break;
        }
    }
    let trimmed = slug.trim_matches('-');
    let prefix = if trimmed.is_empty() { "conta" } else { trimmed };
    format!("{prefix}-{short_uuid}")
}

pub struct ProfileCatalogStore {
    catalog_file: PathBuf,
    state: CatalogDiskState,
}

impl ProfileCatalogStore {
    pub fn load_or_init(data_root: &Path) -> Result<Self, StoreError> {
        let catalog_dir = data_root.join("catalog");
        fs::create_dir_all(&catalog_dir)
            .map_err(|e| StoreError::Io(format!("criar pasta {:?}: {e}", catalog_dir)))?;
        let catalog_file = catalog_dir.join("profiles.json");

        if catalog_file.is_file() {
            let raw = fs::read_to_string(&catalog_file)
                .map_err(|e| StoreError::Io(format!("ler {:?}: {e}", catalog_file)))?;
            let mut state: CatalogDiskState = serde_json::from_str(&raw)
                .map_err(|e| StoreError::Io(format!("JSON inválido em {:?}: {e}", catalog_file)))?;
            for g in ["net-a", "net-b", "net-c"] {
                state
                    .group_proxies
                    .entry(g.to_string())
                    .or_insert_with(|| GroupProxyConfig::default_for_group(g));
            }
            let mut sanitized_any = false;
            for p in &mut state.profiles {
                if p.analytics_token.trim().is_empty() {
                    p.analytics_token = generate_default_analytics_token();
                    sanitized_any = true;
                }
                if let Some(ref mut analytics) = p.analytics {
                    if sanitize_stored_analytics_snapshot(analytics) {
                        sanitized_any = true;
                    }
                }
            }
            let store = Self {
                catalog_file,
                state,
            };
            if sanitized_any {
                store.save_atomic()?;
            }
            Ok(store)
        } else {
            let state = CatalogDiskState {
                settings: LauncherSettings {
                    browser_executable: detect_default_browser_executable(),
                    ffmpeg_executable: detect_default_ffmpeg_executable(),
                    data_root: data_root.to_string_lossy().to_string(),
                    block_cross_group_same_ip: true,
                    blocked_home_ips: Vec::new(),
                    adb_executable: detect_default_adb_executable(),
                    airplane_hold_seconds: default_airplane_hold_seconds(),
                    preferred_4g_wifi_profile: default_preferred_4g_wifi_profile(),
                    auto_switch_network_on_4g: true,
                    restore_ethernet_on_stop_4g: true,
                    auto_open_studio_on_profile_open: true,
                    supabase: SupabaseConfig::default(),
                    videoforge_webhook_enabled: true,
                    videoforge_webhook_url: default_videoforge_webhook_url(),
                    videoforge_webhook_secret: String::new(),
                },
                group_last_ip: BTreeMap::new(),
                group_proxies: default_group_proxies(),
                profiles: Vec::new(),
            };
            let store = Self {
                catalog_file,
                state,
            };
            store.save_atomic()?;
            Ok(store)
        }
    }

    pub fn state(&self) -> &CatalogDiskState {
        &self.state
    }

    pub fn catalog_dir(&self) -> PathBuf {
        self.catalog_file
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(&self.state.settings.data_root).join("catalog"))
    }

    pub fn get_profile(&self, profile_id: &str) -> Option<&AccountProfileRecord> {
        self.state.profiles.iter().find(|p| p.id == profile_id)
    }

    pub fn group_proxy(&self, group_id: &str) -> GroupProxyConfig {
        self.state
            .group_proxies
            .get(group_id)
            .cloned()
            .unwrap_or_else(|| GroupProxyConfig::default_for_group(group_id))
    }

    pub fn update_group_proxy(
        &mut self,
        group_id: &str,
        input: UpdateGroupProxyInput,
    ) -> Result<GroupProxyConfig, StoreError> {
        validate_group_id(group_id)?;
        let mode = input.mode.trim().to_ascii_lowercase();
        if !matches!(mode.as_str(), "system" | "http" | "socks5") {
            return Err(StoreError::InvalidProxy(
                "Modo deve ser 'system', 'http' ou 'socks5'.".to_string(),
            ));
        }
        let host_port = input.host_port.trim().to_string();
        if mode != "system" && (!host_port.contains(':') || host_port.contains(' ')) {
            return Err(StoreError::InvalidProxy(
                "Informe a proxy no formato IP:Porta (ex: 177.54.10.20:8080).".to_string(),
            ));
        }

        let entry = self
            .state
            .group_proxies
            .entry(group_id.to_string())
            .or_insert_with(|| GroupProxyConfig::default_for_group(group_id));

        if let Some(lbl) = input.label {
            let trimmed = lbl.trim();
            if !trimmed.is_empty() {
                entry.label = trimmed.to_string();
            }
        }
        entry.mode = mode;
        entry.host_port = if entry.mode == "system" {
            String::new()
        } else {
            host_port
        };
        if let Some(user) = input.username {
            entry.username = user.trim().to_string();
        }
        if let Some(pass) = input.password {
            entry.password = pass;
        }

        let out = entry.clone();
        self.save_atomic()?;
        Ok(out)
    }

    pub fn update_settings(
        &mut self,
        browser_executable: Option<String>,
        ffmpeg_executable: Option<String>,
        block_cross_group_same_ip: Option<bool>,
    ) -> Result<&LauncherSettings, StoreError> {
        if let Some(browser) = browser_executable {
            let trimmed = browser.trim();
            if !trimmed.is_empty() {
                self.state.settings.browser_executable = trimmed.to_string();
            }
        }
        if let Some(ffmpeg) = ffmpeg_executable {
            let trimmed = ffmpeg.trim();
            if !trimmed.is_empty() {
                self.state.settings.ffmpeg_executable = trimmed.to_string();
            }
        }
        if let Some(block_flag) = block_cross_group_same_ip {
            self.state.settings.block_cross_group_same_ip = block_flag;
        }
        self.save_atomic()?;
        Ok(&self.state.settings)
    }

    pub fn update_cycle_4g_settings(
        &mut self,
        adb_executable: Option<String>,
        airplane_hold_seconds: Option<u32>,
        blocked_home_ips: Option<Vec<String>>,
    ) -> Result<&LauncherSettings, StoreError> {
        if let Some(adb) = adb_executable {
            let trimmed = adb.trim();
            if !trimmed.is_empty() {
                self.state.settings.adb_executable = trimmed.to_string();
            }
        }
        if let Some(hold) = airplane_hold_seconds {
            self.state.settings.airplane_hold_seconds = hold.clamp(5, 120);
        }
        if let Some(ips) = blocked_home_ips {
            let mut dedup: Vec<String> = Vec::new();
            for ip in ips {
                let clean = ip.trim().to_string();
                if !clean.is_empty() && !dedup.contains(&clean) {
                    dedup.push(clean);
                }
            }
            self.state.settings.blocked_home_ips = dedup;
        }
        self.save_atomic()?;
        Ok(&self.state.settings)
    }

    pub fn update_net4g_preferences(
        &mut self,
        preferred_4g_wifi_profile: Option<String>,
        auto_switch_network_on_4g: Option<bool>,
        restore_ethernet_on_stop_4g: Option<bool>,
    ) -> Result<&LauncherSettings, StoreError> {
        if let Some(raw_profile) = preferred_4g_wifi_profile {
            let safe_profile = crate::net4g_switch::validate_safe_net_identifier(
                "preferred_4g_wifi_profile",
                &raw_profile,
            )
            .map_err(|e| StoreError::InvalidNet4GConfig(e.to_string()))?;
            self.state.settings.preferred_4g_wifi_profile = safe_profile;
        }
        if let Some(auto_switch) = auto_switch_network_on_4g {
            self.state.settings.auto_switch_network_on_4g = auto_switch;
        }
        if let Some(restore_eth) = restore_ethernet_on_stop_4g {
            self.state.settings.restore_ethernet_on_stop_4g = restore_eth;
        }
        self.save_atomic()?;
        Ok(&self.state.settings)
    }

    pub fn add_blocked_home_ip(&mut self, ip: &str) -> Result<Vec<String>, StoreError> {
        let clean = ip.trim().to_string();
        if !clean.is_empty() && !self.state.settings.blocked_home_ips.contains(&clean) {
            self.state.settings.blocked_home_ips.push(clean);
            self.save_atomic()?;
        }
        Ok(self.state.settings.blocked_home_ips.clone())
    }

    pub fn remove_blocked_home_ip(&mut self, ip: &str) -> Result<Vec<String>, StoreError> {
        let clean = ip.trim();
        self.state.settings.blocked_home_ips.retain(|x| x != clean);
        self.save_atomic()?;
        Ok(self.state.settings.blocked_home_ips.clone())
    }

    pub fn update_auto_open_studio(&mut self, enabled: bool) -> Result<&LauncherSettings, StoreError> {
        self.state.settings.auto_open_studio_on_profile_open = enabled;
        self.save_atomic()?;
        Ok(&self.state.settings)
    }

    pub fn update_videoforge_webhook(
        &mut self,
        enabled: Option<bool>,
        webhook_url: Option<String>,
        webhook_secret: Option<String>,
    ) -> Result<&LauncherSettings, StoreError> {
        if let Some(en) = enabled {
            self.state.settings.videoforge_webhook_enabled = en;
        }
        if let Some(url) = webhook_url {
            let trimmed = url.trim().to_string();
            if !trimmed.is_empty() && !crate::analytics::is_loopback_webhook_url(&trimmed) {
                return Err(StoreError::InvalidProxy(
                    "URL de webhook do VideoForge2 deve ser estritamente loopback (127.0.0.1 / localhost / [::1])."
                        .to_string(),
                ));
            }
            self.state.settings.videoforge_webhook_url = trimmed;
        }
        if let Some(secret) = webhook_secret {
            self.state.settings.videoforge_webhook_secret = secret.trim().to_string();
        }
        self.save_atomic()?;
        Ok(&self.state.settings)
    }

    pub fn update_supabase_config(
        &mut self,
        cfg: SupabaseConfig,
    ) -> Result<&LauncherSettings, StoreError> {
        self.state.settings.supabase = SupabaseConfig {
            enabled: cfg.enabled,
            project_url: cfg.project_url.trim().to_string(),
            api_key: cfg.api_key.trim().to_string(),
            channels_table: if cfg.channels_table.trim().is_empty() {
                "youtube_channel_analytics".to_string()
            } else {
                cfg.channels_table.trim().to_string()
            },
            videos_table: if cfg.videos_table.trim().is_empty() {
                "youtube_video_analytics".to_string()
            } else {
                cfg.videos_table.trim().to_string()
            },
            history_table: if cfg.history_table.trim().is_empty() {
                "youtube_analytics_history".to_string()
            } else {
                cfg.history_table.trim().to_string()
            },
        };
        self.save_atomic()?;
        Ok(&self.state.settings)
    }

    pub fn record_profile_analytics(
        &mut self,
        profile_id: &str,
        incoming: ChannelAnalyticsSnapshot,
    ) -> Result<AccountProfileRecord, StoreError> {
        let rec = self
            .state
            .profiles
            .iter_mut()
            .find(|p| p.id == profile_id)
            .ok_or_else(|| StoreError::ProfileNotFound(profile_id.to_string()))?;

        let merged = merge_analytics_snapshot(rec.analytics.as_ref(), incoming);
        if rec.channel_handle.trim().is_empty() {
            if let Some(ref handle) = merged.channel_handle {
                if !handle.trim().is_empty() {
                    rec.channel_handle = handle.trim().to_string();
                }
            } else if let Some(ref cid) = merged.channel_id {
                if !cid.trim().is_empty() {
                    rec.channel_handle = cid.trim().to_string();
                }
            }
        }
        rec.analytics = Some(merged);
        let updated = rec.clone();
        self.save_atomic()?;
        Ok(updated)
    }

    pub fn update_profile_supabase_sync_status(
        &mut self,
        profile_id: &str,
        synced_at: Option<String>,
        status: String,
    ) -> Result<AccountProfileRecord, StoreError> {
        let rec = self
            .state
            .profiles
            .iter_mut()
            .find(|p| p.id == profile_id)
            .ok_or_else(|| StoreError::ProfileNotFound(profile_id.to_string()))?;

        if let Some(ref mut a) = rec.analytics {
            if synced_at.is_some() {
                a.last_supabase_sync_at = synced_at;
            }
            a.last_supabase_sync_status = Some(status);
        }
        let updated = rec.clone();
        self.save_atomic()?;
        Ok(updated)
    }

    pub fn create_profile(
        &mut self,
        input: CreateProfileInput,
    ) -> Result<AccountProfileRecord, StoreError> {
        let display_name = input.display_name.trim().to_string();
        if display_name.is_empty() {
            return Err(StoreError::EmptyDisplayName);
        }
        let group_id = input.group_id.trim().to_string();
        validate_group_id(&group_id)?;

        let count_in_group = self
            .state
            .profiles
            .iter()
            .filter(|p| p.group_id == group_id)
            .count();
        if count_in_group >= MAX_PROFILES_PER_GROUP {
            return Err(StoreError::GroupFull { group_id });
        }

        let channel_handle = input.channel_handle.trim().to_string();
        if !channel_handle.is_empty() {
            if let Some(existing) = self.state.profiles.iter().find(|p| {
                !p.channel_handle.is_empty()
                    && p.channel_handle.eq_ignore_ascii_case(&channel_handle)
            }) {
                return Err(StoreError::DuplicateChannel {
                    channel: channel_handle,
                    existing_name: existing.display_name.clone(),
                });
            }
        }

        let google_email_hint = input.google_email_hint.trim().to_string();
        if !google_email_hint.is_empty() {
            if let Some(existing) = self.state.profiles.iter().find(|p| {
                !p.google_email_hint.is_empty()
                    && p.google_email_hint.eq_ignore_ascii_case(&google_email_hint)
            }) {
                return Err(StoreError::DuplicateEmail {
                    email: google_email_hint,
                    existing_name: existing.display_name.clone(),
                });
            }
        }

        let slot_in_cohort = (0..15usize)
            .find(|candidate| {
                !self
                    .state
                    .profiles
                    .iter()
                    .any(|p| p.slot_in_cohort == *candidate)
            })
            .ok_or(StoreError::CatalogFull)?;

        let profile_uuid = Uuid::new_v4();
        let short = &profile_uuid.simple().to_string()[..8];
        let profile_id = slugify_for_id(&display_name, short);
        validate_profile_id(&profile_id)
            .map_err(|e| StoreError::ProfileDir(e.to_string()))?;

        let data_root = PathBuf::from(&self.state.settings.data_root);
        let profiles_base = data_root.join("profiles");
        let allocated = allocate_profile_data_dir(&profiles_base, &profile_id)
            .map_err(|e| StoreError::ProfileDir(e.to_string()))?;

        let staging_dir = data_root.join("staging").join(&profile_id);
        fs::create_dir_all(&staging_dir)
            .map_err(|e| StoreError::Io(format!("criar staging {:?}: {e}", staging_dir)))?;

        let export = derive_channel_export_profile("coh-local", profile_uuid, slot_in_cohort);
        let export_preset_label = format!(
            "{} | {} {}fps | CRF {} | GOP {} | Áudio {}k",
            export.video_codec,
            export.resolution,
            export.fps,
            export.crf,
            export.gop_frames,
            export.audio_bitrate_kbps
        );

        let (window_width, window_height) = viewport_for_slot(slot_in_cohort);
        let color_hex = input
            .color_hex
            .map(|c| c.trim().to_string())
            .filter(|c| c.starts_with('#') && c.len() == 7)
            .unwrap_or_else(|| {
                DEFAULT_PROFILE_COLORS[count_in_group % DEFAULT_PROFILE_COLORS.len()].to_string()
            });

        let record = AccountProfileRecord {
            id: profile_id,
            profile_uuid,
            slot_in_cohort,
            display_name,
            google_email_hint,
            recovery_phone_hint: input.recovery_phone_hint.trim().to_string(),
            channel_handle,
            group_id,
            color_hex,
            phase: "novo".to_string(),
            warmup_day: 1,
            notes: input.notes.unwrap_or_default().trim().to_string(),
            data_dir: allocated.path.to_string_lossy().to_string(),
            staging_dir: staging_dir.to_string_lossy().to_string(),
            window_width,
            window_height,
            export_preset_label,
            video_crf: export.crf,
            video_gop: export.gop_frames,
            video_fps: export.fps,
            audio_bitrate_kbps: export.audio_bitrate_kbps,
            last_egress_ip: None,
            last_egress_ipv6_prefix: None,
            last_opened_at: None,
            last_posted_at: None,
            created_at: Utc::now().to_rfc3339(),
            analytics_token: generate_default_analytics_token(),
            analytics: None,
        };

        self.state.profiles.push(record.clone());
        self.save_atomic()?;
        Ok(record)
    }

    pub fn update_profile(
        &mut self,
        profile_id: &str,
        input: UpdateProfileInput,
    ) -> Result<AccountProfileRecord, StoreError> {
        if let Some(ref ch) = input.channel_handle {
            let trimmed = ch.trim();
            if !trimmed.is_empty() {
                if let Some(existing) = self.state.profiles.iter().find(|p| {
                    p.id != profile_id
                        && !p.channel_handle.is_empty()
                        && p.channel_handle.eq_ignore_ascii_case(trimmed)
                }) {
                    return Err(StoreError::DuplicateChannel {
                        channel: trimmed.to_string(),
                        existing_name: existing.display_name.clone(),
                    });
                }
            }
        }

        if let Some(ref em) = input.google_email_hint {
            let trimmed = em.trim();
            if !trimmed.is_empty() {
                if let Some(existing) = self.state.profiles.iter().find(|p| {
                    p.id != profile_id
                        && !p.google_email_hint.is_empty()
                        && p.google_email_hint.eq_ignore_ascii_case(trimmed)
                }) {
                    return Err(StoreError::DuplicateEmail {
                        email: trimmed.to_string(),
                        existing_name: existing.display_name.clone(),
                    });
                }
            }
        }

        let rec = self
            .state
            .profiles
            .iter_mut()
            .find(|p| p.id == profile_id)
            .ok_or_else(|| StoreError::ProfileNotFound(profile_id.to_string()))?;

        if let Some(name) = input.display_name {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(StoreError::EmptyDisplayName);
            }
            rec.display_name = trimmed.to_string();
        }
        if let Some(email) = input.google_email_hint {
            rec.google_email_hint = email.trim().to_string();
        }
        if let Some(phone) = input.recovery_phone_hint {
            rec.recovery_phone_hint = phone.trim().to_string();
        }
        if let Some(channel) = input.channel_handle {
            rec.channel_handle = channel.trim().to_string();
        }
        if let Some(color) = input.color_hex {
            let trimmed = color.trim();
            if trimmed.starts_with('#') && trimmed.len() == 7 {
                rec.color_hex = trimmed.to_string();
            }
        }
        if let Some(phase) = input.phase {
            if matches!(phase.as_str(), "novo" | "aquecendo" | "ativo" | "resfriando") {
                rec.phase = phase;
            }
        }
        if let Some(day) = input.warmup_day {
            rec.warmup_day = day.max(1);
        }
        if let Some(notes) = input.notes {
            rec.notes = notes.trim().to_string();
        }

        let updated = rec.clone();
        self.save_atomic()?;
        Ok(updated)
    }

    pub fn advance_warmup_day(
        &mut self,
        profile_id: &str,
    ) -> Result<AccountProfileRecord, StoreError> {
        let rec = self
            .state
            .profiles
            .iter_mut()
            .find(|p| p.id == profile_id)
            .ok_or_else(|| StoreError::ProfileNotFound(profile_id.to_string()))?;

        rec.warmup_day = rec.warmup_day.saturating_add(1);
        if rec.phase == "novo" && rec.warmup_day > 14 {
            rec.phase = "aquecendo".to_string();
        } else if rec.phase == "aquecendo" && rec.warmup_day > 35 {
            rec.phase = "ativo".to_string();
        }

        let updated = rec.clone();
        self.save_atomic()?;
        Ok(updated)
    }

    pub fn record_profile_opened(
        &mut self,
        profile_id: &str,
        egress_ip: &str,
    ) -> Result<(), StoreError> {
        let group_id = {
            let rec = self
                .state
                .profiles
                .iter_mut()
                .find(|p| p.id == profile_id)
                .ok_or_else(|| StoreError::ProfileNotFound(profile_id.to_string()))?;
            rec.last_egress_ip = Some(egress_ip.to_string());
            rec.last_opened_at = Some(Utc::now().to_rfc3339());
            rec.group_id.clone()
        };
        self.state
            .group_last_ip
            .insert(group_id, egress_ip.to_string());
        self.save_atomic()
    }

    pub fn record_profile_cycle_opened(
        &mut self,
        profile_id: &str,
        egress_ipv4: &str,
        egress_ipv6_prefix: Option<&str>,
    ) -> Result<(), StoreError> {
        let rec = self
            .state
            .profiles
            .iter_mut()
            .find(|p| p.id == profile_id)
            .ok_or_else(|| StoreError::ProfileNotFound(profile_id.to_string()))?;
        rec.last_egress_ip = Some(egress_ipv4.to_string());
        rec.last_egress_ipv6_prefix = egress_ipv6_prefix.map(str::to_string);
        rec.last_opened_at = Some(Utc::now().to_rfc3339());
        self.save_atomic()
    }

    pub fn record_profile_posted(
        &mut self,
        profile_id: &str,
        advance_day: bool,
    ) -> Result<AccountProfileRecord, StoreError> {
        let rec = self
            .state
            .profiles
            .iter_mut()
            .find(|p| p.id == profile_id)
            .ok_or_else(|| StoreError::ProfileNotFound(profile_id.to_string()))?;
        rec.last_posted_at = Some(Utc::now().to_rfc3339());
        if advance_day {
            rec.warmup_day = rec.warmup_day.saturating_add(1);
            if rec.phase == "novo" && rec.warmup_day > 14 {
                rec.phase = "aquecendo".to_string();
            } else if rec.phase == "aquecendo" && rec.warmup_day > 35 {
                rec.phase = "ativo".to_string();
            }
        }
        let updated = rec.clone();
        self.save_atomic()?;
        Ok(updated)
    }

    pub fn record_group_ip(&mut self, group_id: &str, egress_ip: &str) -> Result<(), StoreError> {
        self.state
            .group_last_ip
            .insert(group_id.to_string(), egress_ip.to_string());
        self.save_atomic()
    }

    pub fn find_conflicting_group_for_ip(&self, target_group: &str, ip: &str) -> Option<String> {
        for (grp, last_ip) in &self.state.group_last_ip {
            if grp != target_group && last_ip == ip {
                return Some(grp.clone());
            }
        }
        None
    }

    pub fn delete_profile(&mut self, profile_id: &str) -> Result<(), StoreError> {
        let before = self.state.profiles.len();
        self.state.profiles.retain(|p| p.id != profile_id);
        if self.state.profiles.len() == before {
            return Err(StoreError::ProfileNotFound(profile_id.to_string()));
        }
        self.save_atomic()
    }

    fn save_atomic(&self) -> Result<(), StoreError> {
        use std::io::Write;

        let payload = serde_json::to_string_pretty(&self.state)
            .map_err(|e| StoreError::Io(format!("serializar catálogo: {e}")))?;
        let tmp_file = self.catalog_file.with_extension("json.tmp");
        {
            let mut file = fs::File::create(&tmp_file)
                .map_err(|e| StoreError::Io(format!("criar {:?}: {e}", tmp_file)))?;
            file.write_all(payload.as_bytes())
                .map_err(|e| StoreError::Io(format!("gravar {:?}: {e}", tmp_file)))?;
            file.sync_all()
                .map_err(|e| StoreError::Io(format!("sincronizar {:?}: {e}", tmp_file)))?;
        }
        if let Err(e) = fs::rename(&tmp_file, &self.catalog_file) {
            let _ = fs::remove_file(&tmp_file);
            return Err(StoreError::Io(format!(
                "renomear {:?} -> {:?}: {e}",
                tmp_file, self.catalog_file
            )));
        }
        Ok(())
    }
}
