//! Motor de execução local: sonda de IP/rede (direta ou via Proxy BR por linha),
//! guarda anti-mistura de linhas, lançamento compatível com o sandbox do Chrome no Windows e sanitização FFmpeg.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use antidetect_core::lock::{check_chromium_singleton_lock, ProfileLockGuard, ProfileLockManager};
use antidetect_core::profile::{allocate_profile_data_dir, validate_profile_id};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::analytics::{
    build_native_fallback_urls, constant_time_token_eq, dispatch_videoforge_profile_event_async,
    inspect_chrome_secure_preferences_sw, is_allowed_native_studio_url, is_semver_at_least,
    is_valid_youtube_channel_id, probe_public_youtube_analytics, sanitize_collect_reason,
    sanitize_extension_sw_status, sanitize_profile_for_integration, sanitize_semver_short,
    sanitize_sweep_diagnostics, sync_snapshot_to_supabase, write_profile_analytics_extension, ChannelAnalyticsSnapshot,
    CollectCommandPayload, CollectCommandPollResponseDto, CollectNowResponseDto,
    IntegrationChannelRecord, SupabaseConfig, SupabaseSyncResultDto, COLLECTOR_VERSION,
};
use crate::banner::write_profile_banner_and_icons;
use crate::browser_proc::{
    apply_window_icon_async, is_chromium_lockfile_locked, spawn_isolated_browser,
    spawn_process_singleton_url, BrowserProcessHandle,
};
use crate::cycle4g::{
    set_android_airplane_mode_adb, CycleStage, CycleStatusDto, DnsFlushFn, DualStackProbeFn,
    PostingCycleManager, StartCycleInput,
};
use crate::net4g_switch::{
    Net4GConnectWaitPolicy, Net4GError, Net4GSwitchController, Net4GSwitchStatusDto,
    Net4GSystemBackend, SimulatedNet4GBackend, WindowsNetshBackend,
};
use crate::store::{
    group_label_pt, AccountProfileRecord, GroupProxyConfig, LauncherSettings, ProfileCatalogStore,
};

/// Resultado da verificação em tempo real do IP público e adaptadores/proxy de saída.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkProbeSnapshot {
    pub checked_at: String,
    pub reachable: bool,
    pub egress_ip: Option<String>,
    pub rtt_ms: u64,
    pub vpn_or_wireguard_detected: bool,
    pub active_adapter_summary: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveSessionDto {
    pub profile_id: String,
    pub group_id: String,
    pub pid: u32,
    pub opened_at: String,
    pub egress_ip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanVideoResultDto {
    pub profile_id: String,
    pub output_filename: String,
    pub output_path: String,
    pub preset_used: String,
}

struct ActiveSession {
    group_id: String,
    uses_explicit_proxy: bool,
    opened_at: String,
    egress_ip: String,
    browser: Arc<BrowserProcessHandle>,
    heartbeat_stop: Arc<AtomicBool>,
    _lock_guard: ProfileLockGuard,
}

impl Drop for ActiveSession {
    fn drop(&mut self) {
        self.heartbeat_stop.store(true, Ordering::SeqCst);
    }
}

pub type NetworkProbeFn =
    Arc<dyn Fn(Option<&GroupProxyConfig>) -> NetworkProbeSnapshot + Send + Sync>;

fn looks_like_ip(candidate: &str) -> bool {
    let trimmed = candidate.trim();
    if trimmed.is_empty() || trimmed.len() > 45 {
        return false;
    }
    let ipv4_ok = trimmed.split('.').count() == 4
        && trimmed.split('.').all(|part| part.parse::<u8>().is_ok());
    let ipv6_ok =
        trimmed.contains(':') && trimmed.chars().all(|c| c.is_ascii_hexdigit() || c == ':');
    ipv4_ok || ipv6_ok
}

#[cfg(windows)]
fn hide_console_window(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    cmd.creation_flags(0x0800_0000);
}

#[cfg(not(windows))]
fn hide_console_window(_cmd: &mut Command) {}

fn detect_windows_tunnel_adapters() -> (bool, String) {
    let mut cmd = Command::new("ipconfig");
    hide_console_window(&mut cmd);
    let output = cmd.output();
    let Ok(out) = output else {
        return (false, "Adaptadores padrão do Windows".to_string());
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let keywords = [
        "wireguard",
        "wintun",
        "wg-",
        "proton",
        "mullvad",
        "nordlynx",
        "surfshark",
        "tailscale",
        "tap-windows",
        "vpn",
    ];

    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if (lower.contains("adapter")
            || lower.contains("adaptador")
            || lower.contains("túnel")
            || lower.contains("tunel"))
            && keywords.iter().any(|k| lower.contains(k))
        {
            let clean = line.trim().trim_end_matches(':').to_string();
            return (true, format!("Túnel ativo ({clean})"));
        }
    }
    (false, "Conexão local direta".to_string())
}

/// Sonda padrão no Windows usando `curl.exe` nativo (direto ou através da proxy configurada na linha).
pub fn default_windows_network_probe(proxy_cfg: Option<&GroupProxyConfig>) -> NetworkProbeSnapshot {
    let started = Instant::now();
    let explicit_proxy_url = proxy_cfg.and_then(GroupProxyConfig::curl_proxy_url);

    let (vpn_detected, adapter_summary) =
        if let Some(cfg) = proxy_cfg.filter(|c| c.is_explicit_proxy()) {
            (
                true,
                format!("Proxy {} ({})", cfg.mode.to_uppercase(), cfg.host_port),
            )
        } else {
            detect_windows_tunnel_adapters()
        };

    let endpoints = ["https://api.ipify.org", "https://icanhazip.com"];
    for url in endpoints {
        let mut cmd = Command::new("curl.exe");
        hide_console_window(&mut cmd);
        cmd.args(["-4", "-s", "--max-time", "5"]);
        if let Some(ref p_url) = explicit_proxy_url {
            cmd.args(["--proxy", p_url]);
        }
        cmd.arg(url);

        if let Ok(out) = cmd.output() {
            if out.status.success() {
                let candidate = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if looks_like_ip(&candidate) {
                    let rtt_ms = started.elapsed().as_millis() as u64;
                    return NetworkProbeSnapshot {
                        checked_at: Utc::now().to_rfc3339(),
                        reachable: true,
                        egress_ip: Some(candidate.clone()),
                        rtt_ms,
                        vpn_or_wireguard_detected: vpn_detected,
                        active_adapter_summary: adapter_summary,
                        message: format!("IP de saída confirmado: {candidate} ({rtt_ms}ms)"),
                    };
                }
            }
        }
    }

    let fail_msg = if explicit_proxy_url.is_some() {
        "A proxy configurada nesta linha não respondeu ou recusou autenticação."
    } else {
        "Não foi possível confirmar o IP público agora (sem internet ou bloqueio de rede)."
    };

    NetworkProbeSnapshot {
        checked_at: Utc::now().to_rfc3339(),
        reachable: false,
        egress_ip: None,
        rtt_ms: started.elapsed().as_millis() as u64,
        vpn_or_wireguard_detected: vpn_detected,
        active_adapter_summary: adapter_summary,
        message: fail_msg.to_string(),
    }
}

struct AdbRotationFlagGuard<'a>(&'a AtomicBool);

impl Drop for AdbRotationFlagGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Hook injetável para coleta pública do YouTube (produção usa `probe_public_youtube_analytics`).
pub type PublicProbeFn = Arc<
    dyn Fn(&str, Option<&str>, Option<&GroupProxyConfig>) -> Result<ChannelAnalyticsSnapshot, String>
        + Send
        + Sync,
>;

/// Hook injetável para abertura nativa de URL no Chrome via `ProcessSingleton`.
pub type NativeTabOpenerFn = Arc<dyn Fn(&Path, &Path, &str) -> Result<(), String> + Send + Sync>;

#[derive(Debug, Clone, Copy)]
pub struct NativeFallbackPolicy {
    pub jitter_min_ms: u64,
    pub jitter_max_ms: u64,
    pub max_steps: usize,
    pub cooldown_non_force_secs: u64,
    pub anti_flood_min_gap_secs: u64,
    pub post_step_settle_ms: u64,
    pub discovery_wait_ms: u64,
}

impl NativeFallbackPolicy {
    pub fn production() -> Self {
        Self {
            jitter_min_ms: 2_800,
            jitter_max_ms: 4_500,
            max_steps: 4,
            cooldown_non_force_secs: 90,
            anti_flood_min_gap_secs: 15,
            post_step_settle_ms: 5_000,
            discovery_wait_ms: 4_500,
        }
    }

    pub fn immediate_for_tests() -> Self {
        Self {
            jitter_min_ms: 0,
            jitter_max_ms: 0,
            max_steps: 4,
            cooldown_non_force_secs: 60,
            anti_flood_min_gap_secs: 0,
            post_step_settle_ms: 0,
            discovery_wait_ms: 0,
        }
    }
}

fn default_native_tab_opener(
    browser_exe: &Path,
    data_dir: &Path,
    url: &str,
) -> Result<(), String> {
    spawn_process_singleton_url(browser_exe, data_dir, url)
}

fn random_jitter_duration(min_ms: u64, max_ms: u64) -> Duration {
    if max_ms <= min_ms {
        return Duration::from_millis(min_ms);
    }
    let bytes = *Uuid::new_v4().as_bytes();
    let raw = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let span = max_ms - min_ms + 1;
    Duration::from_millis(min_ms + (raw % span))
}

const AUTO_PUBLIC_ENRICH_COOLDOWN: Duration = Duration::from_secs(30 * 60);
const COLLECT_COMMAND_TTL: Duration = Duration::from_secs(90);
const COLLECT_COOLDOWN_NON_FORCE: Duration = Duration::from_secs(60);
const EXTENSION_HEARTBEAT_ALIVE_TTL: Duration = Duration::from_secs(45);
const SW_OUTDATED_SIGNAL_TTL: Duration = Duration::from_secs(10 * 60);
const ACTIVE_SWEEP_COALESCE_WINDOW_SECS: i64 = 150;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CollectCommandError {
    InvalidProfileId(String),
    ProfileNotFound(String),
    Unauthorized(String),
    Internal(String),
}

struct PendingCollectCommand {
    payload: CollectCommandPayload,
    expires_at_instant: Instant,
}

#[derive(Default)]
struct CollectCommandState {
    pending: HashMap<String, PendingCollectCommand>,
    last_enqueued_at: HashMap<String, Instant>,
    last_extension_heartbeat: HashMap<String, Instant>,
    last_extension_sw_version: HashMap<String, String>,
    last_sw_outdated_seen: HashMap<String, (Instant, Option<String>)>,
    native_fallback_in_flight: HashSet<String>,
    last_native_fallback_finished_at: HashMap<String, Instant>,
}

struct NativeFallbackInFlightGuard {
    runtime: Arc<LauncherRuntime>,
    profile_id: String,
}

impl Drop for NativeFallbackInFlightGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.runtime.collect_commands.lock() {
            guard.native_fallback_in_flight.remove(&self.profile_id);
            guard
                .last_native_fallback_finished_at
                .insert(self.profile_id.clone(), Instant::now());
        }
    }
}

#[derive(Default)]
struct PublicEnrichTracker {
    in_flight: HashSet<String>,
    last_triggered_at: HashMap<String, Instant>,
}

struct AutoEnrichInFlightGuard {
    tracker: Arc<Mutex<PublicEnrichTracker>>,
    profile_id: String,
}

impl Drop for AutoEnrichInFlightGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.tracker.lock() {
            guard.in_flight.remove(&self.profile_id);
        }
    }
}

/// Hierarquia estrita de sincronização (`ALT-005` — Zero-TOCTOU & Zero-Deadlock):
/// - `tx_lock` serializa todas as transições entre sessões de navegador e comutação física 4G;
/// - Os mutexes internos (`cycle_manager`, `store`, `active_sessions`, `last_network`) são adquiridos
///   individualmente em escopos curtos e jamais aninhados entre si nem mantidos durante chamadas ao `net4g_controller`.
pub struct LauncherRuntime {
    tx_lock: Mutex<()>,
    adb_rotating: AtomicBool,
    store: Mutex<ProfileCatalogStore>,
    lock_manager: ProfileLockManager,
    active_sessions: Mutex<HashMap<String, ActiveSession>>,
    last_network: Mutex<NetworkProbeSnapshot>,
    probe_fn: NetworkProbeFn,
    cycle_manager: Mutex<PostingCycleManager>,
    net4g_controller: Arc<Net4GSwitchController>,
    public_probe_fn: Mutex<PublicProbeFn>,
    public_enrich_tracker: Arc<Mutex<PublicEnrichTracker>>,
    collect_commands: Mutex<CollectCommandState>,
    native_tab_opener: Mutex<NativeTabOpenerFn>,
    native_fallback_policy: Mutex<NativeFallbackPolicy>,
}

impl LauncherRuntime {
    pub fn new(store: ProfileCatalogStore) -> Self {
        let catalog_dir = store.catalog_dir();
        let controller = Arc::new(Net4GSwitchController::new(
            Arc::new(WindowsNetshBackend::new()),
            &catalog_dir,
            Net4GConnectWaitPolicy::production(),
        ));
        Self::with_all_hooks(
            store,
            Arc::new(default_windows_network_probe),
            PostingCycleManager::new(),
            controller,
            NativeFallbackPolicy::production(),
        )
    }

    pub fn with_probe(store: ProfileCatalogStore, probe_fn: NetworkProbeFn) -> Self {
        let catalog_dir = store.catalog_dir();
        let controller = Arc::new(Net4GSwitchController::new(
            Arc::new(SimulatedNet4GBackend::new_default_host()),
            &catalog_dir,
            Net4GConnectWaitPolicy::immediate_for_tests(),
        ));
        Self::with_all_hooks(
            store,
            probe_fn,
            PostingCycleManager::new(),
            controller,
            NativeFallbackPolicy::immediate_for_tests(),
        )
    }

    pub fn with_cycle_hooks(
        store: ProfileCatalogStore,
        probe_fn: NetworkProbeFn,
        dual_probe_fn: DualStackProbeFn,
        flush_dns_fn: DnsFlushFn,
    ) -> Self {
        let catalog_dir = store.catalog_dir();
        let controller = Arc::new(Net4GSwitchController::new(
            Arc::new(SimulatedNet4GBackend::new_default_host()),
            &catalog_dir,
            Net4GConnectWaitPolicy::immediate_for_tests(),
        ));
        Self::with_all_hooks(
            store,
            probe_fn,
            PostingCycleManager::with_hooks(dual_probe_fn, flush_dns_fn),
            controller,
            NativeFallbackPolicy::immediate_for_tests(),
        )
    }

    pub fn with_full_4g_hooks(
        store: ProfileCatalogStore,
        probe_fn: NetworkProbeFn,
        dual_probe_fn: DualStackProbeFn,
        flush_dns_fn: DnsFlushFn,
        net4g_backend: Arc<dyn Net4GSystemBackend>,
    ) -> Self {
        let catalog_dir = store.catalog_dir();
        let controller = Arc::new(Net4GSwitchController::new(
            net4g_backend,
            &catalog_dir,
            Net4GConnectWaitPolicy::immediate_for_tests(),
        ));
        Self::with_all_hooks(
            store,
            probe_fn,
            PostingCycleManager::with_hooks(dual_probe_fn, flush_dns_fn),
            controller,
            NativeFallbackPolicy::immediate_for_tests(),
        )
    }

    fn with_all_hooks(
        store: ProfileCatalogStore,
        probe_fn: NetworkProbeFn,
        cycle_mgr: PostingCycleManager,
        net4g_controller: Arc<Net4GSwitchController>,
        native_policy: NativeFallbackPolicy,
    ) -> Self {
        let initial_net = NetworkProbeSnapshot {
            checked_at: Utc::now().to_rfc3339(),
            reachable: false,
            egress_ip: None,
            rtt_ms: 0,
            vpn_or_wireguard_detected: false,
            active_adapter_summary: "Sondando rede...".to_string(),
            message: "Verificando IP de saída...".to_string(),
        };
        Self {
            tx_lock: Mutex::new(()),
            adb_rotating: AtomicBool::new(false),
            store: Mutex::new(store),
            lock_manager: ProfileLockManager::new(),
            active_sessions: Mutex::new(HashMap::new()),
            last_network: Mutex::new(initial_net),
            probe_fn,
            cycle_manager: Mutex::new(cycle_mgr),
            net4g_controller,
            public_probe_fn: Mutex::new(Arc::new(|q, cid, proxy| {
                probe_public_youtube_analytics(q, cid, proxy)
            })),
            public_enrich_tracker: Arc::new(Mutex::new(PublicEnrichTracker::default())),
            collect_commands: Mutex::new(CollectCommandState::default()),
            native_tab_opener: Mutex::new(Arc::new(default_native_tab_opener)),
            native_fallback_policy: Mutex::new(native_policy),
        }
    }

    #[cfg(test)]
    pub fn set_native_tab_opener_for_tests(&self, opener: NativeTabOpenerFn) {
        if let Ok(mut guard) = self.native_tab_opener.lock() {
            *guard = opener;
        }
    }

    #[cfg(test)]
    pub fn set_native_fallback_policy_for_tests(&self, policy: NativeFallbackPolicy) {
        if let Ok(mut guard) = self.native_fallback_policy.lock() {
            *guard = policy;
        }
    }

    #[cfg(test)]
    pub fn is_native_fallback_inflight(&self, profile_id: &str) -> bool {
        self.collect_commands
            .lock()
            .map(|g| g.native_fallback_in_flight.contains(profile_id))
            .unwrap_or(false)
    }

    #[cfg(test)]
    pub fn record_extension_heartbeat_with_version_for_tests(&self, profile_id: &str, version: &str) {
        if let Ok(mut guard) = self.collect_commands.lock() {
            let now = Instant::now();
            guard
                .last_extension_heartbeat
                .insert(profile_id.to_string(), now);
            if let Some(clean_ver) = sanitize_semver_short(Some(version)) {
                guard
                    .last_extension_sw_version
                    .insert(profile_id.to_string(), clean_ver);
            }
            guard.last_sw_outdated_seen.remove(profile_id);
        }
    }

    #[cfg(test)]
    pub fn set_public_probe_for_tests(&self, probe: PublicProbeFn) {
        if let Ok(mut guard) = self.public_probe_fn.lock() {
            *guard = probe;
        }
    }

    #[cfg(test)]
    pub fn is_public_enrich_inflight(&self, profile_id: &str) -> bool {
        self.public_enrich_tracker
            .lock()
            .map(|g| g.in_flight.contains(profile_id))
            .unwrap_or(false)
    }

    #[cfg(test)]
    pub fn record_extension_heartbeat_for_tests(&self, profile_id: &str) {
        if let Ok(mut guard) = self.collect_commands.lock() {
            guard
                .last_extension_heartbeat
                .insert(profile_id.to_string(), Instant::now());
            guard
                .last_extension_sw_version
                .insert(profile_id.to_string(), COLLECTOR_VERSION.to_string());
            guard.last_sw_outdated_seen.remove(profile_id);
        }
    }

    #[cfg(test)]
    pub fn expire_collect_commands_for_tests(&self) {
        if let Ok(mut guard) = self.collect_commands.lock() {
            let past = Instant::now() - Duration::from_secs(1);
            for cmd in guard.pending.values_mut() {
                cmd.expires_at_instant = past;
            }
        }
    }

    /// Verifica apenas se existe processo vivo ou lockfile ativo do Chrome para o perfil
    /// (sem depender de heartbeat da extensão — obrigatório para `ProcessSingleton` seguro).
    pub fn is_browser_process_attached(&self, profile_id: &str, data_dir: &Path) -> bool {
        self.reconcile_dead_sessions();
        let has_active_session = self
            .active_sessions
            .lock()
            .map(|map| {
                map.get(profile_id)
                    .map(|sess| sess.browser.is_alive())
                    .unwrap_or(false)
            })
            .unwrap_or(false);
        if has_active_session {
            return true;
        }
        data_dir.is_dir() && is_chromium_lockfile_locked(data_dir)
    }

    /// Verifica se o navegador do perfil está aberto usando 3 sinais independentes (sem aninhar locks):
    /// 1) sessão ativa viva registrada no runtime;
    /// 2) lockfile do Chromium travado na pasta do perfil;
    /// 3) heartbeat recente (`< 45s`) da extensão MV3 via `GET /collect-command`.
    pub fn is_profile_browser_open(&self, profile_id: &str, data_dir: &Path) -> bool {
        if self.is_browser_process_attached(profile_id, data_dir) {
            return true;
        }
        self.collect_commands
            .lock()
            .map(|state| {
                state
                    .last_extension_heartbeat
                    .get(profile_id)
                    .map(|ts| ts.elapsed() < EXTENSION_HEARTBEAT_ALIVE_TTL)
                    .unwrap_or(false)
            })
            .unwrap_or(false)
    }

    /// Resolve o status honesto do Service Worker da extensão no perfil combinando heartbeat em memória,
    /// sinal `swOutdated` reportado pelo `content.js` e leitura passiva read-only de `Secure Preferences`.
    pub fn detect_extension_sw_state(&self, profile_id: &str, data_dir: &Path) -> (String, Option<String>) {
        let (hb_entry, hb_ver, outdated_entry) = self
            .collect_commands
            .lock()
            .map(|g| {
                (
                    g.last_extension_heartbeat.get(profile_id).copied(),
                    g.last_extension_sw_version.get(profile_id).cloned(),
                    g.last_sw_outdated_seen.get(profile_id).cloned(),
                )
            })
            .unwrap_or((None, None, None));

        if let Some((out_ts, out_ver)) = outdated_entry {
            if out_ts.elapsed() < SW_OUTDATED_SIGNAL_TTL {
                let hb_is_newer = hb_entry
                    .map(|hb_ts| hb_ts > out_ts && hb_ts.elapsed() < EXTENSION_HEARTBEAT_ALIVE_TTL)
                    .unwrap_or(false);
                if !hb_is_newer {
                    return (
                        "outdated_v1_fallback".to_string(),
                        out_ver.or_else(|| Some("1.0.0".to_string())),
                    );
                }
            }
        }

        if let Some(hb_ts) = hb_entry {
            if hb_ts.elapsed() < EXTENSION_HEARTBEAT_ALIVE_TTL {
                let ver = hb_ver.unwrap_or_else(|| "3.0.0".to_string());
                if is_semver_at_least(&ver, 3, 0) {
                    return ("active_v3".to_string(), Some(ver));
                }
                return ("outdated_v1_fallback".to_string(), Some(ver));
            }
        }

        let (pref_status, pref_ver) = inspect_chrome_secure_preferences_sw(data_dir);
        match pref_status.as_str() {
            "outdated_v1_fallback" => ("outdated_v1_fallback".to_string(), pref_ver),
            "not_detected" => ("not_detected".to_string(), None),
            "active_v3" => ("unknown".to_string(), pref_ver),
            _ => ("unknown".to_string(), None),
        }
    }

    fn update_native_fallback_snapshot_state(
        &self,
        profile_id: &str,
        sweep_status: &str,
        completed_at: Option<String>,
        sw_status: &str,
        sw_version: Option<String>,
        aborted_reason: Option<String>,
        steps_planned: usize,
        steps_completed: usize,
        started: Instant,
    ) -> Option<(LauncherSettings, AccountProfileRecord)> {
        let mut store = self.store.lock().ok()?;
        let existing_snap = store.get_profile(profile_id)?.analytics.clone();
        let mut snap = existing_snap.unwrap_or_else(|| ChannelAnalyticsSnapshot {
            collected_at: Utc::now().to_rfc3339(),
            source: "studio_extension".to_string(),
            ..Default::default()
        });
        snap.studio_sweep_status = Some(sweep_status.to_string());
        if let Some(done_iso) = completed_at {
            snap.studio_sweep_completed_at = Some(done_iso);
        }
        snap.collect_mode = Some("native_tab_fallback".to_string());
        snap.extension_sw_status = sanitize_extension_sw_status(Some(sw_status));
        snap.extension_sw_version = sanitize_semver_short(sw_version.as_deref());
        snap.expected_extension_version = Some(COLLECTOR_VERSION.to_string());

        let mut diag = snap.sweep_diagnostics.unwrap_or_default();
        diag.mode = Some("native_tab_fallback".to_string());
        if diag.collector_version.is_none() {
            diag.collector_version = Some(COLLECTOR_VERSION.to_string());
        }
        diag.steps_planned = Some(steps_planned as u32);
        diag.steps_completed = Some(steps_completed as u32);
        diag.aborted_reason = aborted_reason;
        diag.tab_restored = Some(false);
        diag.duration_ms = Some(started.elapsed().as_millis() as u64);
        snap.sweep_diagnostics = Some(sanitize_sweep_diagnostics(&diag));

        let updated = store.record_profile_analytics(profile_id, snap).ok()?;
        let settings = store.state().settings.clone();
        Some((settings, updated))
    }

    fn run_native_fallback_collect(
        self: &Arc<Self>,
        profile_id: String,
        data_dir: PathBuf,
        browser_exe: PathBuf,
        initial_channel_id: Option<String>,
        sw_status: String,
        sw_version: Option<String>,
        policy: NativeFallbackPolicy,
    ) {
        let _guard = NativeFallbackInFlightGuard {
            runtime: Arc::clone(self),
            profile_id: profile_id.clone(),
        };
        let started = Instant::now();
        let start_collected_at = {
            self.store
                .lock()
                .ok()
                .and_then(|s| s.get_profile(&profile_id).and_then(|p| p.analytics.as_ref().map(|a| a.collected_at.clone())))
                .unwrap_or_default()
        };

        let opener = match self.native_tab_opener.lock() {
            Ok(g) => g.clone(),
            Err(_) => {
                let _ = self.update_native_fallback_snapshot_state(
                    &profile_id,
                    "aborted",
                    Some(Utc::now().to_rfc3339()),
                    &sw_status,
                    sw_version,
                    Some("browser_closed".to_string()),
                    0,
                    0,
                    started,
                );
                return;
            }
        };

        let mut urls = build_native_fallback_urls(initial_channel_id.as_deref());
        let discovery_mode = initial_channel_id.is_none();
        let mut steps_completed = 0usize;
        let mut opener_failures = 0usize;
        let mut aborted_reason: Option<String> = None;

        let mut idx = 0usize;
        while idx < urls.len() && idx < policy.max_steps {
            if !self.is_browser_process_attached(&profile_id, &data_dir) {
                aborted_reason = Some("browser_closed".to_string());
                break;
            }
            let url = urls[idx].clone();
            if !is_allowed_native_studio_url(&url) {
                aborted_reason = Some("sensitive_url_redirect".to_string());
                break;
            }
            if opener(&browser_exe, &data_dir, &url).is_ok() {
                steps_completed += 1;
            } else {
                opener_failures += 1;
            }

            if discovery_mode && idx == 0 && urls.len() == 1 {
                if policy.discovery_wait_ms > 0 {
                    thread::sleep(Duration::from_millis(policy.discovery_wait_ms));
                }
                let discovered_cid = self
                    .store
                    .lock()
                    .ok()
                    .and_then(|s| {
                        s.get_profile(&profile_id)
                            .and_then(|p| p.analytics.as_ref())
                            .and_then(|a| a.channel_id.clone())
                    })
                    .filter(|cid| is_valid_youtube_channel_id(cid));
                if let Some(cid) = discovered_cid {
                    let followups: Vec<String> = build_native_fallback_urls(Some(&cid))
                        .into_iter()
                        .take(policy.max_steps.saturating_sub(1))
                        .collect();
                    urls.extend(followups);
                }
            }

            idx += 1;
            if idx < urls.len() && idx < policy.max_steps {
                let jitter = random_jitter_duration(policy.jitter_min_ms, policy.jitter_max_ms);
                if !jitter.is_zero() {
                    thread::sleep(jitter);
                }
                if policy.jitter_max_ms > 0 && url.contains("/explore") {
                    thread::sleep(Duration::from_millis(3_500));
                }
            }
        }

        if aborted_reason.is_none() && policy.post_step_settle_ms > 0 && steps_completed > 0 {
            thread::sleep(Duration::from_millis(policy.post_step_settle_ms));
            if !self.is_browser_process_attached(&profile_id, &data_dir) {
                aborted_reason = Some("browser_closed".to_string());
            }
        }

        let (final_collected_at, has_core_private) = self
            .store
            .lock()
            .ok()
            .and_then(|s| {
                s.get_profile(&profile_id)
                    .and_then(|p| p.analytics.as_ref())
                    .map(|a| {
                        let priv_ok = a.impressions_28d.is_some()
                            && a.ctr_28d_percent.is_some()
                            && a.avg_percentage_viewed_28d.is_some();
                        (a.collected_at.clone(), priv_ok)
                    })
            })
            .unwrap_or_default();

        let final_status = if aborted_reason.is_some() {
            "aborted"
        } else if steps_completed == 0 || opener_failures > 0 || sw_status == "not_detected" {
            "partial"
        } else if has_core_private || final_collected_at != start_collected_at {
            "completed"
        } else {
            "partial"
        };

        let planned = urls.len().min(policy.max_steps);
        if let Some((settings, updated_prof)) = self.update_native_fallback_snapshot_state(
            &profile_id,
            final_status,
            Some(Utc::now().to_rfc3339()),
            &sw_status,
            sw_version,
            aborted_reason,
            planned,
            steps_completed,
            started,
        ) {
            dispatch_videoforge_profile_event_async(&settings, "analytics_ingested", &updated_prof);
        }
    }

    /// Enfileira um comando seguro single-flight (`safe_studio_sweep`) para a extensão MV3 `v3+` OU
    /// dispara o Motor Nativo Fallback (`ProcessSingleton`) quando o SW do perfil estiver em `v1.0.0`/ausente.
    /// Estritamente loopback-only; nunca dispara Playwright/CDP nem expõe PII/tokens.
    pub fn enqueue_browser_collect_command(
        self: &Arc<Self>,
        profile_id: &str,
        force: bool,
        reason: Option<&str>,
    ) -> Result<CollectNowResponseDto, CollectCommandError> {
        let clean_id = profile_id.trim();
        if clean_id.is_empty()
            || clean_id.contains("..")
            || validate_profile_id(clean_id).is_err()
        {
            return Err(CollectCommandError::InvalidProfileId(
                "Identificador de perfil inválido.".to_string(),
            ));
        }

        let _sanitized_reason = sanitize_collect_reason(reason);

        let (data_dir, browser_exe, known_channel_id, sweep_running_recently) = {
            let store = self
                .store
                .lock()
                .map_err(|_| CollectCommandError::Internal("Falha ao acessar catálogo.".to_string()))?;
            let prof = store.get_profile(clean_id).ok_or_else(|| {
                CollectCommandError::ProfileNotFound(format!("Perfil '{clean_id}' não encontrado."))
            })?;
            let dir = if !prof.data_dir.trim().is_empty() {
                PathBuf::from(&prof.data_dir)
            } else {
                PathBuf::from(&store.state().settings.data_root)
                    .join("profiles")
                    .join(&prof.id)
            };
            let browser_bin = PathBuf::from(&store.state().settings.browser_executable);
            let known_cid = prof
                .analytics
                .as_ref()
                .and_then(|a| a.channel_id.as_deref())
                .filter(|cid| is_valid_youtube_channel_id(cid))
                .map(|cid| cid.trim().to_string());
            let running_recent = prof
                .analytics
                .as_ref()
                .map(|a| {
                    let is_run = matches!(
                        a.studio_sweep_status.as_deref(),
                        Some("running") | Some("sweeping")
                    );
                    if !is_run {
                        return false;
                    }
                    chrono::DateTime::parse_from_rfc3339(a.collected_at.trim())
                        .map(|dt| {
                            let age = Utc::now()
                                .signed_duration_since(dt.with_timezone(&Utc))
                                .num_seconds();
                            (0..=ACTIVE_SWEEP_COALESCE_WINDOW_SECS).contains(&age)
                        })
                        .unwrap_or(false)
                })
                .unwrap_or(false);
            (dir, browser_bin, known_cid, running_recent)
        };

        let now_utc = Utc::now();
        let queued_at_iso = now_utc.to_rfc3339();
        let (sw_status, sw_version) = self.detect_extension_sw_state(clean_id, &data_dir);

        if !self.is_profile_browser_open(clean_id, &data_dir) {
            return Ok(CollectNowResponseDto {
                accepted: false,
                status: "profile_not_open".to_string(),
                command_id: None,
                profile_id: clean_id.to_string(),
                queued_at: queued_at_iso,
                expires_at: None,
                message: "Perfil fechado no navegador. Abra o perfil no Painel Antidetect para iniciar a coleta segura.".to_string(),
                extension_sw_status: sw_status,
                collect_mode: "passive".to_string(),
                extension_sw_version: sw_version,
                expected_extension_version: COLLECTOR_VERSION.to_string(),
            });
        }

        // Ramo A: SW MV3 v3+ com heartbeat vivo -> fila de comando segura (aba visível + auto-fechamento)
        if sw_status == "active_v3" {
            let now_inst = Instant::now();
            let mut guard = self
                .collect_commands
                .lock()
                .map_err(|_| CollectCommandError::Internal("Falha ao acessar fila de coleta.".to_string()))?;

            guard.pending.retain(|_, cmd| cmd.expires_at_instant > now_inst);

            if let Some(existing) = guard.pending.get(clean_id) {
                return Ok(CollectNowResponseDto {
                    accepted: true,
                    status: "already_running".to_string(),
                    command_id: Some(existing.payload.command_id.clone()),
                    profile_id: clean_id.to_string(),
                    queued_at: existing.payload.issued_at.clone(),
                    expires_at: Some(existing.payload.expires_at.clone()),
                    message: "Já existe uma coleta segura pendente ou em andamento para este perfil.".to_string(),
                    extension_sw_status: sw_status,
                    collect_mode: "mv3_visible_tab".to_string(),
                    extension_sw_version: sw_version,
                    expected_extension_version: COLLECTOR_VERSION.to_string(),
                });
            }

            if sweep_running_recently {
                return Ok(CollectNowResponseDto {
                    accepted: true,
                    status: "already_running".to_string(),
                    command_id: None,
                    profile_id: clean_id.to_string(),
                    queued_at: queued_at_iso,
                    expires_at: None,
                    message: "A extensão MV3 já está executando uma varredura segura neste perfil.".to_string(),
                    extension_sw_status: sw_status,
                    collect_mode: "mv3_visible_tab".to_string(),
                    extension_sw_version: sw_version,
                    expected_extension_version: COLLECTOR_VERSION.to_string(),
                });
            }

            if !force {
                if let Some(last) = guard.last_enqueued_at.get(clean_id) {
                    if last.elapsed() < COLLECT_COOLDOWN_NON_FORCE {
                        return Ok(CollectNowResponseDto {
                            accepted: false,
                            status: "cooldown".to_string(),
                            command_id: None,
                            profile_id: clean_id.to_string(),
                            queued_at: queued_at_iso,
                            expires_at: None,
                            message: "Coleta recente concluída; aguarde a janela de cooldown ou envie force=true.".to_string(),
                            extension_sw_status: sw_status,
                            collect_mode: "mv3_visible_tab".to_string(),
                            extension_sw_version: sw_version,
                            expected_extension_version: COLLECTOR_VERSION.to_string(),
                        });
                    }
                }
            }

            let command_id = format!("cmd-{}", Uuid::new_v4());
            let expires_utc = now_utc + chrono::Duration::seconds(COLLECT_COMMAND_TTL.as_secs() as i64);
            let expires_at_iso = expires_utc.to_rfc3339();
            let payload = CollectCommandPayload {
                command_id: command_id.clone(),
                action: "safe_studio_sweep".to_string(),
                force,
                issued_at: queued_at_iso.clone(),
                expires_at: expires_at_iso.clone(),
                known_channel_id,
            };

            guard.pending.insert(
                clean_id.to_string(),
                PendingCollectCommand {
                    payload,
                    expires_at_instant: now_inst + COLLECT_COMMAND_TTL,
                },
            );
            guard.last_enqueued_at.insert(clean_id.to_string(), now_inst);

            return Ok(CollectNowResponseDto {
                accepted: true,
                status: "queued".to_string(),
                command_id: Some(command_id),
                profile_id: clean_id.to_string(),
                queued_at: queued_at_iso,
                expires_at: Some(expires_at_iso),
                message: "Comando de coleta segura enfileirado para a extensão MV3.".to_string(),
                extension_sw_status: sw_status,
                collect_mode: "mv3_visible_tab".to_string(),
                extension_sw_version: sw_version,
                expected_extension_version: COLLECTOR_VERSION.to_string(),
            });
        }

        // Ramo B: SW congelado em v1.0.0 / ausente / sem heartbeat v3+ -> Motor Nativo Fallback (ProcessSingleton)
        if !self.is_browser_process_attached(clean_id, &data_dir) {
            return Ok(CollectNowResponseDto {
                accepted: false,
                status: "profile_not_open".to_string(),
                command_id: None,
                profile_id: clean_id.to_string(),
                queued_at: queued_at_iso,
                expires_at: None,
                message: "Processo do Chrome não detectado para envio seguro de abas nativas.".to_string(),
                extension_sw_status: sw_status,
                collect_mode: "passive".to_string(),
                extension_sw_version: sw_version,
                expected_extension_version: COLLECTOR_VERSION.to_string(),
            });
        }

        let policy = self
            .native_fallback_policy
            .lock()
            .map(|p| *p)
            .unwrap_or_else(|_| NativeFallbackPolicy::production());

        {
            let mut guard = self
                .collect_commands
                .lock()
                .map_err(|_| CollectCommandError::Internal("Falha ao acessar fila nativa.".to_string()))?;

            if guard.native_fallback_in_flight.contains(clean_id) {
                return Ok(CollectNowResponseDto {
                    accepted: true,
                    status: "native_fallback_running".to_string(),
                    command_id: None,
                    profile_id: clean_id.to_string(),
                    queued_at: queued_at_iso,
                    expires_at: None,
                    message: "Coleta nativa segura (ProcessSingleton) já está em andamento neste perfil.".to_string(),
                    extension_sw_status: sw_status,
                    collect_mode: "native_tab_fallback".to_string(),
                    extension_sw_version: sw_version,
                    expected_extension_version: COLLECTOR_VERSION.to_string(),
                });
            }

            if let Some(last_done) = guard.last_native_fallback_finished_at.get(clean_id) {
                let elapsed = last_done.elapsed();
                if !force && elapsed < Duration::from_secs(policy.cooldown_non_force_secs) {
                    return Ok(CollectNowResponseDto {
                        accepted: false,
                        status: "cooldown".to_string(),
                        command_id: None,
                        profile_id: clean_id.to_string(),
                        queued_at: queued_at_iso,
                        expires_at: None,
                        message: "Coleta nativa recente concluída; aguarde o cooldown ou envie force=true.".to_string(),
                        extension_sw_status: sw_status,
                        collect_mode: "native_tab_fallback".to_string(),
                        extension_sw_version: sw_version,
                        expected_extension_version: COLLECTOR_VERSION.to_string(),
                    });
                }
                if force && elapsed < Duration::from_secs(policy.anti_flood_min_gap_secs) {
                    return Ok(CollectNowResponseDto {
                        accepted: false,
                        status: "cooldown".to_string(),
                        command_id: None,
                        profile_id: clean_id.to_string(),
                        queued_at: queued_at_iso,
                        expires_at: None,
                        message: "Proteção anti-flood ativa; aguarde alguns segundos antes de disparar novas abas nativas.".to_string(),
                        extension_sw_status: sw_status,
                        collect_mode: "native_tab_fallback".to_string(),
                        extension_sw_version: sw_version,
                        expected_extension_version: COLLECTOR_VERSION.to_string(),
                    });
                }
            }

            guard.native_fallback_in_flight.insert(clean_id.to_string());
        }

        let command_id = format!("native-{}", Uuid::new_v4());
        let expires_utc = now_utc + chrono::Duration::seconds(COLLECT_COMMAND_TTL.as_secs() as i64);
        let expires_at_iso = expires_utc.to_rfc3339();
        let _ = self.update_native_fallback_snapshot_state(
            clean_id,
            "running",
            None,
            &sw_status,
            sw_version.clone(),
            None,
            if known_channel_id.is_some() {
                policy.max_steps
            } else {
                1
            },
            0,
            Instant::now(),
        );

        let rt_clone = Arc::clone(self);
        let pid_clone = clean_id.to_string();
        let sw_clone = sw_status.clone();
        let ver_clone = sw_version.clone();
        thread::spawn(move || {
            rt_clone.run_native_fallback_collect(
                pid_clone,
                data_dir,
                browser_exe,
                known_channel_id,
                sw_clone,
                ver_clone,
                policy,
            );
        });

        let msg = if sw_status == "not_detected" {
            "Extensão não detectada no perfil; sequência nativa segura iniciada via Chrome ProcessSingleton."
        } else {
            "Service Worker da extensão congelado em v1/antigo; sequência nativa segura iniciada via Chrome ProcessSingleton."
        };

        Ok(CollectNowResponseDto {
            accepted: true,
            status: "native_fallback_started".to_string(),
            command_id: Some(command_id),
            profile_id: clean_id.to_string(),
            queued_at: queued_at_iso,
            expires_at: Some(expires_at_iso),
            message: msg.to_string(),
            extension_sw_status: sw_status,
            collect_mode: "native_tab_fallback".to_string(),
            extension_sw_version: sw_version,
            expected_extension_version: COLLECTOR_VERSION.to_string(),
        })
    }

    /// Consome atomicamente (consume-once) um comando pendente para a extensão MV3 do perfil,
    /// autenticando `X-Antidetect-Analytics-Token` em tempo constante e registrando heartbeat leve.
    pub fn claim_browser_collect_command(
        &self,
        profile_id: &str,
        provided_token: Option<&str>,
        collector_version_header: Option<&str>,
    ) -> Result<CollectCommandPollResponseDto, CollectCommandError> {
        let clean_id = profile_id.trim();
        if clean_id.is_empty()
            || clean_id.contains("..")
            || validate_profile_id(clean_id).is_err()
        {
            return Err(CollectCommandError::InvalidProfileId(
                "Identificador de perfil inválido.".to_string(),
            ));
        }

        let clean_token = provided_token.map(str::trim).unwrap_or("");
        if clean_token.is_empty() {
            return Err(CollectCommandError::Unauthorized(
                "Cabeçalho X-Antidetect-Analytics-Token obrigatório.".to_string(),
            ));
        }

        let expected_token = {
            let store = self
                .store
                .lock()
                .map_err(|_| CollectCommandError::Internal("Falha ao acessar catálogo.".to_string()))?;
            let prof = store.get_profile(clean_id).ok_or_else(|| {
                CollectCommandError::ProfileNotFound(format!("Perfil '{clean_id}' não encontrado."))
            })?;
            prof.analytics_token.trim().to_string()
        };

        if !constant_time_token_eq(clean_token, &expected_token) {
            return Err(CollectCommandError::Unauthorized(
                "Token X-Antidetect-Analytics-Token inválido para este perfil.".to_string(),
            ));
        }

        let observed_ver =
            sanitize_semver_short(collector_version_header).unwrap_or_else(|| "3.0.0".to_string());
        let now_inst = Instant::now();
        let mut guard = self
            .collect_commands
            .lock()
            .map_err(|_| CollectCommandError::Internal("Falha ao acessar fila de coleta.".to_string()))?;

        guard
            .last_extension_heartbeat
            .insert(clean_id.to_string(), now_inst);
        guard
            .last_extension_sw_version
            .insert(clean_id.to_string(), observed_ver.clone());
        if is_semver_at_least(&observed_ver, 3, 1) {
            guard.last_sw_outdated_seen.remove(clean_id);
        }

        match guard.pending.remove(clean_id) {
            Some(entry) if entry.expires_at_instant > now_inst => Ok(CollectCommandPollResponseDto {
                has_command: true,
                command: Some(entry.payload),
                expected_extension_version: COLLECTOR_VERSION.to_string(),
            }),
            _ => Ok(CollectCommandPollResponseDto {
                has_command: false,
                command: None,
                expected_extension_version: COLLECTOR_VERSION.to_string(),
            }),
        }
    }

    /// Monta a projeção sanitizada para `GET /api/integration/channels` enriquecendo cada perfil com
    /// `extensionSwStatus`, `collectMode`, `extensionSwVersion` e `expectedExtensionVersion` sem aninhar locks.
    pub fn list_integration_channels(&self) -> Result<Vec<IntegrationChannelRecord>, String> {
        let profiles_with_dirs: Vec<(AccountProfileRecord, PathBuf)> = {
            let store = self
                .store
                .lock()
                .map_err(|_| "Erro ao ler catálogo.".to_string())?;
            let data_root = store.state().settings.data_root.clone();
            store
                .state()
                .profiles
                .iter()
                .map(|p| {
                    let dir = if !p.data_dir.trim().is_empty() {
                        PathBuf::from(&p.data_dir)
                    } else {
                        PathBuf::from(&data_root).join("profiles").join(&p.id)
                    };
                    (p.clone(), dir)
                })
                .collect()
        };

        let in_flight_set: HashSet<String> = self
            .collect_commands
            .lock()
            .map(|g| g.native_fallback_in_flight.clone())
            .unwrap_or_default();

        let mut out = Vec::with_capacity(profiles_with_dirs.len());
        for (prof, dir) in profiles_with_dirs {
            let mut rec = sanitize_profile_for_integration(&prof);
            if let Some(ref mut an) = rec.analytics {
                let (sw_status, sw_ver) = self.detect_extension_sw_state(&prof.id, &dir);
                an.extension_sw_status = sanitize_extension_sw_status(Some(&sw_status))
                    .or_else(|| an.extension_sw_status.clone());
                an.extension_sw_version = sw_ver.or_else(|| an.extension_sw_version.clone());
                an.expected_extension_version = Some(COLLECTOR_VERSION.to_string());
                if in_flight_set.contains(&prof.id) {
                    an.collect_mode = Some("native_tab_fallback".to_string());
                } else if an.collect_mode.is_none() {
                    an.collect_mode = Some(if sw_status == "active_v3" {
                        "mv3_visible_tab".to_string()
                    } else {
                        "passive".to_string()
                    });
                }
            }
            out.push(rec);
        }
        Ok(out)
    }

    pub fn net4g_controller(&self) -> &Arc<Net4GSwitchController> {
        &self.net4g_controller
    }

    pub fn store(&self) -> &Mutex<ProfileCatalogStore> {
        &self.store
    }

    pub fn reconcile_dead_sessions(&self) {
        if let Ok(mut map) = self.active_sessions.lock() {
            let dead_ids: Vec<String> = map
                .iter()
                .filter_map(|(id, sess)| {
                    if !sess.browser.is_alive() {
                        Some(id.clone())
                    } else {
                        None
                    }
                })
                .collect();

            for id in dead_ids {
                if let Some(dead) = map.remove(&id) {
                    dead.heartbeat_stop.store(true, Ordering::SeqCst);
                }
            }
        }
    }

    pub fn list_active_sessions(&self) -> Vec<ActiveSessionDto> {
        self.reconcile_dead_sessions();
        let Ok(map) = self.active_sessions.lock() else {
            return Vec::new();
        };
        map.iter()
            .map(|(id, sess)| ActiveSessionDto {
                profile_id: id.clone(),
                group_id: sess.group_id.clone(),
                pid: sess.browser.pid(),
                opened_at: sess.opened_at.clone(),
                egress_ip: sess.egress_ip.clone(),
            })
            .collect()
    }

    pub fn last_network_snapshot(&self) -> NetworkProbeSnapshot {
        self.last_network
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| (self.probe_fn)(None))
    }

    pub fn refresh_network(&self) -> NetworkProbeSnapshot {
        let snap = (self.probe_fn)(None);
        if let Ok(mut guard) = self.last_network.lock() {
            *guard = snap.clone();
        }
        snap
    }

    pub fn probe_group_network(&self, group_id: &str) -> Result<NetworkProbeSnapshot, String> {
        let proxy_cfg = {
            let store = self
                .store
                .lock()
                .map_err(|_| "Falha ao ler catálogo.".to_string())?;
            store.group_proxy(group_id)
        };
        let snap = (self.probe_fn)(Some(&proxy_cfg));
        if let Some(ref ip) = snap.egress_ip {
            if let Ok(mut store) = self.store.lock() {
                let _ = store.record_group_ip(group_id, ip);
            }
        }
        if group_id == "net-a" && !proxy_cfg.is_explicit_proxy() {
            if let Ok(mut guard) = self.last_network.lock() {
                *guard = snap.clone();
            }
        }
        Ok(snap)
    }

    pub fn open_profile(
        &self,
        profile_id: &str,
        force_same_ip: bool,
    ) -> Result<ActiveSessionDto, String> {
        let _tx = self
            .tx_lock
            .lock()
            .map_err(|_| "Falha de sincronização transacional.".to_string())?;
        self.reconcile_dead_sessions();

        // Se o Modo Ciclo 4G estiver em andamento, toda abertura DEVE passar por `open_current_cycle_profile`
        // para registrar `used_ipv4s`/`used_ipv6_prefixes` e impedir reuso de IP ou pulo da fila (`F-03.1`)!
        if let Ok(cycle) = self.cycle_manager.lock() {
            let stg = cycle.stage();
            if !matches!(stg, CycleStage::Idle | CycleStage::Completed) {
                return Err(
                    "BLOQUEIO DO CICLO 4G ATIVO: Há um Ciclo 4G em andamento! Use o painel 'Ciclo 4G' (ou o botão da conta da vez) para registrar o IP inédito na fila, ou encerre o ciclo antes de abrir perfis avulsos."
                        .to_string(),
                );
            }
        }

        let (profile, settings, proxy_cfg, block_same_ip) = {
            let store = self
                .store
                .lock()
                .map_err(|_| "Falha ao acessar catálogo local.".to_string())?;
            let prof = store
                .get_profile(profile_id)
                .cloned()
                .ok_or_else(|| format!("Perfil '{profile_id}' não encontrado."))?;
            let settings = store.state().settings.clone();
            let proxy_cfg = store.group_proxy(&prof.group_id);
            let block_same_ip = settings.block_cross_group_same_ip;
            (prof, settings, proxy_cfg, block_same_ip)
        };

        let uses_explicit_proxy = proxy_cfg.is_explicit_proxy();

        // 1. Verifica sessões abertas
        {
            let map = self
                .active_sessions
                .lock()
                .map_err(|_| "Falha ao consultar sessões ativas.".to_string())?;
            if let Some(existing) = map.get(profile_id) {
                return Err(format!(
                    "Este perfil já está aberto (PID {}).",
                    existing.browser.pid()
                ));
            }
            if !uses_explicit_proxy {
                if let Some((_, other_sess)) = map
                    .iter()
                    .find(|(_, sess)| sess.group_id != profile.group_id && !sess.uses_explicit_proxy)
                {
                    return Err(format!(
                        "BLOQUEIO DE ISOLAMENTO: Há um perfil aberto em '{}' usando a rede do sistema (PID {}). Feche-o ou configure uma Proxy dedicada na linha '{}' antes de abrir.",
                        group_label_pt(&other_sess.group_id),
                        other_sess.browser.pid(),
                        group_label_pt(&profile.group_id)
                    ));
                }
            }
        }

        // 2. Verifica executável do navegador
        let browser_path = PathBuf::from(&settings.browser_executable);
        if !browser_path.is_file() {
            return Err(format!(
                "Navegador não encontrado em '{}'. Clique na engrenagem (⚙) no canto inferior esquerdo e configure o caminho do chrome.exe.",
                settings.browser_executable
            ));
        }

        // 3. Sonda o IP de saída desta linha
        let net = (self.probe_fn)(Some(&proxy_cfg));
        if !uses_explicit_proxy {
            if let Ok(mut guard) = self.last_network.lock() {
                *guard = net.clone();
            }
        }
        let Some(current_ip) = net.egress_ip.clone() else {
            return Err(format!(
                "ABERTURA BLOQUEADA (Fail-Closed): {}",
                net.message
            ));
        };

        // 4. Guarda anti-mistura de IP entre linhas distintas
        if block_same_ip && !force_same_ip {
            let conflict = {
                let store = self
                    .store
                    .lock()
                    .map_err(|_| "Falha ao verificar histórico de IP.".to_string())?;
                store.find_conflicting_group_for_ip(&profile.group_id, &current_ip)
            };
            if let Some(other_group) = conflict {
                return Err(format!(
                    "ALERTA DE MESMO IP ENTRE LINHAS: O IP de saída atual ({current_ip}) é idêntico ao usado em '{}'! Configure sua Proxy Brasileira ou ligue a VPN exclusiva de '{}' antes de abrir este perfil.",
                    group_label_pt(&other_group),
                    group_label_pt(&profile.group_id)
                ));
            }
        }

        // 4b. Se o Modo 4G físico estiver ativo, valida no milissegundo anterior ao spawn
        // (mesmo em linhas com Proxy configurada — `F-03.2`) que o cabo Ethernet continua desligado
        // e o Wi-Fi continua exclusivamente no S24+ (Fail-Closed R-4G-06).
        let is_4g_mode_active = self.net4g_controller.is_active();
        if is_4g_mode_active {
            self.ensure_strict_4g_preflight_unlocked(&settings)?;
            if !uses_explicit_proxy
                && settings.blocked_home_ips.iter().any(|b| b.trim() == current_ip)
            {
                return Err(format!(
                    "BLOQUEIO ANTI-VAZAMENTO: O IP de saída atual ({current_ip}) consta na sua lista de IPs residenciais proibidos!"
                ));
            }
        }

        let dto = self.spawn_and_register_profile_session(
            &profile,
            &settings,
            Some(&proxy_cfg),
            &current_ip,
            is_4g_mode_active && !uses_explicit_proxy,
        )?;

        let opened_profile = if let Ok(mut store) = self.store.lock() {
            let _ = store.record_profile_opened(&profile.id, &current_ip);
            store
                .get_profile(&profile.id)
                .cloned()
                .unwrap_or_else(|| profile.clone())
        } else {
            profile.clone()
        };

        dispatch_videoforge_profile_event_async(&settings, "profile_opened", &opened_profile);

        Ok(dto)
    }

    fn spawn_and_register_profile_session(
        &self,
        profile: &AccountProfileRecord,
        settings: &LauncherSettings,
        proxy_cfg: Option<&GroupProxyConfig>,
        current_ip: &str,
        protect_direct_webrtc: bool,
    ) -> Result<ActiveSessionDto, String> {
        let browser_path = PathBuf::from(&settings.browser_executable);
        if !browser_path.is_file() {
            return Err(format!(
                "Navegador não encontrado em '{}'. Clique na engrenagem (⚙) e configure o caminho do chrome.exe.",
                settings.browser_executable
            ));
        }

        // Pasta exclusiva com ACL do Windows e checagem de lockfile externo
        let profiles_root = PathBuf::from(&settings.data_root).join("profiles");
        let allocated = allocate_profile_data_dir(&profiles_root, &profile.id)
            .map_err(|e| format!("Falha ao proteger pasta isolada do perfil: {e}"))?;
        check_chromium_singleton_lock(&allocated.path)
            .map_err(|e| format!("Pasta do navegador em uso externo: {e}"))?;
        if is_chromium_lockfile_locked(&allocated.path) {
            return Err(
                "Esta pasta de perfil já está aberta em uma janela do Chrome. Feche a janela existente antes de reabrir."
                    .to_string(),
            );
        }

        // Grava página inicial + ícone .ico exclusivo na cor deste perfil e mantém a extensão passiva MV3 atualizada no disco
        let (banner_url, profile_ico_path) = write_profile_banner_and_icons(profile, current_ip)?;
        let _ = write_profile_analytics_extension(profile, &allocated.path);

        let mut args = vec![
            format!("--user-data-dir={}", allocated.path.display()),
            "--no-first-run".to_string(),
            "--no-default-browser-check".to_string(),
            "--disable-sync".to_string(),
            "--lang=pt-BR".to_string(),
            format!("--window-size={},{}", profile.window_width, profile.window_height),
        ];

        let uses_explicit_proxy = proxy_cfg.map(GroupProxyConfig::is_explicit_proxy).unwrap_or(false);
        if let Some(proxy_arg) = proxy_cfg.and_then(GroupProxyConfig::chromium_proxy_server_arg) {
            args.push(format!("--proxy-server={proxy_arg}"));
            args.push("--proxy-bypass-list=<-loopback>".to_string());
            args.push("--webrtc-ip-handling-policy=disable_non_proxied_udp".to_string());
        } else if protect_direct_webrtc {
            args.push("--webrtc-ip-handling-policy=default_public_interface_only".to_string());
        }

        args.push(banner_url);
        if settings.auto_open_studio_on_profile_open {
            args.push("https://studio.youtube.com".to_string());
        }

        let browser = Arc::new(spawn_isolated_browser(
            &profile.id,
            &browser_path,
            &allocated.path,
            &args,
        )?);
        let pid = browser.pid();
        apply_window_icon_async(pid, profile_ico_path);

        let lock_guard = match self.lock_manager.acquire(&profile.id, &allocated.path, pid) {
            Ok(g) => g,
            Err(err) => {
                browser.close_gracefully(Duration::from_millis(500));
                return Err(format!(
                    "Não foi possível travar a pasta exclusiva do perfil: {err}"
                ));
            }
        };

        let heartbeat_stop = Arc::new(AtomicBool::new(false));
        {
            let hb_stop = heartbeat_stop.clone();
            let hb_browser = browser.clone();
            let hb_dir = allocated.path.clone();
            let hb_nonce = lock_guard.nonce();
            let hb_mgr = self.lock_manager.clone();
            thread::spawn(move || {
                while !hb_stop.load(Ordering::SeqCst) {
                    if !hb_browser.is_alive() {
                        let _ = hb_mgr.release(&hb_dir, hb_nonce);
                        break;
                    }
                    let _ = hb_mgr.heartbeat(&hb_dir, hb_nonce);
                    thread::sleep(Duration::from_secs(2));
                }
            });
        }

        let opened_at = Utc::now().to_rfc3339();
        let dto = ActiveSessionDto {
            profile_id: profile.id.clone(),
            group_id: profile.group_id.clone(),
            pid,
            opened_at: opened_at.clone(),
            egress_ip: current_ip.to_string(),
        };

        if let Ok(mut map) = self.active_sessions.lock() {
            map.insert(
                profile.id.clone(),
                ActiveSession {
                    group_id: profile.group_id.clone(),
                    uses_explicit_proxy,
                    opened_at,
                    egress_ip: current_ip.to_string(),
                    browser,
                    heartbeat_stop,
                    _lock_guard: lock_guard,
                },
            );
        }

        // Se o Supabase estiver ativo, garante o canal cadastrado em segundo plano na abertura do perfil
        if settings.supabase.enabled && settings.supabase.is_configured() {
            let supa_cfg = settings.supabase.clone();
            let prof_clone = profile.clone();
            thread::spawn(move || {
                let snap = prof_clone.analytics.clone().unwrap_or_else(|| {
                    crate::analytics::ChannelAnalyticsSnapshot {
                        collected_at: Utc::now().to_rfc3339(),
                        source: "profile_open".to_string(),
                        channel_handle: if prof_clone.channel_handle.trim().is_empty() {
                            None
                        } else {
                            Some(prof_clone.channel_handle.clone())
                        },
                        channel_title: Some(prof_clone.display_name.clone()),
                        ..Default::default()
                    }
                });
                let _ = crate::analytics::sync_snapshot_to_supabase(&supa_cfg, &prof_clone, &snap);
            });
        }

        Ok(dto)
    }

    fn close_all_sessions_unlocked(&self) {
        let all_ids: Vec<String> = self
            .active_sessions
            .lock()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        for id in all_ids {
            let _ = self.close_profile_unlocked(&id);
        }
    }

    pub fn close_all_sessions(&self) {
        let _tx = self.tx_lock.lock().ok();
        self.close_all_sessions_unlocked();
    }

    fn fallback_settings() -> LauncherSettings {
        LauncherSettings {
            browser_executable: String::new(),
            ffmpeg_executable: String::new(),
            data_root: String::new(),
            block_cross_group_same_ip: true,
            blocked_home_ips: Vec::new(),
            adb_executable: "adb".to_string(),
            airplane_hold_seconds: 15,
            preferred_4g_wifi_profile: "s24 plus".to_string(),
            auto_switch_network_on_4g: true,
            restore_ethernet_on_stop_4g: true,
            auto_open_studio_on_profile_open: true,
            supabase: SupabaseConfig::default(),
            videoforge_webhook_enabled: true,
            videoforge_webhook_url: "http://127.0.0.1:8000/api/v1/antidetect/webhook/profile-event"
                .to_string(),
            videoforge_webhook_secret: String::new(),
        }
    }

    fn ensure_strict_4g_preflight_unlocked(&self, settings: &LauncherSettings) -> Result<(), String> {
        let iso = self.net4g_controller.verify_strict_4g_isolation_or_heal(
            &settings.preferred_4g_wifi_profile,
            false,
        );
        if let Some(viol) = iso.violation_reason {
            if let Ok(mut cycle) = self.cycle_manager.lock() {
                let _ = cycle.enforce_physical_isolation_violation(viol.clone(), settings);
            }
            return Err(viol);
        }
        if !iso.ethernet_physically_disabled {
            let msg = "BLOQUEIO FÍSICO (Fail-Closed): O cabo de rede Ethernet ainda está habilitado! Desligue o cabo clicando em 'Ligar 4G' antes de abrir o perfil.".to_string();
            if let Ok(mut cycle) = self.cycle_manager.lock() {
                let _ = cycle.enforce_physical_isolation_violation(msg.clone(), settings);
            }
            return Err(msg);
        }
        if !iso.connected_to_target_hotspot {
            let target_lbl = iso
                .resolved_target_profile
                .as_deref()
                .unwrap_or(&settings.preferred_4g_wifi_profile);
            let msg = format!(
                "BLOQUEIO FAIL-CLOSED: O PC não está conectado especificamente ao Wi-Fi 4G '{}' (SSID atual: {:?}). Ligue o Roteador Wi-Fi no S24+ antes de abrir o navegador.",
                target_lbl, iso.connected_wifi_ssid
            );
            return Err(msg);
        }
        Ok(())
    }

    fn reconcile_cycle_with_physical_4g(
        &self,
        mut dto: CycleStatusDto,
        settings: &LauncherSettings,
        attempt_reconnect: bool,
    ) -> CycleStatusDto {
        if self.net4g_controller.is_active() {
            let iso = self.net4g_controller.verify_strict_4g_isolation_or_heal(
                &settings.preferred_4g_wifi_profile,
                attempt_reconnect,
            );
            let violation_msg = if let Some(viol) = iso.violation_reason.clone() {
                Some(viol)
            } else if !iso.ethernet_physically_disabled {
                Some("BLOQUEIO FÍSICO: O cabo de rede Ethernet não está desativado.".to_string())
            } else if !iso.connected_to_target_hotspot
                && (dto.stage == CycleStage::ReadyToOpen || dto.approved_ipv4.is_some())
            {
                let target_lbl = iso
                    .resolved_target_profile
                    .as_deref()
                    .unwrap_or(&settings.preferred_4g_wifi_profile);
                Some(format!(
                    "Aguardando conexão exclusiva no Wi-Fi '{}' (roteador 4G em Modo Avião ou associando).",
                    target_lbl
                ))
            } else {
                None
            };

            if let Some(msg) = violation_msg {
                if let Ok(mut cycle) = self.cycle_manager.lock() {
                    dto = cycle.enforce_physical_isolation_violation(msg, settings);
                }
            }
            PostingCycleManager::enrich_dto_with_net4g(dto, &iso)
        } else {
            let snap = self
                .net4g_controller
                .status_snapshot(&settings.preferred_4g_wifi_profile);
            PostingCycleManager::enrich_dto_with_net4g(dto, &snap)
        }
    }

    pub fn net4g_status(&self) -> Net4GSwitchStatusDto {
        let preferred = self
            .store
            .lock()
            .map(|s| s.state().settings.preferred_4g_wifi_profile.clone())
            .unwrap_or_else(|_| "s24 plus".to_string());
        self.net4g_controller.status_snapshot(&preferred)
    }

    /// Botão direto 1-clique: desliga o cabo Ethernet do PC, trava Wi-Fis residenciais em manual
    /// e conecta especificamente no perfil salvo do S24+ (`"s24 plus"` -> `"S24+ de Brenda"`).
    pub fn enable_4g_network_mode(
        &self,
        override_profile: Option<String>,
    ) -> Result<Net4GSwitchStatusDto, String> {
        let _tx = self
            .tx_lock
            .lock()
            .map_err(|_| "Falha de sincronização transacional.".to_string())?;
        self.reconcile_dead_sessions();
        let has_active = !self.list_active_sessions().is_empty();
        if has_active {
            return Err(Net4GError::ActiveBrowserSessionsOpen.to_string());
        }

        let preferred_query = {
            let mut store = self
                .store
                .lock()
                .map_err(|_| "Falha ao acessar catálogo local.".to_string())?;
            if let Some(raw_override) = override_profile {
                let trimmed = raw_override.trim().to_string();
                if !trimmed.is_empty() {
                    store
                        .update_net4g_preferences(Some(trimmed), None, None)
                        .map_err(|e| e.to_string())?;
                }
            }
            store.state().settings.preferred_4g_wifi_profile.clone()
        };

        let pre_home_ip = if !self.net4g_controller.is_active()
            && self
                .net4g_controller
                .is_on_wired_home_network_before_switch(&preferred_query)
        {
            (self.probe_fn)(None).egress_ip
        } else {
            None
        };

        let live_active = !self.list_active_sessions().is_empty();
        let status = self
            .net4g_controller
            .enable_4g_mode(&preferred_query, live_active)
            .map_err(|e| e.to_string())?;

        let post_net = self.refresh_network();
        if let Some(home_ip) = pre_home_ip {
            if post_net.egress_ip.as_deref() != Some(home_ip.as_str())
                || !status.connected_to_target_hotspot
            {
                if let Ok(mut store) = self.store.lock() {
                    let _ = store.add_blocked_home_ip(&home_ip);
                }
            }
        }

        // Se já houver um Ciclo 4G aguardando sinal, atualiza o pulso imediatamente
        let cycle_active = self
            .cycle_manager
            .lock()
            .map(|c| !matches!(c.stage(), CycleStage::Idle | CycleStage::Completed))
            .unwrap_or(false);
        if cycle_active {
            let _ = self.probe_4g_cycle_unlocked();
        }

        Ok(status)
    }

    /// Botão direto 1-clique: desativa o Modo 4G, desconecta o S24+, restaura os modos Wi-Fi originais
    /// e religa o cabo Ethernet físico do PC.
    pub fn disable_4g_network_mode(&self) -> Result<Net4GSwitchStatusDto, String> {
        let _tx = self
            .tx_lock
            .lock()
            .map_err(|_| "Falha de sincronização transacional.".to_string())?;
        self.reconcile_dead_sessions();
        let has_active = !self.list_active_sessions().is_empty();
        if has_active {
            return Err(Net4GError::ActiveBrowserSessionsOpen.to_string());
        }

        let settings = {
            let store = self
                .store
                .lock()
                .map_err(|_| "Falha ao acessar catálogo local.".to_string())?;
            store.state().settings.clone()
        };

        if let Ok(mut cycle) = self.cycle_manager.lock() {
            if !matches!(cycle.stage(), CycleStage::Idle | CycleStage::Completed) {
                let _ = cycle.stop_cycle(&settings);
            }
        }

        let live_active = !self.list_active_sessions().is_empty();
        let status = self
            .net4g_controller
            .disable_4g_mode(&settings.preferred_4g_wifi_profile, live_active)
            .map_err(|e| e.to_string())?;

        let _ = self.refresh_network();
        Ok(status)
    }

    pub fn cycle_status(&self) -> CycleStatusDto {
        let settings = self
            .store
            .lock()
            .map(|s| s.state().settings.clone())
            .unwrap_or_else(|_| Self::fallback_settings());
        let raw_dto = self
            .cycle_manager
            .lock()
            .map(|c| c.snapshot(&settings))
            .unwrap_or_else(|_| PostingCycleManager::new().snapshot(&settings));
        let net4g = self
            .net4g_controller
            .status_snapshot(&settings.preferred_4g_wifi_profile);
        PostingCycleManager::enrich_dto_with_net4g(raw_dto, &net4g)
    }

    /// Detecta o IP atual (ex: Wi-Fi / Cabo fixo de casa antes de plugar o 4G) e salva na lista proibida.
    pub fn block_current_home_ip(&self) -> Result<(String, Vec<String>), String> {
        let snap = self.refresh_network();
        let Some(ip) = snap.egress_ip else {
            return Err(
                "Não foi possível detectar o IP atual para bloquear. Conecte o Wi-Fi/Cabo ou informe manualmente."
                    .to_string(),
            );
        };
        let list = {
            let mut store = self
                .store
                .lock()
                .map_err(|_| "Falha ao acessar catálogo.".to_string())?;
            store
                .add_blocked_home_ip(&ip)
                .map_err(|e| e.to_string())?
        };
        Ok((ip, list))
    }

    pub fn remove_blocked_home_ip(&self, ip: &str) -> Result<Vec<String>, String> {
        let mut store = self
            .store
            .lock()
            .map_err(|_| "Falha ao acessar catálogo.".to_string())?;
        store
            .remove_blocked_home_ip(ip)
            .map_err(|e| e.to_string())
    }

    pub fn start_4g_cycle(&self, input: StartCycleInput) -> Result<CycleStatusDto, String> {
        let _tx = self
            .tx_lock
            .lock()
            .map_err(|_| "Falha de sincronização transacional.".to_string())?;
        self.reconcile_dead_sessions();
        let has_active = !self.list_active_sessions().is_empty();
        if has_active {
            return Err(
                "Feche todas as janelas de perfil abertas antes de iniciar o Ciclo de Postagem 4G."
                    .to_string(),
            );
        }

        let (all_profiles, mut settings) = {
            let store = self
                .store
                .lock()
                .map_err(|_| "Falha ao acessar catálogo.".to_string())?;
            (
                store.state().profiles.clone(),
                store.state().settings.clone(),
            )
        };

        if all_profiles.is_empty() {
            return Err(
                "Cadastre pelo menos 1 perfil no painel antes de iniciar o Ciclo 4G.".to_string(),
            );
        }
        if !input.profile_ids.is_empty()
            && !input
                .profile_ids
                .iter()
                .any(|pid| all_profiles.iter().any(|p| &p.id == pid))
        {
            return Err("Nenhum perfil válido foi selecionado para a fila do Ciclo 4G.".to_string());
        }

        // Quando `auto_switch_network_on_4g` está habilitado (padrão), desliga o cabo Ethernet do PC
        // e conecta especificamente no Wi-Fi salvo do S24+ antes da primeira sonda 4G!
        if settings.auto_switch_network_on_4g {
            let pre_home_ip = if !self.net4g_controller.is_active()
                && self
                    .net4g_controller
                    .is_on_wired_home_network_before_switch(&settings.preferred_4g_wifi_profile)
            {
                (self.probe_fn)(None).egress_ip
            } else {
                None
            };

            let live_active = !self.list_active_sessions().is_empty();
            let switch_status = self
                .net4g_controller
                .enable_4g_mode(&settings.preferred_4g_wifi_profile, live_active)
                .map_err(|e| e.to_string())?;

            if let Some(home_ip) = pre_home_ip {
                let post_probe_ip = self
                    .cycle_manager
                    .lock()
                    .ok()
                    .and_then(|c| c.probe_raw(&settings.adb_executable).ipv4);
                if post_probe_ip.as_deref() != Some(home_ip.as_str())
                    || !switch_status.connected_to_target_hotspot
                {
                    if let Ok(mut store) = self.store.lock() {
                        let _ = store.add_blocked_home_ip(&home_ip);
                        settings = store.state().settings.clone();
                    }
                }
            }
        }

        let live_active = !self.list_active_sessions().is_empty();
        let raw_dto = {
            let mut cycle = self
                .cycle_manager
                .lock()
                .map_err(|_| "Falha ao acessar orquestrador 4G.".to_string())?;
            cycle.start_cycle(&all_profiles, input, &settings, live_active)?
        };
        let dto = self.reconcile_cycle_with_physical_4g(raw_dto, &settings, true);
        if let Some(ref probe) = dto.last_probe {
            self.sync_last_network_from_dual(probe);
        }
        Ok(dto)
    }

    pub fn stop_4g_cycle(&self) -> Result<CycleStatusDto, String> {
        let _tx = self
            .tx_lock
            .lock()
            .map_err(|_| "Falha de sincronização transacional.".to_string())?;
        self.reconcile_dead_sessions();
        let has_active = !self.list_active_sessions().is_empty();
        let settings = {
            let store = self
                .store
                .lock()
                .map_err(|_| "Falha ao acessar catálogo.".to_string())?;
            store.state().settings.clone()
        };
        let raw_dto = {
            let mut cycle = self
                .cycle_manager
                .lock()
                .map_err(|_| "Falha ao acessar orquestrador 4G.".to_string())?;
            cycle.stop_cycle(&settings)
        };

        if settings.restore_ethernet_on_stop_4g && !has_active && self.net4g_controller.is_active()
        {
            let _ = self
                .net4g_controller
                .disable_4g_mode(&settings.preferred_4g_wifi_profile, has_active);
            let _ = self.refresh_network();
        }

        let net4g = self
            .net4g_controller
            .status_snapshot(&settings.preferred_4g_wifi_profile);
        Ok(PostingCycleManager::enrich_dto_with_net4g(raw_dto, &net4g))
    }

    fn probe_4g_cycle_unlocked(&self) -> Result<CycleStatusDto, String> {
        self.reconcile_dead_sessions();
        let has_active = !self.list_active_sessions().is_empty();
        let settings = {
            let store = self
                .store
                .lock()
                .map_err(|_| "Falha ao acessar catálogo.".to_string())?;
            store.state().settings.clone()
        };

        // Antes de sondar o IP, executa auto-cura/reconexão no S24+ (caso tenha acabado de sair do Modo Avião)
        if self.net4g_controller.is_active() {
            let _ = self.net4g_controller.verify_strict_4g_isolation_or_heal(
                &settings.preferred_4g_wifi_profile,
                true,
            );
        }

        let raw_dto = {
            let mut cycle = self
                .cycle_manager
                .lock()
                .map_err(|_| "Falha ao acessar orquestrador 4G.".to_string())?;
            cycle.probe_cycle_step(&settings, has_active)
        };
        let dto = self.reconcile_cycle_with_physical_4g(raw_dto, &settings, false);
        if let Some(ref probe) = dto.last_probe {
            self.sync_last_network_from_dual(probe);
        }
        Ok(dto)
    }

    pub fn probe_4g_cycle(&self) -> Result<CycleStatusDto, String> {
        let _tx = self
            .tx_lock
            .lock()
            .map_err(|_| "Falha de sincronização transacional.".to_string())?;
        self.probe_4g_cycle_unlocked()
    }

    pub fn rotate_4g_via_adb(&self) -> Result<CycleStatusDto, String> {
        if self
            .adb_rotating
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(
                "Uma rotação de Modo Avião via USB (ADB) já está em andamento. Aguarde a conclusão."
                    .to_string(),
            );
        }
        let _adb_guard = AdbRotationFlagGuard(&self.adb_rotating);

        let (hold, probe_fn, settings) = {
            let _tx = self
                .tx_lock
                .lock()
                .map_err(|_| "Falha de sincronização transacional.".to_string())?;
            self.reconcile_dead_sessions();
            let has_active = !self.list_active_sessions().is_empty();
            let settings = {
                let store = self
                    .store
                    .lock()
                    .map_err(|_| "Falha ao acessar catálogo.".to_string())?;
                store.state().settings.clone()
            };
            let mut cycle = self
                .cycle_manager
                .lock()
                .map_err(|_| "Falha ao acessar orquestrador 4G.".to_string())?;
            let hold = cycle.begin_adb_airplane_rotation(&settings, has_active)?;
            let probe_fn = cycle.probe_fn_clone();
            (hold, probe_fn, settings)
        };

        // Fora de `tx_lock` e `cycle_manager` (`F-07`): UI/polling não congelam enquanto o Modo Avião aguarda
        thread::sleep(hold);
        set_android_airplane_mode_adb(&settings.adb_executable, false)?;

        let mut final_probe = probe_fn(&settings.adb_executable);
        for _ in 0..11 {
            if self.net4g_controller.is_active() {
                let _ = self.net4g_controller.verify_strict_4g_isolation_or_heal(
                    &settings.preferred_4g_wifi_profile,
                    true,
                );
            }
            if final_probe.reachable && final_probe.ipv4.is_some() {
                break;
            }
            thread::sleep(Duration::from_secs(2));
            final_probe = probe_fn(&settings.adb_executable);
        }

        let _tx = self
            .tx_lock
            .lock()
            .map_err(|_| "Falha de sincronização transacional.".to_string())?;
        self.reconcile_dead_sessions();
        let has_active = !self.list_active_sessions().is_empty();
        let raw_dto = {
            let mut cycle = self
                .cycle_manager
                .lock()
                .map_err(|_| "Falha ao acessar orquestrador 4G.".to_string())?;
            cycle.finish_adb_airplane_rotation(final_probe, &settings, has_active)
        };
        let dto = self.reconcile_cycle_with_physical_4g(raw_dto, &settings, true);
        if let Some(ref probe) = dto.last_probe {
            self.sync_last_network_from_dual(probe);
        }
        Ok(dto)
    }

    pub fn open_current_cycle_profile(&self) -> Result<(ActiveSessionDto, CycleStatusDto), String> {
        let _tx = self
            .tx_lock
            .lock()
            .map_err(|_| "Falha de sincronização transacional.".to_string())?;
        self.reconcile_dead_sessions();
        let has_active = !self.list_active_sessions().is_empty();
        let settings = {
            let store = self
                .store
                .lock()
                .map_err(|_| "Falha ao acessar catálogo.".to_string())?;
            store.state().settings.clone()
        };

        // Pré-voo físico obrigatório (R-4G-06): garante que Ethernet está desligada e Wi-Fi está no S24+
        // antes de abrir qualquer processo chrome.exe no Ciclo 4G!
        if self.net4g_controller.is_active() || settings.auto_switch_network_on_4g {
            if !self.net4g_controller.is_active() {
                return Err(
                    "BLOQUEIO FAIL-CLOSED: O isolamento físico 4G (cabo desligado + Wi-Fi S24+) não está ativo! Clique em 'Ligar 4G' antes de abrir o navegador."
                        .to_string(),
                );
            }
            self.ensure_strict_4g_preflight_unlocked(&settings)?;
        }

        let (profile_id, ipv4, ipv6_prefix, auto_staging) = {
            let mut cycle = self
                .cycle_manager
                .lock()
                .map_err(|_| "Falha ao acessar orquestrador 4G.".to_string())?;

            // Caso especial: operador fechou a janela sem querer durante InProfileSession e quer reabri-la no mesmo IP
            if cycle.stage() == CycleStage::InProfileSession && !has_active {
                let probe = cycle.probe_raw(&settings.adb_executable);
                let snap = cycle.snapshot(&settings);
                let assigned = snap
                    .queue
                    .get(snap.current_index)
                    .and_then(|q| q.assigned_ipv4.clone());
                let Some(live_ip) = probe.ipv4 else {
                    return Err("Sem conexão 4G no momento para reabrir a conta atual.".to_string());
                };
                if settings.blocked_home_ips.iter().any(|b| b == &live_ip) {
                    return Err(format!(
                        "BLOQUEADO: O PC caiu no IP residencial proibido ({live_ip})!"
                    ));
                }
                if assigned.as_deref() != Some(live_ip.as_str()) {
                    return Err(format!(
                        "O IP mudou de {:?} para {live_ip} enquanto a conta estava em andamento. Conclua ou pule esta etapa.",
                        assigned
                    ));
                }
                let pid = cycle
                    .current_profile_id()
                    .ok_or_else(|| "Nenhum perfil atual na fila.".to_string())?;
                (pid, live_ip, probe.ipv6_prefix64, cycle.auto_open_staging())
            } else {
                let (pid, v4, v6) = cycle.validate_before_opening_current(&settings, has_active)?;
                (pid, v4, v6, cycle.auto_open_staging())
            }
        };

        let profile = {
            let store = self
                .store
                .lock()
                .map_err(|_| "Falha ao acessar catálogo.".to_string())?;
            store
                .get_profile(&profile_id)
                .cloned()
                .ok_or_else(|| format!("Perfil '{profile_id}' não encontrado."))?
        };

        // No Ciclo 4G, força saída direta pelo 4G (sem proxy fixa de linha) + proteção WebRTC STUN
        let sess_dto = self.spawn_and_register_profile_session(
            &profile,
            &settings,
            None,
            &ipv4,
            true,
        )?;

        let opened_profile = if let Ok(mut store) = self.store.lock() {
            let _ = store.record_profile_cycle_opened(&profile.id, &ipv4, ipv6_prefix.as_deref());
            store
                .get_profile(&profile.id)
                .cloned()
                .unwrap_or_else(|| profile.clone())
        } else {
            profile.clone()
        };

        dispatch_videoforge_profile_event_async(&settings, "profile_opened", &opened_profile);

        if auto_staging {
            let _ = self.open_staging_in_explorer(&profile.id);
        }

        let out = {
            let mut cycle = self
                .cycle_manager
                .lock()
                .map_err(|_| "Falha ao atualizar ciclo.".to_string())?;
            cycle.mark_current_opened(&ipv4, ipv6_prefix.as_deref(), &settings)
        };
        if let Some(ref probe) = out.last_probe {
            self.sync_last_network_from_dual(probe);
        }
        let net4g = self
            .net4g_controller
            .status_snapshot(&settings.preferred_4g_wifi_profile);
        let cycle_dto = PostingCycleManager::enrich_dto_with_net4g(out, &net4g);

        Ok((sess_dto, cycle_dto))
    }

    pub fn complete_current_cycle_profile(&self, skipped: bool) -> Result<CycleStatusDto, String> {
        let _tx = self
            .tx_lock
            .lock()
            .map_err(|_| "Falha de sincronização transacional.".to_string())?;

        let settings = {
            let store = self
                .store
                .lock()
                .map_err(|_| "Falha ao acessar catálogo.".to_string())?;
            store.state().settings.clone()
        };
        let (curr_id, advance_warmup) = {
            let cycle = self
                .cycle_manager
                .lock()
                .map_err(|_| "Falha ao acessar orquestrador 4G.".to_string())?;
            (cycle.current_profile_id(), cycle.advance_warmup_on_complete())
        };

        // Fecha 100% qualquer navegador aberto ANTES de entrar na etapa de Modo Avião!
        if let Some(ref pid) = curr_id {
            let _ = self.close_profile_unlocked(pid);
        }
        self.close_all_sessions_unlocked();
        self.reconcile_dead_sessions();

        if !skipped {
            if let Some(ref pid) = curr_id {
                if let Ok(mut store) = self.store.lock() {
                    let _ = store.record_profile_posted(pid, advance_warmup);
                }
            }
        }

        let raw_dto = {
            let mut cycle = self
                .cycle_manager
                .lock()
                .map_err(|_| "Falha ao avançar ciclo 4G.".to_string())?;
            cycle.advance_after_browser_closed(skipped, &settings)
        };
        let net4g = self
            .net4g_controller
            .status_snapshot(&settings.preferred_4g_wifi_profile);
        Ok(PostingCycleManager::enrich_dto_with_net4g(raw_dto, &net4g))
    }

    fn sync_last_network_from_dual(&self, dual: &crate::cycle4g::DualStackProbeSnapshot) {
        if let Ok(mut guard) = self.last_network.lock() {
            *guard = NetworkProbeSnapshot {
                checked_at: dual.checked_at.clone(),
                reachable: dual.reachable,
                egress_ip: dual.ipv4.clone(),
                rtt_ms: dual.rtt_ms,
                vpn_or_wireguard_detected: dual.usb_tethering_detected,
                active_adapter_summary: dual.adapter_summary.clone(),
                message: match &dual.ipv4 {
                    Some(ip) => format!("IP 4G confirmado: {ip} ({}ms)", dual.rtt_ms),
                    None => "Modo Avião / Sem link de internet".to_string(),
                },
            };
        }
    }

    fn close_profile_unlocked(&self, profile_id: &str) -> Result<(), String> {
        let removed = {
            let mut map = self
                .active_sessions
                .lock()
                .map_err(|_| "Falha ao acessar sessões ativas.".to_string())?;
            map.remove(profile_id)
        };

        let Some(sess) = removed else {
            return Ok(());
        };

        sess.heartbeat_stop.store(true, Ordering::SeqCst);
        sess.browser.close_gracefully(Duration::from_secs(3));
        Ok(())
    }

    pub fn close_profile(&self, profile_id: &str) -> Result<(), String> {
        let _tx = self
            .tx_lock
            .lock()
            .map_err(|_| "Falha de sincronização transacional.".to_string())?;
        self.close_profile_unlocked(profile_id)
    }

    pub fn open_staging_in_explorer(&self, profile_id: &str) -> Result<String, String> {
        let staging_dir = {
            let store = self
                .store
                .lock()
                .map_err(|_| "Falha ao acessar catálogo.".to_string())?;
            let prof = store
                .get_profile(profile_id)
                .ok_or_else(|| format!("Perfil '{profile_id}' não encontrado."))?;
            prof.staging_dir.clone()
        };

        fs::create_dir_all(&staging_dir)
            .map_err(|e| format!("Falha ao criar pasta de staging '{staging_dir}': {e}"))?;

        Command::new("explorer.exe")
            .arg(&staging_dir)
            .spawn()
            .map_err(|e| format!("Falha ao abrir o Windows Explorer: {e}"))?;

        Ok(staging_dir)
    }

    pub fn sanitize_video_file(
        &self,
        profile_id: &str,
        source_video_path: &str,
    ) -> Result<CleanVideoResultDto, String> {
        let trimmed_src = source_video_path.trim().trim_matches('"');
        let src_path = Path::new(trimmed_src);
        if !src_path.is_file() {
            return Err(format!(
                "Arquivo de vídeo não encontrado em: '{trimmed_src}'"
            ));
        }

        let (prof, ffmpeg_bin) = {
            let store = self
                .store
                .lock()
                .map_err(|_| "Falha ao acessar catálogo.".to_string())?;
            let p = store
                .get_profile(profile_id)
                .cloned()
                .ok_or_else(|| format!("Perfil '{profile_id}' não encontrado."))?;
            (p, store.state().settings.ffmpeg_executable.clone())
        };

        fs::create_dir_all(&prof.staging_dir)
            .map_err(|e| format!("Falha ao preparar pasta limpa '{}': {e}", prof.staging_dir))?;

        let stamp = Utc::now().format("%Y%m%d_%H%M%S");
        let out_name = format!("render_{stamp}_s{:02}.mp4", prof.slot_in_cohort + 1);
        let out_path = Path::new(&prof.staging_dir).join(&out_name);

        let output = Command::new(&ffmpeg_bin)
            .args([
                "-y",
                "-i",
                trimmed_src,
                "-map_metadata",
                "-1",
                "-map_chapters",
                "-1",
                "-c:v",
                "libx264",
                "-crf",
                &prof.video_crf.to_string(),
                "-g",
                &prof.video_gop.to_string(),
                "-r",
                &prof.video_fps.to_string(),
                "-c:a",
                "aac",
                "-b:a",
                &format!("{}k", prof.audio_bitrate_kbps),
                "-movflags",
                "+faststart",
                &out_path.to_string_lossy(),
            ])
            .output()
            .map_err(|e| {
                format!(
                    "Não foi possível executar o FFmpeg ('{ffmpeg_bin}'): {e}. Verifique o caminho nas configurações."
                )
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let tail: String = stderr
                .lines()
                .rev()
                .take(4)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join(" | ");
            return Err(format!("FFmpeg retornou erro ao limpar o vídeo: {tail}"));
        }

        let meta = fs::metadata(&out_path)
            .map_err(|e| format!("Arquivo limpo não foi gerado: {e}"))?;
        if meta.len() == 0 {
            let _ = fs::remove_file(&out_path);
            return Err("Arquivo de saída ficou vazio; operação cancelada (fail-closed).".to_string());
        }

        Ok(CleanVideoResultDto {
            profile_id: prof.id,
            output_filename: out_name,
            output_path: out_path.to_string_lossy().to_string(),
            preset_used: prof.export_preset_label,
        })
    }

    /// Recebe métricas capturadas passivamente pela Extensão do YouTube Studio (ou inseridas no painel),
    /// mescla no catálogo local e, se o Supabase estiver ativo, envia imediatamente ao banco na nuvem.
    pub fn ingest_profile_analytics(
        &self,
        profile_id: &str,
        provided_token: Option<&str>,
        mut snapshot: ChannelAnalyticsSnapshot,
    ) -> Result<AccountProfileRecord, String> {
        let reported_outdated = snapshot.sw_outdated == Some(true)
            || snapshot.extension_sw_status.as_deref() == Some("outdated_v1_fallback");
        let reported_sw_ver = sanitize_semver_short(snapshot.extension_sw_version.as_deref());

        let fallback_running = {
            if let Ok(mut guard) = self.collect_commands.lock() {
                if reported_outdated {
                    guard
                        .last_sw_outdated_seen
                        .insert(profile_id.to_string(), (Instant::now(), reported_sw_ver.clone()));
                }
                guard.native_fallback_in_flight.contains(profile_id)
            } else {
                false
            }
        };

        if fallback_running {
            snapshot.collect_mode = Some("native_tab_fallback".to_string());
            snapshot.studio_sweep_status = Some("running".to_string());
            if snapshot.expected_extension_version.is_none() {
                snapshot.expected_extension_version = Some(COLLECTOR_VERSION.to_string());
            }
        } else if snapshot.expected_extension_version.is_none() && snapshot.source == "studio_extension" {
            snapshot.expected_extension_version = Some(COLLECTOR_VERSION.to_string());
        }

        let (mut updated_prof, supa_cfg, launcher_settings) = {
            let mut store = self
                .store
                .lock()
                .map_err(|_| "Falha ao acessar catálogo local.".to_string())?;
            let existing = store
                .get_profile(profile_id)
                .ok_or_else(|| format!("Perfil '{profile_id}' não encontrado."))?;
            if let Some(tok) = provided_token {
                let clean_tok = tok.trim();
                if !clean_tok.is_empty()
                    && !existing.analytics_token.trim().is_empty()
                    && clean_tok != existing.analytics_token.trim()
                {
                    return Err("Token de ingestão de analytics inválido para este perfil.".to_string());
                }
            }
            let updated = store
                .record_profile_analytics(profile_id, snapshot)
                .map_err(|e| e.to_string())?;
            let settings = store.state().settings.clone();
            let supa = settings.supabase.clone();
            (updated, supa, settings)
        };

        if supa_cfg.enabled && supa_cfg.is_configured() {
            if let Some(ref snap) = updated_prof.analytics.clone() {
                match sync_snapshot_to_supabase(&supa_cfg, &updated_prof, snap) {
                    Ok(res) => {
                        if let Ok(mut store) = self.store.lock() {
                            if let Ok(p) = store.update_profile_supabase_sync_status(
                                profile_id,
                                Some(res.synced_at),
                                "ok".to_string(),
                            ) {
                                updated_prof = p;
                            }
                        }
                    }
                    Err(err_msg) => {
                        if let Ok(mut store) = self.store.lock() {
                            if let Ok(p) = store.update_profile_supabase_sync_status(
                                profile_id,
                                None,
                                format!("erro: {err_msg}"),
                            ) {
                                updated_prof = p;
                            }
                        }
                    }
                }
            }
        }

        dispatch_videoforge_profile_event_async(
            &launcher_settings,
            "analytics_ingested",
            &updated_prof,
        );

        Ok(updated_prof)
    }

    /// Executa o Coletor Público Externo (página pública do canal + Feed XML) sem abrir o Chrome,
    /// mesclando com as métricas privadas do Studio e sincronizando com o Supabase se habilitado.
    pub fn collect_public_analytics_for_profile(
        &self,
        profile_id: &str,
    ) -> Result<AccountProfileRecord, String> {
        let (prof, proxy_cfg) = {
            let store = self
                .store
                .lock()
                .map_err(|_| "Falha ao acessar catálogo local.".to_string())?;
            let p = store
                .get_profile(profile_id)
                .cloned()
                .ok_or_else(|| format!("Perfil '{profile_id}' não encontrado."))?;
            let proxy = store.group_proxy(&p.group_id);
            (p, proxy)
        };

        if !proxy_cfg.is_explicit_proxy() {
            if let Ok(cycle) = self.cycle_manager.lock() {
                if !matches!(cycle.stage(), CycleStage::Idle | CycleStage::Completed)
                    && cycle.current_profile_id().as_deref() != Some(profile_id)
                {
                    return Err(
                        "BLOQUEIO ZERO-RISCO (Ciclo 4G Ativo): Este IP 4G pertence ao perfil da vez. Não é permitido consultar outro canal usando este mesmo IP."
                            .to_string(),
                    );
                }
            }
        }

        let existing_cid = prof
            .analytics
            .as_ref()
            .and_then(|a| a.channel_id.as_deref());
        let query = if !prof.channel_handle.trim().is_empty() {
            prof.channel_handle.trim().to_string()
        } else {
            prof.analytics
                .as_ref()
                .and_then(|a| a.channel_handle.clone())
                .unwrap_or_default()
        };

        let probe = {
            self.public_probe_fn
                .lock()
                .map_err(|_| "Falha ao acessar public_probe_fn.".to_string())?
                .clone()
        };
        let public_snap = probe(&query, existing_cid, Some(&proxy_cfg))?;
        self.ingest_profile_analytics(profile_id, None, public_snap)
    }

    /// Verifica se o snapshot recém-ingerido da extensão veio com `channel_id` válido (`UC...`)
    /// e ainda precisa de enriquecimento público automático (handle, totais globais ou metadados do último vídeo).
    pub fn snapshot_needs_public_enrichment(prof: &AccountProfileRecord) -> bool {
        let Some(ref snap) = prof.analytics else {
            return false;
        };
        if snap.source != "studio_extension" {
            return false;
        }
        let has_uc_id = snap
            .channel_id
            .as_deref()
            .map(str::trim)
            .filter(|id| id.starts_with("UC") && id.len() >= 20)
            .is_some();
        if !has_uc_id {
            return false;
        }
        let missing_handle = snap
            .channel_handle
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty();
        let missing_totals =
            snap.total_views.is_none() || snap.total_videos.is_none() || snap.recent_videos.is_empty();
        let missing_latest_pub = snap
            .latest_video
            .as_ref()
            .map(|lv| {
                lv.published_at
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                    || lv.duration_seconds.is_none()
                    || lv.likes.is_none()
            })
            .unwrap_or(false);

        missing_handle || missing_totals || missing_latest_pub
    }

    /// Dispara enriquecimento público automático em thread separada após ingestão da extensão,
    /// respeitando estritamente isolamento 4G, proxy de grupo, janela de cooldown (30 min) e dedup `in_flight`.
    pub fn spawn_auto_public_enrichment_if_needed(
        self: &Arc<Self>,
        profile_id: &str,
    ) -> Option<thread::JoinHandle<Result<(), String>>> {
        let (needs_enrich, proxy_cfg) = {
            let store = self.store.lock().ok()?;
            let prof = store.get_profile(profile_id)?;
            if !Self::snapshot_needs_public_enrichment(prof) {
                return None;
            }
            (true, store.group_proxy(&prof.group_id))
        };
        if !needs_enrich {
            return None;
        }

        if !proxy_cfg.is_explicit_proxy() {
            let (cycle_active, cycle_pid) = self
                .cycle_manager
                .lock()
                .map(|c| {
                    (
                        !matches!(c.stage(), CycleStage::Idle | CycleStage::Completed),
                        c.current_profile_id(),
                    )
                })
                .unwrap_or((true, None));
            if cycle_active && cycle_pid.as_deref() != Some(profile_id) {
                return None;
            }
            if self.net4g_controller.is_active() {
                let has_own_session = self
                    .active_sessions
                    .lock()
                    .map(|s| s.contains_key(profile_id))
                    .unwrap_or(false);
                if !has_own_session && !(cycle_active && cycle_pid.as_deref() == Some(profile_id)) {
                    return None;
                }
            }
        }

        {
            let Ok(mut tracker) = self.public_enrich_tracker.lock() else {
                return None;
            };
            if tracker.in_flight.contains(profile_id) {
                return None;
            }
            if let Some(last) = tracker.last_triggered_at.get(profile_id) {
                if last.elapsed() < AUTO_PUBLIC_ENRICH_COOLDOWN {
                    return None;
                }
            }
            tracker.in_flight.insert(profile_id.to_string());
            tracker
                .last_triggered_at
                .insert(profile_id.to_string(), Instant::now());
        }

        let rt_bg = Arc::clone(self);
        let pid_bg = profile_id.to_string();
        let tracker_bg = Arc::clone(&self.public_enrich_tracker);

        thread::Builder::new()
            .name("public-enrich".to_string())
            .spawn(move || {
                let _inflight_guard = AutoEnrichInFlightGuard {
                    tracker: tracker_bg,
                    profile_id: pid_bg.clone(),
                };
                rt_bg
                    .collect_public_analytics_for_profile(&pid_bg)
                    .map(|_| ())
            })
            .ok()
    }

    /// Coleta métricas públicas para todos os perfis que possuam `@handle` ou `channel_id` conhecido.
    pub fn collect_public_analytics_all(&self) -> Result<Vec<AccountProfileRecord>, String> {
        if self.net4g_controller.is_active() {
            return Err(
                "BLOQUEIO ZERO-RISCO (Modo 4G Ativo): Durante o Modo 4G, use a Extensão Passiva dentro do navegador de cada canal (ou colete apenas o perfil da vez). A coleta pública em lote foi bloqueada para nunca consultar múltiplos canais no mesmo IP 4G."
                    .to_string(),
            );
        }

        let profile_ids: Vec<String> = {
            let store = self
                .store
                .lock()
                .map_err(|_| "Falha ao acessar catálogo local.".to_string())?;
            store
                .state()
                .profiles
                .iter()
                .filter(|p| {
                    !p.channel_handle.trim().is_empty()
                        || p.analytics
                            .as_ref()
                            .and_then(|a| a.channel_id.as_ref())
                            .is_some()
                })
                .map(|p| p.id.clone())
                .collect()
        };

        let mut results = Vec::new();
        for pid in profile_ids {
            if let Ok(updated) = self.collect_public_analytics_for_profile(&pid) {
                results.push(updated);
            }
        }
        Ok(results)
    }

    /// Envia imediatamente os dados de analytics de um perfil para o Supabase.
    pub fn sync_profile_to_supabase_now(
        &self,
        profile_id: &str,
    ) -> Result<SupabaseSyncResultDto, String> {
        let (prof, supa_cfg) = {
            let store = self
                .store
                .lock()
                .map_err(|_| "Falha ao acessar catálogo local.".to_string())?;
            let p = store
                .get_profile(profile_id)
                .cloned()
                .ok_or_else(|| format!("Perfil '{profile_id}' não encontrado."))?;
            let supa = store.state().settings.supabase.clone();
            (p, supa)
        };

        let snap = prof
            .analytics
            .clone()
            .unwrap_or_else(|| ChannelAnalyticsSnapshot {
                collected_at: Utc::now().to_rfc3339(),
                source: "manual".to_string(),
                channel_handle: if prof.channel_handle.trim().is_empty() {
                    None
                } else {
                    Some(prof.channel_handle.clone())
                },
                channel_title: Some(prof.display_name.clone()),
                ..Default::default()
            });

        match sync_snapshot_to_supabase(&supa_cfg, &prof, &snap) {
            Ok(res) => {
                if let Ok(mut store) = self.store.lock() {
                    if prof.analytics.is_none() {
                        let _ = store.record_profile_analytics(profile_id, snap);
                    }
                    let _ = store.update_profile_supabase_sync_status(
                        profile_id,
                        Some(res.synced_at.clone()),
                        "ok".to_string(),
                    );
                }
                Ok(res)
            }
            Err(err_msg) => {
                if let Ok(mut store) = self.store.lock() {
                    let _ = store.update_profile_supabase_sync_status(
                        profile_id,
                        None,
                        format!("erro: {err_msg}"),
                    );
                }
                Err(err_msg)
            }
        }
    }

    /// Envia os dados de analytics de todos os perfis cadastrados para o Supabase.
    pub fn sync_all_profiles_to_supabase_now(&self) -> Result<Vec<SupabaseSyncResultDto>, String> {
        let ids: Vec<String> = {
            let store = self
                .store
                .lock()
                .map_err(|_| "Falha ao acessar catálogo local.".to_string())?;
            if !store.state().settings.supabase.is_configured() {
                return Err(
                    "Configure a URL do Projeto e a API Key do Supabase antes de sincronizar."
                        .to_string(),
                );
            }
            store
                .state()
                .profiles
                .iter()
                .map(|p| p.id.clone())
                .collect()
        };

        let mut out = Vec::new();
        let mut last_err: Option<String> = None;
        for pid in ids {
            match self.sync_profile_to_supabase_now(&pid) {
                Ok(dto) => out.push(dto),
                Err(e) => last_err = Some(e),
            }
        }
        if out.is_empty() {
            if let Some(e) = last_err {
                return Err(e);
            }
        }
        Ok(out)
    }

    /// Gera/atualiza a pasta da extensão passiva (`<data_dir>/antidetect-analytics-ext`) e abre no Windows Explorer.
    pub fn open_extension_folder_in_explorer(&self, profile_id: &str) -> Result<String, String> {
        let prof = {
            let store = self
                .store
                .lock()
                .map_err(|_| "Falha ao acessar catálogo.".to_string())?;
            store
                .get_profile(profile_id)
                .cloned()
                .ok_or_else(|| format!("Perfil '{profile_id}' não encontrado."))?
        };

        let data_dir = PathBuf::from(&prof.data_dir);
        let ext_dir = write_profile_analytics_extension(&prof, &data_dir)?;
        let ext_str = ext_dir.to_string_lossy().to_string();

        let _ = Command::new("explorer.exe").arg(&ext_str).spawn();
        Ok(ext_str)
    }

    #[cfg(test)]
    pub fn register_headless_test_session(
        &self,
        profile_id: &str,
        egress_ip: &str,
    ) -> Result<ActiveSessionDto, String> {
        let _tx = self
            .tx_lock
            .lock()
            .map_err(|_| "lock poisoned".to_string())?;
        let (prof, data_root) = {
            let store = self
                .store
                .lock()
                .map_err(|_| "lock poisoned".to_string())?;
            let p = store
                .get_profile(profile_id)
                .cloned()
                .ok_or_else(|| format!("perfil '{profile_id}' não encontrado"))?;
            (p, store.state().settings.data_root.clone())
        };
        let profiles_root = PathBuf::from(&data_root).join("profiles");
        let allocated = allocate_profile_data_dir(&profiles_root, &prof.id)
            .map_err(|e| format!("allocate dir: {e}"))?;
        let ping_exe = PathBuf::from(r"C:\Windows\System32\ping.exe");
        let args = vec![
            "-n".to_string(),
            "15".to_string(),
            "127.0.0.1".to_string(),
        ];
        let browser = Arc::new(spawn_isolated_browser(
            &prof.id,
            &ping_exe,
            &allocated.path,
            &args,
        )?);
        let pid = browser.pid();
        let lock_guard = self
            .lock_manager
            .acquire(&prof.id, &allocated.path, pid)
            .map_err(|e| format!("lock: {e}"))?;
        let heartbeat_stop = Arc::new(AtomicBool::new(false));
        let opened_at = Utc::now().to_rfc3339();
        let dto = ActiveSessionDto {
            profile_id: prof.id.clone(),
            group_id: prof.group_id.clone(),
            pid,
            opened_at: opened_at.clone(),
            egress_ip: egress_ip.to_string(),
        };
        if let Ok(mut map) = self.active_sessions.lock() {
            map.insert(
                prof.id,
                ActiveSession {
                    group_id: prof.group_id,
                    uses_explicit_proxy: false,
                    opened_at,
                    egress_ip: egress_ip.to_string(),
                    browser,
                    heartbeat_stop,
                    _lock_guard: lock_guard,
                },
            );
        }
        Ok(dto)
    }
}
