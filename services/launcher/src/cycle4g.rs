//! Orquestrador do Ciclo de Postagem 4G + Rotação de IP por Modo Avião.
//!
//! Garante isolamento Fail-Closed entre contas ao operar com ancoragem 4G (USB ou Wi-Fi):
//! 1. Nenhum navegador pode estar aberto durante a troca de IP (evita salto de IP na sessão ativa).
//! 2. Impede abertura caso o Windows caia silenciosamente no IP fixo/Wi-Fi residencial (`blocked_home_ips`).
//! 3. Valida Dual-Stack: tanto o IPv4 CGNAT quanto o prefixo IPv6 `/64` (quando presente) devem ser
//!    inéditos no ciclo atual (proteção contra reciclagem rápida de IP pela operadora).
//! 4. Executa `ipconfig /flushdns` automaticamente assim que o novo IP 4G é aprovado.
//! 5. Suporta radar manual assistido (qualquer celular Android/iPhone) e rotação opcional 1-clique via ADB USB.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::store::{AccountProfileRecord, LauncherSettings};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn hidden_cmd(program: &str) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Ritmo de exigência de novo IP 4G dentro da fila.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RotationGranularity {
    /// Exige 1 Modo Avião (1 IP 4G inédito) para cada perfil individual aberto (Isolamento 1:1 máximo).
    #[default]
    PerProfile,
    /// Exige 1 Modo Avião apenas ao trocar de Linha (`Line 1` -> `Line 2` -> `Line 3`).
    PerGroup,
}

/// Estágio atual da máquina de estados do Ciclo 4G.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CycleStage {
    #[default]
    Idle,
    ReadyToOpen,
    InProfileSession,
    AwaitingAirplaneRotation,
    Completed,
}

/// Fotografia em tempo real da conexão 4G (IPv4 + Prefixo IPv6 `/64` + Adaptadores + ADB).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DualStackProbeSnapshot {
    pub checked_at: String,
    pub reachable: bool,
    pub ipv4: Option<String>,
    pub ipv6_full: Option<String>,
    pub ipv6_prefix64: Option<String>,
    pub rtt_ms: u64,
    pub usb_tethering_detected: bool,
    pub simultaneous_lan_wifi_detected: bool,
    pub adapter_summary: String,
    pub adb_device_ready: bool,
}

/// Item da fila do Ciclo de Postagem 4G exposto para a Dashboard.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CycleQueueItemDto {
    pub profile_id: String,
    pub display_name: String,
    pub group_id: String,
    pub color_hex: String,
    pub position: usize,
    /// `"completed"`, `"current"`, `"queued"` ou `"skipped"`.
    pub status: String,
    pub assigned_ipv4: Option<String>,
    pub assigned_ipv6_prefix64: Option<String>,
    pub completed_at: Option<String>,
}

/// Estado completo do Ciclo 4G retornado pela API para o Painel Cyber-Telemetry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CycleStatusDto {
    pub stage: CycleStage,
    pub granularity: RotationGranularity,
    pub auto_open_staging: bool,
    pub advance_warmup_on_complete: bool,
    pub queue: Vec<CycleQueueItemDto>,
    pub current_index: usize,
    pub completed_count: usize,
    pub total_count: usize,
    pub current_profile_id: Option<String>,
    pub previous_ipv4: Option<String>,
    pub previous_ipv6_prefix64: Option<String>,
    pub approved_ipv4: Option<String>,
    pub approved_ipv6_prefix64: Option<String>,
    pub used_ipv4s: Vec<String>,
    pub used_ipv6_prefixes: Vec<String>,
    pub blocked_home_ips: Vec<String>,
    pub offline_detected_during_rotation: bool,
    pub offline_seconds_observed: u64,
    pub recommended_hold_seconds: u32,
    pub dns_flushed: bool,
    pub adb_available: bool,
    pub last_probe: Option<DualStackProbeSnapshot>,
    #[serde(default)]
    pub ethernet_disabled: bool,
    #[serde(default)]
    pub connected_wifi_ssid: Option<String>,
    #[serde(default)]
    pub target_wifi_profile: Option<String>,
    #[serde(default)]
    pub hotspot_isolated: bool,
    pub status_headline: String,
    pub status_detail: String,
    pub rejection_reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartCycleInput {
    /// Lista opcional de IDs de perfis na ordem desejada; se vazio/omitido, usa todos os perfis cadastrados.
    #[serde(default)]
    pub profile_ids: Vec<String>,
    #[serde(default)]
    pub granularity: RotationGranularity,
    #[serde(default = "default_true")]
    pub auto_open_staging: bool,
    #[serde(default = "default_true")]
    pub advance_warmup_on_complete: bool,
}

fn default_true() -> bool {
    true
}

pub type DualStackProbeFn = Arc<dyn Fn(&str) -> DualStackProbeSnapshot + Send + Sync>;
pub type DnsFlushFn = Arc<dyn Fn() -> bool + Send + Sync>;

/// Extrai e normaliza os 4 primeiros hextetos (`/64`) de um endereço IPv6 público.
pub fn extract_ipv6_prefix64(candidate: &str) -> Option<String> {
    let addr: Ipv6Addr = candidate.trim().parse().ok()?;
    if addr.is_loopback() || addr.is_unspecified() {
        return None;
    }
    let segs = addr.segments();
    // Ignora link-local fe80::/10
    if (segs[0] & 0xffc0) == 0xfe80 {
        return None;
    }
    Some(format!(
        "{:04x}:{:04x}:{:04x}:{:04x}",
        segs[0], segs[1], segs[2], segs[3]
    ))
}

fn parse_clean_ipv4(candidate: &str) -> Option<String> {
    let addr: Ipv4Addr = candidate.trim().parse().ok()?;
    if addr.is_loopback() || addr.is_unspecified() {
        return None;
    }
    Some(addr.to_string())
}

/// Verifica se existe 1 aparelho Android conectado e autorizado no `adb devices`.
pub fn check_adb_device_ready(adb_executable: &str) -> bool {
    let trimmed = adb_executable.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Ok(out) = hidden_cmd(trimmed).arg("devices").output() else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout.lines().skip(1).any(|line| {
        let parts: Vec<&str> = line.split_whitespace().collect();
        parts.len() >= 2 && parts[1] == "device"
    })
}

/// Inspeciona `ipconfig` no Windows para identificar Ancoragem USB 4G vs Wi-Fi/Ethernet simultâneo com gateway ativo.
pub fn inspect_windows_4g_adapters() -> (bool, bool, String) {
    let Ok(out) = hidden_cmd("ipconfig").output() else {
        return (false, false, "Adaptadores padrão do Windows".to_string());
    };
    let text = String::from_utf8_lossy(&out.stdout);

    let mut sections: Vec<(String, Vec<String>)> = Vec::new();
    for raw_line in text.lines() {
        let trimmed_end = raw_line.trim_end();
        if trimmed_end.is_empty() {
            continue;
        }
        let is_indented = raw_line.starts_with(' ') || raw_line.starts_with('\t');
        if !is_indented && trimmed_end.ends_with(':') {
            sections.push((trimmed_end.trim_end_matches(':').to_string(), Vec::new()));
        } else if let Some(last) = sections.last_mut() {
            last.1.push(trimmed_end.to_string());
        }
    }

    let mut usb_tethering = false;
    let mut lan_or_wifi_with_gateway = false;
    let mut active_names: Vec<String> = Vec::new();

    for (header, body) in sections {
        let h_low = header.to_ascii_lowercase();
        // Ignora switches virtuais (WSL, Hyper-V, VirtualBox, VMware, Loopback)
        if ["vethernet", "wsl", "hyper-v", "virtualbox", "vmware", "loopback", "tunnel", "túnel"]
            .iter()
            .any(|v| h_low.contains(v))
        {
            continue;
        }

        let body_joined = body.join("\n").to_ascii_lowercase();
        if body_joined.contains("disconnected") || body_joined.contains("desconectada") {
            continue;
        }
        let has_ipv4 = body_joined.contains("ipv4");
        if !has_ipv4 {
            continue;
        }

        let has_gateway = body.iter().any(|l| {
            let ll = l.to_ascii_lowercase();
            if ll.contains("gateway") {
                if let Some((_, rhs)) = l.split_once(':') {
                    return rhs.chars().any(|c| c.is_ascii_digit());
                }
            }
            false
        });

        let full_desc_low = format!("{h_low} {body_joined}");
        let is_mobile = [
            "remote ndis",
            "ndis remoto",
            "apple mobile",
            "rndis",
            "cellular",
            "celular",
            "mobile broadband",
        ]
        .iter()
        .any(|k| full_desc_low.contains(k));

        if is_mobile {
            usb_tethering = true;
            active_names.push(format!("4G USB ({header})"));
        } else if has_gateway
            && ["wi-fi", "wireless", "sem fio", "ethernet", "lan"]
                .iter()
                .any(|k| h_low.contains(k))
        {
            lan_or_wifi_with_gateway = true;
            active_names.push(header);
        }
    }

    let summary = if usb_tethering && lan_or_wifi_with_gateway {
        format!(
            "⚠ Dupla rede ativa: {}",
            active_names.join(" + ")
        )
    } else if !active_names.is_empty() {
        active_names.join(" • ")
    } else {
        "Sem rota ativa (Modo Avião / Desconectado)".to_string()
    };

    (usb_tethering, lan_or_wifi_with_gateway, summary)
}

/// Sonda real Dual-Stack (IPv4 + IPv6 `/64`) no Windows via `curl.exe`.
pub fn default_windows_dual_stack_probe(adb_executable: &str) -> DualStackProbeSnapshot {
    let started = Instant::now();
    let (usb_tether, dual_lan_wifi, adapter_summary) = inspect_windows_4g_adapters();
    let adb_ready = check_adb_device_ready(adb_executable);

    let mut found_v4: Option<String> = None;
    for url in ["https://api.ipify.org", "https://ipv4.icanhazip.com"] {
        if let Ok(out) = hidden_cmd("curl.exe")
            .args(["-4", "-s", "--max-time", "4", url])
            .output()
        {
            if out.status.success() {
                let raw = String::from_utf8_lossy(&out.stdout);
                if let Some(clean_ip) = parse_clean_ipv4(&raw) {
                    found_v4 = Some(clean_ip);
                    break;
                }
            }
        }
    }

    let rtt_ms = started.elapsed().as_millis() as u64;
    if found_v4.is_none() {
        return DualStackProbeSnapshot {
            checked_at: Utc::now().to_rfc3339(),
            reachable: false,
            ipv4: None,
            ipv6_full: None,
            ipv6_prefix64: None,
            rtt_ms,
            usb_tethering_detected: usb_tether,
            simultaneous_lan_wifi_detected: dual_lan_wifi,
            adapter_summary,
            adb_device_ready: adb_ready,
        };
    }

    // Se o IPv4 respondeu, testa rapidamente se a operadora 4G também entregou IPv6 nativo
    let mut found_v6_full: Option<String> = None;
    let mut found_v6_prefix: Option<String> = None;
    for url in ["https://api64.ipify.org", "https://ipv6.icanhazip.com"] {
        if let Ok(out) = hidden_cmd("curl.exe")
            .args(["-6", "-s", "--max-time", "2", url])
            .output()
        {
            if out.status.success() {
                let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if let Some(prefix) = extract_ipv6_prefix64(&raw) {
                    found_v6_full = Some(raw);
                    found_v6_prefix = Some(prefix);
                    break;
                }
            }
        }
    }

    DualStackProbeSnapshot {
        checked_at: Utc::now().to_rfc3339(),
        reachable: true,
        ipv4: found_v4,
        ipv6_full: found_v6_full,
        ipv6_prefix64: found_v6_prefix,
        rtt_ms,
        usb_tethering_detected: usb_tether,
        simultaneous_lan_wifi_detected: dual_lan_wifi,
        adapter_summary,
        adb_device_ready: adb_ready,
    }
}

/// Limpa o cache DNS do Windows (`ipconfig /flushdns`) entre sessões 4G.
pub fn default_windows_flush_dns() -> bool {
    hidden_cmd("ipconfig")
        .arg("/flushdns")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Executa o comando de ativar/desativar Modo Avião em aparelho Android via ADB USB.
pub(crate) fn set_android_airplane_mode_adb(
    adb_executable: &str,
    enable: bool,
) -> Result<(), String> {
    let state_word = if enable { "enable" } else { "disable" };
    let out = hidden_cmd(adb_executable)
        .args(["shell", "cmd", "connectivity", "airplane-mode", state_word])
        .output()
        .map_err(|e| format!("Falha ao executar ADB ('{adb_executable}'): {e}"))?;

    if out.status.success() {
        return Ok(());
    }

    // Fallback para versões Android que usam `settings put global airplane_mode_on`
    let bit = if enable { "1" } else { "0" };
    let flag_bool = if enable { "true" } else { "false" };
    let fallback = hidden_cmd(adb_executable)
        .args([
            "shell",
            "settings",
            "put",
            "global",
            "airplane_mode_on",
            bit,
        ])
        .output()
        .map_err(|e| format!("Falha no fallback ADB: {e}"))?;

    if !fallback.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "O celular recusou o comando de Modo Avião via USB: {}",
            stderr.trim()
        ));
    }

    let _ = hidden_cmd(adb_executable)
        .args([
            "shell",
            "am",
            "broadcast",
            "-a",
            "android.intent.action.AIRPLANE_MODE",
            "--ez",
            "state",
            flag_bool,
        ])
        .output();

    Ok(())
}

pub struct PostingCycleManager {
    stage: CycleStage,
    granularity: RotationGranularity,
    auto_open_staging: bool,
    advance_warmup_on_complete: bool,
    queue: Vec<CycleQueueItemDto>,
    current_index: usize,
    previous_ipv4: Option<String>,
    previous_ipv6_prefix64: Option<String>,
    approved_ipv4: Option<String>,
    approved_ipv6_prefix64: Option<String>,
    used_ipv4s: Vec<String>,
    used_ipv6_prefixes: Vec<String>,
    offline_since: Option<Instant>,
    offline_detected_during_rotation: bool,
    dns_flushed: bool,
    last_probe: Option<DualStackProbeSnapshot>,
    status_headline: String,
    status_detail: String,
    rejection_reason: Option<String>,
    probe_fn: DualStackProbeFn,
    flush_dns_fn: DnsFlushFn,
}

impl PostingCycleManager {
    pub fn new() -> Self {
        Self::with_hooks(
            Arc::new(default_windows_dual_stack_probe),
            Arc::new(default_windows_flush_dns),
        )
    }

    pub fn with_hooks(probe_fn: DualStackProbeFn, flush_dns_fn: DnsFlushFn) -> Self {
        Self {
            stage: CycleStage::Idle,
            granularity: RotationGranularity::PerProfile,
            auto_open_staging: true,
            advance_warmup_on_complete: true,
            queue: Vec::new(),
            current_index: 0,
            previous_ipv4: None,
            previous_ipv6_prefix64: None,
            approved_ipv4: None,
            approved_ipv6_prefix64: None,
            used_ipv4s: Vec::new(),
            used_ipv6_prefixes: Vec::new(),
            offline_since: None,
            offline_detected_during_rotation: false,
            dns_flushed: false,
            last_probe: None,
            status_headline: "Ciclo 4G inativo".to_string(),
            status_detail: "Conecte o celular 4G (sem contas dos canais logadas) e inicie a fila de postagem.".to_string(),
            rejection_reason: None,
            probe_fn,
            flush_dns_fn,
        }
    }

    pub fn stage(&self) -> CycleStage {
        self.stage
    }

    pub fn auto_open_staging(&self) -> bool {
        self.auto_open_staging
    }

    pub fn advance_warmup_on_complete(&self) -> bool {
        self.advance_warmup_on_complete
    }

    pub fn current_profile_id(&self) -> Option<String> {
        if matches!(
            self.stage,
            CycleStage::ReadyToOpen
                | CycleStage::InProfileSession
                | CycleStage::AwaitingAirplaneRotation
        ) {
            self.queue.get(self.current_index).map(|q| q.profile_id.clone())
        } else {
            None
        }
    }

    pub fn snapshot(&self, settings: &LauncherSettings) -> CycleStatusDto {
        let completed_count = self
            .queue
            .iter()
            .filter(|q| q.status == "completed")
            .count();
        let offline_secs = self
            .offline_since
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0);
        let adb_available = self
            .last_probe
            .as_ref()
            .map(|p| p.adb_device_ready)
            .unwrap_or(false);

        CycleStatusDto {
            stage: self.stage,
            granularity: self.granularity,
            auto_open_staging: self.auto_open_staging,
            advance_warmup_on_complete: self.advance_warmup_on_complete,
            queue: self.queue.clone(),
            current_index: self.current_index,
            completed_count,
            total_count: self.queue.len(),
            current_profile_id: self.current_profile_id(),
            previous_ipv4: self.previous_ipv4.clone(),
            previous_ipv6_prefix64: self.previous_ipv6_prefix64.clone(),
            approved_ipv4: self.approved_ipv4.clone(),
            approved_ipv6_prefix64: self.approved_ipv6_prefix64.clone(),
            used_ipv4s: self.used_ipv4s.clone(),
            used_ipv6_prefixes: self.used_ipv6_prefixes.clone(),
            blocked_home_ips: settings.blocked_home_ips.clone(),
            offline_detected_during_rotation: self.offline_detected_during_rotation,
            offline_seconds_observed: offline_secs,
            recommended_hold_seconds: settings.airplane_hold_seconds,
            dns_flushed: self.dns_flushed,
            adb_available,
            last_probe: self.last_probe.clone(),
            ethernet_disabled: false,
            connected_wifi_ssid: None,
            target_wifi_profile: Some(settings.preferred_4g_wifi_profile.clone()),
            hotspot_isolated: false,
            status_headline: self.status_headline.clone(),
            status_detail: self.status_detail.clone(),
            rejection_reason: self.rejection_reason.clone(),
        }
    }

    /// Enriquece o `CycleStatusDto` com a telemetria física das placas de rede (`ALT-005`).
    pub fn enrich_dto_with_net4g(
        mut dto: CycleStatusDto,
        net4g: &crate::net4g_switch::Net4GSwitchStatusDto,
    ) -> CycleStatusDto {
        dto.ethernet_disabled = net4g.ethernet_physically_disabled;
        dto.connected_wifi_ssid = net4g.connected_wifi_ssid.clone();
        dto.target_wifi_profile = net4g
            .resolved_target_profile
            .clone()
            .or_else(|| Some(net4g.preferred_wifi_query.clone()));
        dto.hotspot_isolated = net4g.active
            && net4g.ethernet_physically_disabled
            && net4g.connected_to_target_hotspot
            && net4g.violation_reason.is_none();
        dto
    }

    /// Bloqueia imediatamente (Fail-Closed) a liberação de contas caso o guardião físico detecte
    /// cabo Ethernet religado ou sequestro de SSID Wi-Fi durante o ciclo.
    pub fn enforce_physical_isolation_violation(
        &mut self,
        reason: String,
        settings: &LauncherSettings,
    ) -> CycleStatusDto {
        if matches!(
            self.stage,
            CycleStage::ReadyToOpen | CycleStage::AwaitingAirplaneRotation
        ) {
            self.stage = CycleStage::AwaitingAirplaneRotation;
            self.approved_ipv4 = None;
            self.approved_ipv6_prefix64 = None;
            self.dns_flushed = false;
            self.status_headline = "🛑 Violação de Isolamento Físico 4G Bloqueada!".to_string();
            self.status_detail = reason.clone();
            self.rejection_reason = Some(reason);
        }
        self.snapshot(settings)
    }

    pub fn probe_raw(&self, adb_executable: &str) -> DualStackProbeSnapshot {
        (self.probe_fn)(adb_executable)
    }

    pub fn probe_fn_clone(&self) -> DualStackProbeFn {
        self.probe_fn.clone()
    }

    pub fn start_cycle(
        &mut self,
        all_profiles: &[AccountProfileRecord],
        input: StartCycleInput,
        settings: &LauncherSettings,
        has_active_sessions: bool,
    ) -> Result<CycleStatusDto, String> {
        if has_active_sessions {
            return Err(
                "Feche todas as janelas de perfil abertas antes de iniciar o Ciclo de Postagem 4G."
                    .to_string(),
            );
        }
        if all_profiles.is_empty() {
            return Err("Cadastre pelo menos 1 perfil no painel antes de iniciar o Ciclo 4G.".to_string());
        }

        let selected_records: Vec<AccountProfileRecord> = if input.profile_ids.is_empty() {
            all_profiles.to_vec()
        } else {
            let mut list = Vec::new();
            for pid in &input.profile_ids {
                if let Some(found) = all_profiles.iter().find(|p| &p.id == pid) {
                    if !list.iter().any(|x: &AccountProfileRecord| x.id == found.id) {
                        list.push(found.clone());
                    }
                }
            }
            list
        };

        if selected_records.is_empty() {
            return Err("Nenhum perfil válido foi selecionado para a fila do Ciclo 4G.".to_string());
        }

        self.queue = selected_records
            .iter()
            .enumerate()
            .map(|(idx, p)| CycleQueueItemDto {
                profile_id: p.id.clone(),
                display_name: p.display_name.clone(),
                group_id: p.group_id.clone(),
                color_hex: p.color_hex.clone(),
                position: idx + 1,
                status: if idx == 0 {
                    "current".to_string()
                } else {
                    "queued".to_string()
                },
                assigned_ipv4: None,
                assigned_ipv6_prefix64: None,
                completed_at: None,
            })
            .collect();

        self.granularity = input.granularity;
        self.auto_open_staging = input.auto_open_staging;
        self.advance_warmup_on_complete = input.advance_warmup_on_complete;
        self.current_index = 0;
        self.previous_ipv4 = None;
        self.previous_ipv6_prefix64 = None;
        self.approved_ipv4 = None;
        self.approved_ipv6_prefix64 = None;
        self.used_ipv4s.clear();
        self.used_ipv6_prefixes.clear();
        self.offline_since = None;
        self.offline_detected_during_rotation = false;
        self.dns_flushed = false;
        self.rejection_reason = None;
        self.stage = CycleStage::AwaitingAirplaneRotation;

        // Sonda imediatamente o IP inicial da fila
        let probe = (self.probe_fn)(&settings.adb_executable);
        self.evaluate_probe_for_current_step(probe, settings, false);
        Ok(self.snapshot(settings))
    }

    pub fn stop_cycle(&mut self, settings: &LauncherSettings) -> CycleStatusDto {
        self.stage = CycleStage::Idle;
        self.queue.clear();
        self.current_index = 0;
        self.approved_ipv4 = None;
        self.approved_ipv6_prefix64 = None;
        self.offline_since = None;
        self.offline_detected_during_rotation = false;
        self.rejection_reason = None;
        self.status_headline = "Ciclo 4G encerrado".to_string();
        self.status_detail = "Você pode iniciar um novo ciclo de postagem quando quiser.".to_string();
        self.snapshot(settings)
    }

    /// Pulso do Radar 4G durante a espera de Modo Avião (ou revalidação manual).
    pub fn probe_cycle_step(
        &mut self,
        settings: &LauncherSettings,
        has_active_sessions: bool,
    ) -> CycleStatusDto {
        let probe = (self.probe_fn)(&settings.adb_executable);
        if matches!(
            self.stage,
            CycleStage::AwaitingAirplaneRotation | CycleStage::ReadyToOpen
        ) {
            self.evaluate_probe_for_current_step(probe, settings, has_active_sessions);
        } else {
            self.last_probe = Some(probe);
        }
        self.snapshot(settings)
    }

    /// Fase 1 (sob lock rápido): valida pré-condições e liga o Modo Avião via ADB,
    /// retornando o tempo de retenção para que o chamador aguarde sem segurar mutex global.
    pub fn begin_adb_airplane_rotation(
        &mut self,
        settings: &LauncherSettings,
        has_active_sessions: bool,
    ) -> Result<Duration, String> {
        if has_active_sessions {
            return Err(
                "BLOQUEADO: Feche o navegador aberto antes de girar o Modo Avião pelo USB."
                    .to_string(),
            );
        }
        if !matches!(
            self.stage,
            CycleStage::AwaitingAirplaneRotation | CycleStage::ReadyToOpen
        ) {
            return Err("Inicie um Ciclo 4G antes de girar o Modo Avião.".to_string());
        }
        if !check_adb_device_ready(&settings.adb_executable) {
            return Err(
                "Nenhum celular Android com 'Depuração USB' autorizada foi detectado no cabo. Toque no Modo Avião manualmente no celular (o radar detecta sozinho!) ou ative a Depuração USB."
                    .to_string(),
            );
        }

        set_android_airplane_mode_adb(&settings.adb_executable, true)?;
        self.stage = CycleStage::AwaitingAirplaneRotation;
        self.approved_ipv4 = None;
        self.approved_ipv6_prefix64 = None;
        self.dns_flushed = false;
        self.rejection_reason = None;
        self.offline_detected_during_rotation = true;
        self.offline_since = Some(Instant::now());
        self.status_headline = format!(
            "✈ MODO AVIÃO USB ATIVO ({}s) — Trocando IP na torre...",
            settings.airplane_hold_seconds.clamp(5, 60)
        );
        self.status_detail =
            "Modo Avião acionado via cabo USB (ADB). Aguardando renovação da sessão de dados 4G."
                .to_string();

        Ok(Duration::from_secs(
            settings.airplane_hold_seconds.clamp(5, 60) as u64,
        ))
    }

    /// Fase 3 (sob lock rápido): avalia a sonda final após desligar o Modo Avião via ADB.
    pub fn finish_adb_airplane_rotation(
        &mut self,
        final_probe: DualStackProbeSnapshot,
        settings: &LauncherSettings,
        has_active_sessions: bool,
    ) -> CycleStatusDto {
        if matches!(
            self.stage,
            CycleStage::AwaitingAirplaneRotation | CycleStage::ReadyToOpen
        ) {
            self.evaluate_probe_for_current_step(final_probe, settings, has_active_sessions);
        } else {
            self.last_probe = Some(final_probe);
        }
        self.snapshot(settings)
    }

    /// Gira o Modo Avião automaticamente via Cabo USB (ADB) e valida o novo IP 4G.
    pub fn rotate_via_adb(
        &mut self,
        settings: &LauncherSettings,
        has_active_sessions: bool,
    ) -> Result<CycleStatusDto, String> {
        let hold = self.begin_adb_airplane_rotation(settings, has_active_sessions)?;
        thread::sleep(hold);

        set_android_airplane_mode_adb(&settings.adb_executable, false)?;

        // Aguarda até ~24s pelo retorno da sessão de dados 4G da operadora
        let mut final_probe = (self.probe_fn)(&settings.adb_executable);
        for _ in 0..11 {
            if final_probe.reachable && final_probe.ipv4.is_some() {
                break;
            }
            thread::sleep(Duration::from_secs(2));
            final_probe = (self.probe_fn)(&settings.adb_executable);
        }

        Ok(self.finish_adb_airplane_rotation(final_probe, settings, false))
    }

    /// Verifica Fail-Closed se o perfil atual da fila pode ser aberto agora e retorna `(profile_id, ipv4, ipv6_prefix)`.
    pub fn validate_before_opening_current(
        &mut self,
        settings: &LauncherSettings,
        has_active_sessions: bool,
    ) -> Result<(String, String, Option<String>), String> {
        if has_active_sessions {
            return Err(
                "Já existe uma janela de perfil aberta. No Ciclo 4G, abra apenas 1 conta por vez."
                    .to_string(),
            );
        }
        if self.stage != CycleStage::ReadyToOpen {
            return Err(
                self.rejection_reason.clone().unwrap_or_else(|| {
                    "Aguardando confirmação de novo IP 4G inédito via Modo Avião antes de liberar esta conta."
                        .to_string()
                }),
            );
        }

        // Reconfirma ao vivo o IP no exato segundo de abrir o Chrome (Fail-Closed contra queda de última hora no Wi-Fi!)
        let live = (self.probe_fn)(&settings.adb_executable);
        self.evaluate_probe_for_current_step(live, settings, false);
        if self.stage != CycleStage::ReadyToOpen {
            return Err(
                self.rejection_reason.clone().unwrap_or_else(|| {
                    "A conexão 4G caiu ou mudou para um IP proibido no momento da abertura. Verifique o Modo Avião."
                        .to_string()
                }),
            );
        }

        let profile_id = self
            .current_profile_id()
            .ok_or_else(|| "Nenhum perfil posicionado na fila atual.".to_string())?;
        let ipv4 = self
            .approved_ipv4
            .clone()
            .ok_or_else(|| "IP 4G ainda não validado.".to_string())?;
        let ipv6_prefix = self.approved_ipv6_prefix64.clone();

        Ok((profile_id, ipv4, ipv6_prefix))
    }

    /// Chamado imediatamente após o `chrome.exe` do perfil atual iniciar com sucesso.
    pub fn mark_current_opened(
        &mut self,
        ipv4: &str,
        ipv6_prefix64: Option<&str>,
        settings: &LauncherSettings,
    ) -> CycleStatusDto {
        if !self.used_ipv4s.iter().any(|x| x == ipv4) {
            self.used_ipv4s.push(ipv4.to_string());
        }
        if let Some(p6) = ipv6_prefix64 {
            if !self.used_ipv6_prefixes.iter().any(|x| x == p6) {
                self.used_ipv6_prefixes.push(p6.to_string());
            }
        }

        let prof_name = if let Some(item) = self.queue.get_mut(self.current_index) {
            item.status = "current".to_string();
            item.assigned_ipv4 = Some(ipv4.to_string());
            item.assigned_ipv6_prefix64 = ipv6_prefix64.map(str::to_string);
            item.display_name.clone()
        } else {
            "Perfil".to_string()
        };

        self.stage = CycleStage::InProfileSession;
        self.rejection_reason = None;
        self.status_headline = format!("🎬 Postando em: {prof_name} (IP {ipv4})");
        self.status_detail =
            "Suba o vídeo manualmente no YouTube Studio. Quando terminar, clique em 'Concluir Post & Trocar IP 4G' (não ligue o Modo Avião antes de clicar!)."
                .to_string();
        self.snapshot(settings)
    }

    /// Conclui (ou pula) o perfil atual após o navegador ter sido fechado com segurança.
    pub fn advance_after_browser_closed(
        &mut self,
        skipped: bool,
        settings: &LauncherSettings,
    ) -> CycleStatusDto {
        if self.queue.is_empty() || self.current_index >= self.queue.len() {
            self.stage = CycleStage::Completed;
            return self.snapshot(settings);
        }

        let prev_group = self.queue[self.current_index].group_id.clone();
        let used_v4_in_step = self.queue[self.current_index]
            .assigned_ipv4
            .clone()
            .or_else(|| self.approved_ipv4.clone());
        let used_v6_in_step = self.queue[self.current_index]
            .assigned_ipv6_prefix64
            .clone()
            .or_else(|| self.approved_ipv6_prefix64.clone());

        if let Some(v4) = used_v4_in_step {
            self.previous_ipv4 = Some(v4);
        }
        if let Some(v6) = used_v6_in_step {
            self.previous_ipv6_prefix64 = Some(v6);
        }

        self.queue[self.current_index].status = if skipped {
            "skipped".to_string()
        } else {
            "completed".to_string()
        };
        self.queue[self.current_index].completed_at = Some(Utc::now().to_rfc3339());

        self.current_index += 1;
        if self.current_index >= self.queue.len() {
            self.stage = CycleStage::Completed;
            self.approved_ipv4 = None;
            self.approved_ipv6_prefix64 = None;
            self.offline_since = None;
            self.rejection_reason = None;
            self.status_headline = "✅ CICLO DE POSTAGEM 4G FINALIZADO!".to_string();
            self.status_detail = format!(
                "Todas as {} contas da fila foram processadas com {} IP(s) 4G único(s).",
                self.queue.len(),
                self.used_ipv4s.len()
            );
            return self.snapshot(settings);
        }

        self.queue[self.current_index].status = "current".to_string();
        let next_name = self.queue[self.current_index].display_name.clone();
        let next_group = self.queue[self.current_index].group_id.clone();

        // Se o perfil anterior foi apenas PULADO sem nem ter aberto navegador e já havia IP inédito aprovado, reaproveita!
        if skipped
            && self
                .approved_ipv4
                .as_ref()
                .is_some_and(|ip| !self.used_ipv4s.contains(ip))
        {
            self.stage = CycleStage::ReadyToOpen;
            self.status_headline = format!("🟢 Pronto para abrir: {next_name}");
            return self.snapshot(settings);
        }

        // Modo por Linha (5+5+5): só exige Modo Avião quando muda de Linha!
        if self.granularity == RotationGranularity::PerGroup
            && next_group == prev_group
            && self.previous_ipv4.is_some()
        {
            self.approved_ipv4 = self.previous_ipv4.clone();
            self.approved_ipv6_prefix64 = self.previous_ipv6_prefix64.clone();
            self.stage = CycleStage::ReadyToOpen;
            self.rejection_reason = None;
            self.status_headline = format!(
                "🟢 Mesma Linha ({next_group}) • Pronto para abrir: {next_name}"
            );
            self.status_detail =
                "Modo por Bloco/Linha ativo: mantendo o mesmo IP 4G para as contas desta linha."
                    .to_string();
            return self.snapshot(settings);
        }

        // Padrão (1 IP novo por perfil, ou mudança de linha): exige rotação Modo Avião!
        self.stage = CycleStage::AwaitingAirplaneRotation;
        self.approved_ipv4 = None;
        self.approved_ipv6_prefix64 = None;
        self.offline_since = None;
        self.offline_detected_during_rotation = false;
        self.dns_flushed = false;
        self.rejection_reason = None;
        self.status_headline = format!(
            "✈ ATIVE O MODO AVIÃO POR {}s PARA LIBERAR '{}'",
            settings.airplane_hold_seconds, next_name
        );
        self.status_detail =
            "Navegador anterior 100% fechado. Ligue o Modo Avião no celular por 15s e depois desligue — o painel detecta a queda e o novo IP sozinho!"
                .to_string();

        self.snapshot(settings)
    }

    fn evaluate_probe_for_current_step(
        &mut self,
        probe: DualStackProbeSnapshot,
        settings: &LauncherSettings,
        has_active_sessions: bool,
    ) {
        self.last_probe = Some(probe.clone());

        if has_active_sessions {
            self.stage = CycleStage::AwaitingAirplaneRotation;
            self.approved_ipv4 = None;
            self.rejection_reason = Some(
                "Há um navegador aberto! Feche todas as contas antes de validar o novo IP 4G."
                    .to_string(),
            );
            return;
        }

        let next_name = self
            .queue
            .get(self.current_index)
            .map(|q| q.display_name.clone())
            .unwrap_or_else(|| "Próximo Perfil".to_string());

        // 1. Sem internet -> Celular entrou em Modo Avião!
        let Some(ipv4) = probe.ipv4.clone() else {
            self.stage = CycleStage::AwaitingAirplaneRotation;
            self.approved_ipv4 = None;
            self.approved_ipv6_prefix64 = None;
            self.dns_flushed = false;
            self.rejection_reason = None;
            self.offline_detected_during_rotation = true;
            let since = self.offline_since.get_or_insert_with(Instant::now);
            let elapsed = since.elapsed().as_secs();
            let target = settings.airplane_hold_seconds as u64;

            if elapsed < target {
                let remaining = target - elapsed;
                self.status_headline = format!(
                    "✈ MODO AVIÃO DETECTADO ({elapsed}s / {target}s) — Aguarde mais {remaining}s..."
                );
                self.status_detail =
                    "Conexão 4G cortada com sucesso (nenhum vazamento de Wi-Fi). Mantenha o Modo Avião ligado até zerar o contador."
                        .to_string();
            } else {
                self.status_headline = format!(
                    "✈ {elapsed}s COMPLETOS! Pode desligar o Modo Avião no celular agora."
                );
                self.status_detail =
                    "Assim que o 4G reconectar na antena, o painel validará o novo IP e limpará o DNS automaticamente."
                        .to_string();
            }
            return;
        };

        // 2. Proteção Fail-Closed contra queda no Wi-Fi / Cabo Residencial fixo
        if settings.blocked_home_ips.iter().any(|b| b.trim() == ipv4) {
            self.stage = CycleStage::AwaitingAirplaneRotation;
            self.approved_ipv4 = None;
            self.approved_ipv6_prefix64 = None;
            self.dns_flushed = false;
            self.rejection_reason = Some(format!(
                "BLOQUEIO ANTI-VAZAMENTO: O PC está saindo pelo seu IP Residencial proibido ({ipv4})! Desative o Wi-Fi / Cabo de rede do PC e deixe apenas o 4G ligado."
            ));
            self.status_headline = "🛑 Vazamento Wi-Fi/Cabo Residencial Bloqueado!".to_string();
            self.status_detail =
                "Desconecte o Wi-Fi ou cabo Ethernet do Windows para que apenas a ancoragem 4G tenha rota."
                    .to_string();
            return;
        }

        // 3. Verifica se o IPv4 precisa ser inédito (sempre em PerProfile, ou ao mudar de linha em PerGroup)
        let must_be_fresh_ip = self.granularity == RotationGranularity::PerProfile
            || self.current_index == 0
            || self
                .queue
                .get(self.current_index.saturating_sub(1))
                .map(|prev| {
                    self.queue
                        .get(self.current_index)
                        .map(|curr| curr.group_id != prev.group_id)
                        .unwrap_or(true)
                })
                .unwrap_or(true);

        if must_be_fresh_ip {
            let repeated_prev = self.previous_ipv4.as_deref() == Some(ipv4.as_str());
            let repeated_in_cycle = self.used_ipv4s.iter().any(|u| u == &ipv4);

            if repeated_prev || repeated_in_cycle {
                self.stage = CycleStage::AwaitingAirplaneRotation;
                self.approved_ipv4 = None;
                self.approved_ipv6_prefix64 = None;
                self.dns_flushed = false;

                if self.offline_detected_during_rotation {
                    // O Modo Avião chegou a ser ligado/desligado, mas a operadora reciclou o mesmo IP CGNAT!
                    self.offline_detected_during_rotation = false;
                    self.offline_since = None;
                    self.rejection_reason = Some(format!(
                        "⚠ A operadora 4G devolveu um IP já utilizado neste ciclo ({ipv4})! Ligue o Modo Avião novamente por {}–20 segundos completos para forçar outra porta na antena.",
                        settings.airplane_hold_seconds
                    ));
                    self.status_headline =
                        "⚠ Operadora repetiu o IP CGNAT — Repita o Modo Avião (20s)".to_string();
                } else {
                    self.rejection_reason = Some(format!(
                        "Ainda conectado no IP anterior ({ipv4}). Ligue o Modo Avião no celular por {}s e depois desligue.",
                        settings.airplane_hold_seconds
                    ));
                    self.status_headline = format!(
                        "✈ Ligue o Modo Avião por {}s para liberar '{next_name}'",
                        settings.airplane_hold_seconds
                    );
                }
                return;
            }

            // 4. Se a operadora entregou IPv6 nativo, garante que o bloco /64 também girou!
            if let Some(ref p6) = probe.ipv6_prefix64 {
                let v6_repeated = self.previous_ipv6_prefix64.as_deref() == Some(p6.as_str())
                    || self.used_ipv6_prefixes.iter().any(|u| u == p6);
                if v6_repeated {
                    self.stage = CycleStage::AwaitingAirplaneRotation;
                    self.approved_ipv4 = None;
                    self.approved_ipv6_prefix64 = None;
                    self.dns_flushed = false;
                    self.offline_detected_during_rotation = false;
                    self.offline_since = None;
                    self.rejection_reason = Some(format!(
                        "⚠ O IPv4 mudou ({ipv4}), mas o prefixo IPv6 4G ({p6}::/64) continuou idêntico ao de outra conta deste ciclo! Ligue o Modo Avião por 15s novamente."
                    ));
                    self.status_headline =
                        "⚠ Prefixo IPv6 4G repetido — Repita o Modo Avião".to_string();
                    return;
                }
            }
        }

        // 5. APROVADO! Executa flush DNS (se ainda não limpou para este IP) e libera o próximo perfil!
        if self.approved_ipv4.as_deref() != Some(ipv4.as_str()) || !self.dns_flushed {
            self.dns_flushed = (self.flush_dns_fn)();
        }
        self.approved_ipv4 = Some(ipv4.clone());
        self.approved_ipv6_prefix64 = probe.ipv6_prefix64.clone();
        self.offline_since = None;
        self.rejection_reason = None;
        self.stage = CycleStage::ReadyToOpen;

        let v6_badge = probe
            .ipv6_prefix64
            .as_ref()
            .map(|p| format!(" + IPv6 {p}::/64"))
            .unwrap_or_default();
        self.status_headline = format!(
            "🟢 IP 4G INÉDITO CONFIRMADO ({ipv4}{v6_badge}) — Pronto para '{next_name}'!"
        );
        self.status_detail = if probe.simultaneous_lan_wifi_detected {
            "⚠ Novo IP validado e DNS limpo, mas notamos Wi-Fi/Cabo ligado junto com o 4G. Recomendamos desligar o Wi-Fi do PC."
                .to_string()
        } else {
            "Cache DNS do Windows limpo (ipconfig /flushdns). Clique no botão verde para abrir o perfil isolado."
                .to_string()
        };
    }
}

impl Default for PostingCycleManager {
    fn default() -> Self {
        Self::new()
    }
}
