//! Motor Win32 `netsh` / WLAN e Orquestrador Transacional de Isolamento Físico 4G (`ALT-005` — `SP-22` & `SP-23`).
//!
//! Responsável por:
//! 1. Decodificar saídas do `netsh.exe` em UTF-8 ou OEM CP850 (Windows 11 pt-BR e en-US) sem corrupção;
//! 2. Validar rigorosamente todos os nomes de interfaces e perfis Wi-Fi contra Command/Argument Injection (`R-4G-07`);
//! 3. Classificar com precisão adaptadores Ethernet físicos dedicados (`Ethernet`) vs. virtuais intocáveis (`vEthernet (WSL)`, Hyper-V, WireGuard, Loopback) (`R-4G-03`);
//! 4. Resolver de forma determinística e Fail-Closed o perfil Wi-Fi salvo (`"s24 plus"` -> `"S24+ de Brenda"`, normalizando `+` <-> `plus`) (`R-4G-04`);
//! 5. Comandá-los no Windows via `Net4GSystemBackend` com suporte nativo a processos elevados (`TokenElevation`) e fallback seguro via UAC (`ShellExecuteExW("runas")`);
//! 6. Orquestrar transacionalmente (`Net4GSwitchController`) o desligamento físico do cabo `Ethernet`, a blindagem de redes Wi-Fi concorrentes (`auto` -> `manual`), a conexão exclusiva no S24+ e o rollback atômico em disco (`net4g_state.json`).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::browser_proc::is_current_process_elevated;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Tabela completa de mapeamento OEM CP850 (`0x80..=0xFF`) usada pelo console Windows em pt-BR/Europa Ocidental.
const CP850_UPPER_HALF: [char; 128] = [
    'Ç', 'ü', 'é', 'â', 'ä', 'à', 'å', 'ç', 'ê', 'ë', 'è', 'ï', 'î', 'ì', 'Ä', 'Å',
    'É', 'æ', 'Æ', 'ô', 'ö', 'ò', 'û', 'ù', 'ÿ', 'Ö', 'Ü', 'ø', '£', 'Ø', '×', 'ƒ',
    'á', 'í', 'ó', 'ú', 'ñ', 'Ñ', 'ª', 'º', '¿', '®', '¬', '½', '¼', '¡', '«', '»',
    '░', '▒', '▓', '│', '┤', 'Á', 'Â', 'À', '©', '╣', '║', '╗', '╝', '¢', '¥', '┐',
    '└', '┴', '┬', '├', '─', '┼', 'ã', 'Ã', '╚', '╔', '╩', '╦', '╠', '═', '╬', '¤',
    'ð', 'Ð', 'Ê', 'Ë', 'È', 'ı', 'Í', 'Î', 'Ï', '┘', '┌', '█', '▄', '¦', 'Ì', '▀',
    'Ó', 'ß', 'Ô', 'Ò', 'õ', 'Õ', 'µ', 'þ', 'Þ', 'Ú', 'Û', 'Ù', 'ý', 'Ý', '¯', '´',
    '\u{00AD}', '±', '‗', '¾', '¶', '§', '÷', '¸', '°', '¨', '·', '¹', '³', '²', '■', '\u{00A0}',
];

/// Erros tipados e Fail-Closed do subsistema de comutação física 4G (`ALT-005`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Net4GError {
    #[error("Identificador de rede inválido ou inseguro em '{field}': {reason}")]
    UnsafeIdentifier { field: &'static str, reason: String },

    #[error(
        "O perfil Wi-Fi '{requested}' não foi encontrado entre os perfis já salvos neste PC ({saved_summary}). Conecte-se uma primeira vez no Windows ou selecione o perfil correto."
    )]
    SavedHotspotProfileNotFound {
        requested: String,
        saved_summary: String,
    },

    #[error(
        "A busca pelo Wi-Fi 4G '{requested}' encontrou mais de um perfil salvo compatível ({candidates:?}). Selecione o nome exato do perfil no painel para evitar conexão ambígua."
    )]
    AmbiguousHotspotProfile {
        requested: String,
        candidates: Vec<String>,
    },

    #[error("Nenhuma placa Wi-Fi física foi detectada no Windows para conectar ao hotspot '{0}'.")]
    WifiInterfaceNotFound(String),

    #[error(
        "Permissão de Administrador negada ou cancelada no UAC ao tentar alterar a placa '{interface_name}'. Abra o painel pelo 'Iniciar-Painel.bat' ou confirme a janela do UAC."
    )]
    ElevationRequiredOrCanceled { interface_name: String },

    #[error("Falha ao executar comando de rede '{operation}': {detail}")]
    CommandFailed {
        operation: &'static str,
        detail: String,
    },

    #[error(
        "BLOQUEIO FAIL-CLOSED: A placa de cabo '{interface_name}' permaneceu ativa após o comando de desligamento. Abortando ativação do Modo 4G por segurança."
    )]
    EthernetStillActiveAfterDisable { interface_name: String },

    #[error(
        "Feche todas as janelas de perfil abertas antes de alternar o isolamento físico de rede 4G."
    )]
    ActiveBrowserSessionsOpen,

    #[error("Falha de persistência no estado de recuperação 4G: {0}")]
    StatePersistence(String),
}

/// Categoria física/funcional de uma interface de rede do Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetInterfaceKind {
    /// Placa de cabo Ethernet física dedicada (`Ethernet`, `Ethernet 2`, etc.).
    PhysicalEthernet,
    /// Adaptador sem fio dedicado (`Wi-Fi`, `Wi-Fi 2`, etc.).
    Wifi,
    /// Adaptadores virtuais, túneis ou barramentos USB (`vEthernet`, `WSL`, `Hyper-V`, `WireGuard`, `Loopback`, `RNDIS`).
    VirtualOrIgnored,
}

/// Fotografia de uma interface reportada por `netsh interface show interface`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostNetInterfaceInfo {
    pub name: String,
    pub admin_enabled: bool,
    pub connected: bool,
    pub dedicated: bool,
    pub kind: NetInterfaceKind,
}

/// Modo de conexão automática de um perfil Wi-Fi salvo no Windows (`wlansvc`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WifiProfileConnectionMode {
    Auto,
    Manual,
}

impl WifiProfileConnectionMode {
    pub fn as_netsh_value(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Manual => "manual",
        }
    }
}

/// Estado em tempo real de uma interface WLAN reportado por `netsh wlan show interfaces`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WlanInterfaceStatus {
    pub name: String,
    pub connected: bool,
    pub ssid: Option<String>,
    pub profile_name: Option<String>,
    pub signal_percent: Option<u8>,
    pub radio_hardware_on: bool,
    pub radio_software_on: bool,
}

/// Decodifica bytes emitidos por utilitários nativos do Windows (`netsh.exe`, `ipconfig.exe`):
/// usa UTF-8 quando válido e aplica fallback determinístico CP850 para consoles OEM pt-BR.
pub fn decode_windows_cli_output(bytes: &[u8]) -> String {
    if let Ok(valid_utf8) = std::str::from_utf8(bytes) {
        return valid_utf8.to_string();
    }
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b < 0x80 {
            out.push(b as char);
        } else {
            out.push(CP850_UPPER_HALF[(b - 0x80) as usize]);
        }
    }
    out
}

/// Valida um nome de interface ou de perfil Wi-Fi contra qualquer tentativa de Command/Argument Injection (`R-4G-07`).
pub fn validate_safe_net_identifier(
    field: &'static str,
    raw: &str,
) -> Result<String, Net4GError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Net4GError::UnsafeIdentifier {
            field,
            reason: "valor vazio".to_string(),
        });
    }
    if trimmed.chars().count() > 64 {
        return Err(Net4GError::UnsafeIdentifier {
            field,
            reason: "excede o limite máximo de 64 caracteres".to_string(),
        });
    }

    const FORBIDDEN_CHARS: &[char] = &[
        '"', ';', '&', '|', '`', '$', '<', '>', '^', '%', '\0', '\r', '\n', '\\',
    ];

    for ch in trimmed.chars() {
        if ch.is_control() || FORBIDDEN_CHARS.contains(&ch) {
            return Err(Net4GError::UnsafeIdentifier {
                field,
                reason: format!("contém caractere proibido {:?}", ch),
            });
        }
    }

    if trimmed.contains("..") || trimmed.starts_with('/') || trimmed.starts_with('-') {
        return Err(Net4GError::UnsafeIdentifier {
            field,
            reason: "contém sequência de travessia de caminho ou flag de comando".to_string(),
        });
    }

    Ok(trimmed.to_string())
}

fn fold_ascii_lowercase(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            'á' | 'à' | 'ã' | 'â' | 'ä' | 'Á' | 'À' | 'Ã' | 'Â' | 'Ä' => out.push('a'),
            'é' | 'è' | 'ê' | 'ë' | 'É' | 'È' | 'Ê' | 'Ë' => out.push('e'),
            'í' | 'ì' | 'î' | 'ï' | 'Í' | 'Ì' | 'Î' | 'Ï' => out.push('i'),
            'ó' | 'ò' | 'õ' | 'ô' | 'ö' | 'Ó' | 'Ò' | 'Õ' | 'Ô' | 'Ö' => out.push('o'),
            'ú' | 'ù' | 'û' | 'ü' | 'Ú' | 'Ù' | 'Û' | 'Ü' => out.push('u'),
            'ç' | 'Ç' => out.push('c'),
            'ñ' | 'Ñ' => out.push('n'),
            other => {
                for lc in other.to_lowercase() {
                    out.push(lc);
                }
            }
        }
    }
    out
}

/// Classifica uma interface do Windows garantindo que `vEthernet (WSL)`, Hyper-V, WireGuard, etc.
/// jamais sejam tratadas como cabo Ethernet físico (`R-4G-03`).
pub fn classify_net_interface(name: &str, dedicated: bool) -> NetInterfaceKind {
    if !dedicated {
        return NetInterfaceKind::VirtualOrIgnored;
    }

    let folded = fold_ascii_lowercase(name);
    let virtual_keywords = [
        "vethernet",
        "wsl",
        "hyper-v",
        "hyperv",
        "virtualbox",
        "vmware",
        "loopback",
        "wireguard",
        "wintun",
        "wg-",
        "tailscale",
        "tap-",
        "tun",
        "bluetooth",
        "rndis",
        "ndis",
        "teredo",
        "isatap",
        "docker",
    ];
    if virtual_keywords.iter().any(|kw| folded.contains(kw)) {
        return NetInterfaceKind::VirtualOrIgnored;
    }

    let wifi_keywords = ["wi-fi", "wifi", "wireless", "sem fio", "wlan"];
    if wifi_keywords.iter().any(|kw| folded.contains(kw)) {
        return NetInterfaceKind::Wifi;
    }

    let ethernet_keywords = [
        "ethernet",
        "conexao local",
        "local area connection",
        "rede local",
        "lan",
    ];
    if ethernet_keywords.iter().any(|kw| folded.contains(kw)) {
        return NetInterfaceKind::PhysicalEthernet;
    }

    NetInterfaceKind::VirtualOrIgnored
}

/// Faz o parsing determinístico de `netsh interface show interface` (pt-BR e en-US).
pub fn parse_netsh_interfaces(raw: &str) -> Vec<HostNetInterfaceInfo> {
    let mut list = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('-') {
            continue;
        }

        let mut parts = trimmed.split_whitespace();
        let Some(col_admin) = parts.next() else {
            continue;
        };
        let Some(col_state) = parts.next() else {
            continue;
        };
        let Some(col_type) = parts.next() else {
            continue;
        };

        let admin_low = fold_ascii_lowercase(col_admin);
        let admin_enabled = match admin_low.as_str() {
            "habilitado" | "enabled" | "ativado" => true,
            "desabilitado" | "disabled" | "desativado" => false,
            // Linha de cabeçalho ("Estado adm. ...") ou rodapé
            _ => continue,
        };

        let state_low = fold_ascii_lowercase(col_state);
        let connected = matches!(state_low.as_str(), "conectado" | "connected");

        let type_low = fold_ascii_lowercase(col_type);
        let dedicated = matches!(type_low.as_str(), "dedicado" | "dedicated");

        let rest_name: Vec<&str> = parts.collect();
        if rest_name.is_empty() {
            continue;
        }
        let name = rest_name.join(" ");
        let kind = classify_net_interface(&name, dedicated);

        list.push(HostNetInterfaceInfo {
            name,
            admin_enabled,
            connected,
            dedicated,
            kind,
        });
    }

    list
}

/// Faz o parsing determinístico de `netsh wlan show profiles` (pt-BR e en-US),
/// retornando os nomes exatos dos perfis salvos no Windows.
pub fn parse_netsh_wlan_profiles(raw: &str) -> Vec<String> {
    let mut profiles: Vec<String> = Vec::new();

    for line in raw.lines() {
        let Some((lhs, rhs)) = line.split_once(':') else {
            continue;
        };
        let profile_name = rhs.trim();
        if profile_name.is_empty() {
            continue;
        }
        if profile_name.starts_with('<') && profile_name.ends_with('>') {
            continue;
        }

        let lhs_folded = fold_ascii_lowercase(lhs.trim());
        let is_profile_entry = lhs_folded.contains("user profile")
            || lhs_folded.contains("perfis de usu")
            || lhs_folded.contains("perfil de usu")
            || lhs_folded.contains("perfil de todos os usu");

        if is_profile_entry && !profiles.iter().any(|existing| existing == profile_name) {
            profiles.push(profile_name.to_string());
        }
    }

    profiles
}

/// Extrai o modo de conexão (`Auto` vs `Manual`) de `netsh wlan show profile name="..."`.
pub fn parse_netsh_profile_connection_mode(raw: &str) -> WifiProfileConnectionMode {
    for line in raw.lines() {
        let Some((lhs, rhs)) = line.split_once(':') else {
            continue;
        };
        let lhs_folded = fold_ascii_lowercase(lhs.trim());
        if lhs_folded.contains("modo de conex") || lhs_folded.contains("connection mode") {
            let rhs_folded = fold_ascii_lowercase(rhs.trim());
            if rhs_folded.contains("automatic") || rhs_folded.contains("automaticamente") {
                return WifiProfileConnectionMode::Auto;
            }
            return WifiProfileConnectionMode::Manual;
        }
    }
    WifiProfileConnectionMode::Manual
}

/// Faz o parsing determinístico de `netsh wlan show interfaces` (pt-BR e en-US).
pub fn parse_netsh_wlan_interfaces(raw: &str) -> Vec<WlanInterfaceStatus> {
    let mut interfaces: Vec<WlanInterfaceStatus> = Vec::new();
    let mut current: Option<WlanInterfaceStatus> = None;

    for line in raw.lines() {
        let Some((lhs_raw, rhs_raw)) = line.split_once(':') else {
            continue;
        };
        let key = fold_ascii_lowercase(lhs_raw.trim());
        let val = rhs_raw.trim();

        if key == "nome" || key == "name" {
            if let Some(prev) = current.take() {
                interfaces.push(prev);
            }
            if !val.is_empty() {
                current = Some(WlanInterfaceStatus {
                    name: val.to_string(),
                    connected: false,
                    ssid: None,
                    profile_name: None,
                    signal_percent: None,
                    radio_hardware_on: true,
                    radio_software_on: true,
                });
            }
            continue;
        }

        let Some(ref mut iface) = current else {
            continue;
        };

        if key == "estado" || key == "state" {
            let v_low = fold_ascii_lowercase(val);
            iface.connected = (v_low == "conectado" || v_low == "connected")
                && !v_low.contains("desconectado")
                && !v_low.contains("disconnected");
        } else if key == "ssid" {
            if !val.is_empty() {
                iface.ssid = Some(val.to_string());
            }
        } else if key == "perfil" || key == "profile" {
            if !val.is_empty() {
                iface.profile_name = Some(val.to_string());
            }
        } else if key == "sinal" || key == "signal" {
            let digits: String = val.chars().filter(|c| c.is_ascii_digit()).collect();
            if let Ok(pct) = digits.parse::<u8>() {
                iface.signal_percent = Some(pct.min(100));
            }
        } else if key.contains("status de radio") || key.contains("radio status") || key.is_empty() {
            let v_low = fold_ascii_lowercase(val);
            if v_low.contains("hardware") {
                iface.radio_hardware_on =
                    !v_low.contains("desativado") && !v_low.contains("off");
            }
            if v_low.contains("software") {
                iface.radio_software_on =
                    !v_low.contains("desativado") && !v_low.contains("off");
            }
        }
    }

    if let Some(last) = current {
        interfaces.push(last);
    }

    // Também captura linha continuada de "software Ativado/Desativado" sem dois-pontos
    for line in raw.lines() {
        if line.contains(':') {
            continue;
        }
        let v_low = fold_ascii_lowercase(line.trim());
        if v_low.starts_with("software ") {
            if let Some(last) = interfaces.last_mut() {
                last.radio_software_on =
                    !v_low.contains("desativado") && !v_low.contains("off");
            }
        }
    }

    interfaces
}

/// Normaliza um nome de rede/hotspot convertendo `'+'` em `" plus "` e extraindo tokens alfanuméricos.
/// Exemplo: `"S24+ de Brenda"` -> `["s24", "plus", "de", "brenda"]`; `"s24 plus"` -> `["s24", "plus"]`.
pub fn normalize_hotspot_tokens(input: &str) -> Vec<String> {
    let expanded = fold_ascii_lowercase(input).replace('+', " plus ");
    expanded
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .map(str::to_string)
        .collect()
}

fn contains_ordered_subsequence(haystack: &[String], needle: &[String]) -> bool {
    if needle.is_empty() {
        return false;
    }
    let mut n_idx = 0usize;
    for item in haystack {
        if item == &needle[n_idx] {
            n_idx += 1;
            if n_idx == needle.len() {
                return true;
            }
        }
    }
    false
}

/// Resolve de forma determinística e Fail-Closed o perfil Wi-Fi salvo correspondente ao hotspot 4G (`R-4G-04`).
///
/// Regras:
/// 1. Valida `requested_query` contra caracteres de injeção (`validate_safe_net_identifier`).
/// 2. Prioridade 1: Igualdade exata (case-insensitive) com o nome salvo no Windows.
/// 3. Prioridade 2: Igualdade exata da lista completa de tokens normalizados (`+` <-> `plus`).
/// 4. Prioridade 3: Subsequência ordenada de todos os tokens da busca nos tokens do perfil salvo
///    (ex.: `"s24 plus"` -> `["s24", "plus"]` encontra de forma única `"S24+ de Brenda"`).
/// 5. Se zero perfis salvos casarem -> `SavedHotspotProfileNotFound`.
/// 6. Se mais de um perfil salvo casar na mesma prioridade -> `AmbiguousHotspotProfile` (nunca adivinha!).
pub fn resolve_saved_hotspot_profile(
    requested_query: &str,
    saved_profiles: &[String],
) -> Result<String, Net4GError> {
    let clean_query = validate_safe_net_identifier("preferred_4g_wifi_profile", requested_query)?;

    let saved_summary = if saved_profiles.is_empty() {
        "nenhum perfil Wi-Fi salvo".to_string()
    } else {
        saved_profiles.join(", ")
    };

    if saved_profiles.is_empty() {
        return Err(Net4GError::SavedHotspotProfileNotFound {
            requested: clean_query,
            saved_summary,
        });
    }

    // Prioridade 1: Igualdade literal case-insensitive
    let exact_ci: Vec<&String> = saved_profiles
        .iter()
        .filter(|p| fold_ascii_lowercase(p.trim()) == fold_ascii_lowercase(&clean_query))
        .collect();
    if exact_ci.len() == 1 {
        return validate_safe_net_identifier("saved_wifi_profile", exact_ci[0]);
    }
    if exact_ci.len() > 1 {
        return Err(Net4GError::AmbiguousHotspotProfile {
            requested: clean_query,
            candidates: exact_ci.into_iter().cloned().collect(),
        });
    }

    let query_tokens = normalize_hotspot_tokens(&clean_query);
    if query_tokens.is_empty() {
        return Err(Net4GError::SavedHotspotProfileNotFound {
            requested: clean_query,
            saved_summary,
        });
    }

    // Prioridade 2: Igualdade exata de todos os tokens normalizados (`+` <-> `plus`)
    let exact_tokens: Vec<&String> = saved_profiles
        .iter()
        .filter(|p| normalize_hotspot_tokens(p) == query_tokens)
        .collect();
    if exact_tokens.len() == 1 {
        return validate_safe_net_identifier("saved_wifi_profile", exact_tokens[0]);
    }
    if exact_tokens.len() > 1 {
        return Err(Net4GError::AmbiguousHotspotProfile {
            requested: clean_query,
            candidates: exact_tokens.into_iter().cloned().collect(),
        });
    }

    // Prioridade 3: Todos os tokens da consulta contidos em ordem no perfil salvo (ex.: ["s24", "plus"] em ["s24", "plus", "de", "brenda"])
    let ordered_matches: Vec<&String> = saved_profiles
        .iter()
        .filter(|p| {
            let p_tokens = normalize_hotspot_tokens(p);
            contains_ordered_subsequence(&p_tokens, &query_tokens)
        })
        .collect();

    match ordered_matches.len() {
        0 => Err(Net4GError::SavedHotspotProfileNotFound {
            requested: clean_query,
            saved_summary,
        }),
        1 => validate_safe_net_identifier("saved_wifi_profile", ordered_matches[0]),
        _ => Err(Net4GError::AmbiguousHotspotProfile {
            requested: clean_query,
            candidates: ordered_matches.into_iter().cloned().collect(),
        }),
    }
}

/// Contrato abstrato do subsistema de rede do SO para permitir testes determinísticos de estresse, segurança e caos.
pub trait Net4GSystemBackend: Send + Sync {
    fn list_interfaces(&self) -> Result<Vec<HostNetInterfaceInfo>, Net4GError>;
    fn set_interface_admin_enabled(
        &self,
        interface_name: &str,
        enabled: bool,
    ) -> Result<(), Net4GError>;
    fn list_saved_wifi_profiles(&self) -> Result<Vec<String>, Net4GError>;
    fn get_wifi_profile_connection_mode(
        &self,
        profile_name: &str,
    ) -> Result<WifiProfileConnectionMode, Net4GError>;
    fn set_wifi_profile_connection_mode(
        &self,
        profile_name: &str,
        mode: WifiProfileConnectionMode,
    ) -> Result<(), Net4GError>;
    fn query_wlan_interfaces(&self) -> Result<Vec<WlanInterfaceStatus>, Net4GError>;
    fn connect_saved_wifi(
        &self,
        wifi_interface: &str,
        profile_name: &str,
    ) -> Result<(), Net4GError>;
    fn disconnect_wifi(&self, wifi_interface: &str) -> Result<(), Net4GError>;
    fn flush_dns(&self) -> Result<(), Net4GError>;
}

fn netsh_executable_path() -> &'static str {
    if cfg!(windows) {
        r"C:\Windows\System32\netsh.exe"
    } else {
        "netsh"
    }
}

fn ipconfig_executable_path() -> &'static str {
    if cfg!(windows) {
        r"C:\Windows\System32\ipconfig.exe"
    } else {
        "ipconfig"
    }
}

fn hidden_system_cmd(program: &str) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Executa `C:\Windows\System32\netsh.exe` com elevação UAC (`ShellExecuteExW` verbo `"runas"`)
/// quando o processo atual não foi iniciado como Administrador.
/// Os argumentos já passaram obrigatoriamente por `validate_safe_net_identifier` (`R-4G-07`).
#[cfg(windows)]
fn run_netsh_interface_elevated_uac(
    safe_interface_name: &str,
    enabled: bool,
) -> Result<(), Net4GError> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let admin_state = if enabled { "enabled" } else { "disabled" };
    if safe_interface_name.contains('\'') {
        return Err(Net4GError::UnsafeIdentifier {
            field: "interface_name",
            reason: "apóstrofo não permitido em parâmetro ShellExecuteExW".to_string(),
        });
    }
    // `safe_interface_name` já é garantido sem `"`, `'`, `\`, `;`, `&`, `|`, etc.
    let params = format!(
        "interface set interface name=\"{safe_interface_name}\" admin={admin_state}"
    );

    let verb_w: Vec<u16> = std::ffi::OsStr::new("runas")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let file_w: Vec<u16> = std::ffi::OsStr::new(netsh_executable_path())
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let params_w: Vec<u16> = std::ffi::OsStr::new(&params)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut sei = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS,
            lpVerb: PCWSTR(verb_w.as_ptr()),
            lpFile: PCWSTR(file_w.as_ptr()),
            lpParameters: PCWSTR(params_w.as_ptr()),
            nShow: SW_HIDE.0,
            ..Default::default()
        };

        if ShellExecuteExW(&mut sei).is_err() {
            return Err(Net4GError::ElevationRequiredOrCanceled {
                interface_name: safe_interface_name.to_string(),
            });
        }

        if !sei.hProcess.is_invalid() && !sei.hProcess.0.is_null() {
            // Aguarda até 25s para o comando elevado concluir
            let wait_rc = WaitForSingleObject(sei.hProcess, 25_000);
            let mut exit_code: u32 = 1;
            let got_code = GetExitCodeProcess(sei.hProcess, &mut exit_code).is_ok();
            let _ = CloseHandle(sei.hProcess);

            if wait_rc.0 != 0 {
                return Err(Net4GError::CommandFailed {
                    operation: "netsh interface set interface (UAC)",
                    detail: format!(
                        "tempo esgotado aguardando conclusão para '{safe_interface_name}'"
                    ),
                });
            }
            if !got_code || exit_code != 0 {
                return Err(Net4GError::CommandFailed {
                    operation: "netsh interface set interface (UAC)",
                    detail: format!(
                        "netsh elevado retornou código {exit_code} para '{safe_interface_name}'"
                    ),
                });
            }
        }
    }

    Ok(())
}

#[cfg(not(windows))]
fn run_netsh_interface_elevated_uac(
    safe_interface_name: &str,
    _enabled: bool,
) -> Result<(), Net4GError> {
    Err(Net4GError::ElevationRequiredOrCanceled {
        interface_name: safe_interface_name.to_string(),
    })
}

/// Implementação real de produção no Windows 11 via `netsh.exe` e `ipconfig.exe`.
#[derive(Debug, Default, Clone)]
pub struct WindowsNetshBackend;

impl WindowsNetshBackend {
    pub fn new() -> Self {
        Self
    }

    fn run_netsh(&self, operation: &'static str, args: &[&str]) -> Result<String, Net4GError> {
        let out = hidden_system_cmd(netsh_executable_path())
            .args(args)
            .output()
            .map_err(|e| Net4GError::CommandFailed {
                operation,
                detail: e.to_string(),
            })?;

        let stdout = decode_windows_cli_output(&out.stdout);
        let stderr = decode_windows_cli_output(&out.stderr);
        if !out.status.success() {
            let detail = if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else if !stdout.trim().is_empty() {
                stdout.trim().to_string()
            } else {
                format!("código de saída {:?}", out.status.code())
            };
            return Err(Net4GError::CommandFailed { operation, detail });
        }

        Ok(stdout)
    }
}

impl Net4GSystemBackend for WindowsNetshBackend {
    fn list_interfaces(&self) -> Result<Vec<HostNetInterfaceInfo>, Net4GError> {
        let raw = self.run_netsh(
            "netsh interface show interface",
            &["interface", "show", "interface"],
        )?;
        Ok(parse_netsh_interfaces(&raw))
    }

    fn set_interface_admin_enabled(
        &self,
        interface_name: &str,
        enabled: bool,
    ) -> Result<(), Net4GError> {
        let safe_name = validate_safe_net_identifier("interface_name", interface_name)?;
        let admin_arg = if enabled {
            "admin=enabled"
        } else {
            "admin=disabled"
        };
        let name_arg = format!("name={safe_name}");

        if is_current_process_elevated() {
            self.run_netsh(
                "netsh interface set interface",
                &["interface", "set", "interface", &name_arg, admin_arg],
            )?;
            return Ok(());
        }

        // Tenta execução direta primeiro; se o Windows exigir elevação, aciona UAC controlado.
        if self
            .run_netsh(
                "netsh interface set interface",
                &["interface", "set", "interface", &name_arg, admin_arg],
            )
            .is_ok()
        {
            return Ok(());
        }

        run_netsh_interface_elevated_uac(&safe_name, enabled)
    }

    fn list_saved_wifi_profiles(&self) -> Result<Vec<String>, Net4GError> {
        let raw = self.run_netsh("netsh wlan show profiles", &["wlan", "show", "profiles"])?;
        Ok(parse_netsh_wlan_profiles(&raw))
    }

    fn get_wifi_profile_connection_mode(
        &self,
        profile_name: &str,
    ) -> Result<WifiProfileConnectionMode, Net4GError> {
        let safe_profile = validate_safe_net_identifier("wifi_profile", profile_name)?;
        let name_arg = format!("name={safe_profile}");
        let raw = self.run_netsh(
            "netsh wlan show profile",
            &["wlan", "show", "profile", &name_arg],
        )?;
        Ok(parse_netsh_profile_connection_mode(&raw))
    }

    fn set_wifi_profile_connection_mode(
        &self,
        profile_name: &str,
        mode: WifiProfileConnectionMode,
    ) -> Result<(), Net4GError> {
        let safe_profile = validate_safe_net_identifier("wifi_profile", profile_name)?;
        let name_arg = format!("name={safe_profile}");
        let mode_arg = format!("connectionmode={}", mode.as_netsh_value());
        let _ = self.run_netsh(
            "netsh wlan set profileparameter",
            &["wlan", "set", "profileparameter", &name_arg, &mode_arg],
        )?;
        Ok(())
    }

    fn query_wlan_interfaces(&self) -> Result<Vec<WlanInterfaceStatus>, Net4GError> {
        let raw = self.run_netsh(
            "netsh wlan show interfaces",
            &["wlan", "show", "interfaces"],
        )?;
        Ok(parse_netsh_wlan_interfaces(&raw))
    }

    fn connect_saved_wifi(
        &self,
        wifi_interface: &str,
        profile_name: &str,
    ) -> Result<(), Net4GError> {
        let safe_iface = validate_safe_net_identifier("wifi_interface", wifi_interface)?;
        let safe_profile = validate_safe_net_identifier("wifi_profile", profile_name)?;
        let name_arg = format!("name={safe_profile}");
        let iface_arg = format!("interface={safe_iface}");
        let _ = self.run_netsh(
            "netsh wlan connect",
            &["wlan", "connect", &name_arg, &iface_arg],
        )?;
        Ok(())
    }

    fn disconnect_wifi(&self, wifi_interface: &str) -> Result<(), Net4GError> {
        let safe_iface = validate_safe_net_identifier("wifi_interface", wifi_interface)?;
        let iface_arg = format!("interface={safe_iface}");
        let _ = self.run_netsh("netsh wlan disconnect", &["wlan", "disconnect", &iface_arg])?;
        Ok(())
    }

    fn flush_dns(&self) -> Result<(), Net4GError> {
        let out = hidden_system_cmd(ipconfig_executable_path())
            .arg("/flushdns")
            .output()
            .map_err(|e| Net4GError::CommandFailed {
                operation: "ipconfig /flushdns",
                detail: e.to_string(),
            })?;
        if !out.status.success() {
            return Err(Net4GError::CommandFailed {
                operation: "ipconfig /flushdns",
                detail: decode_windows_cli_output(&out.stderr),
            });
        }
        Ok(())
    }
}

/// Snapshot atômico persistido em `dados-perfis/catalog/net4g_state.json` antes de qualquer
/// mutação de adaptadores do Windows (`R-4G-08`), garantindo rollback 100% fiel mesmo após crash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pre4GNetworkSnapshot {
    pub activated_at: String,
    pub target_wifi_profile: String,
    pub wifi_interface_name: String,
    pub disabled_ethernet_interfaces: Vec<String>,
    pub wifi_was_admin_disabled: bool,
    pub target_original_mode: WifiProfileConnectionMode,
    pub demoted_wifi_profiles: Vec<String>,
    pub previous_connected_ssid: Option<String>,
}

/// Política de espera de associação WLAN após comandar `netsh wlan connect`.
#[derive(Debug, Clone, Copy)]
pub struct Net4GConnectWaitPolicy {
    pub max_polls: usize,
    pub poll_interval: Duration,
}

impl Net4GConnectWaitPolicy {
    pub fn production() -> Self {
        Self {
            max_polls: 15,
            poll_interval: Duration::from_millis(350),
        }
    }

    pub fn immediate_for_tests() -> Self {
        Self {
            max_polls: 1,
            poll_interval: Duration::ZERO,
        }
    }
}

/// Fotografia completa em tempo real do Isolamento Físico 4G enviada para o Painel Cyber-Telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Net4GSwitchStatusDto {
    pub active: bool,
    pub recovery_pending: bool,
    pub process_elevated: bool,
    pub preferred_wifi_query: String,
    pub resolved_target_profile: Option<String>,
    pub saved_wifi_profiles: Vec<String>,
    pub ethernet_interfaces: Vec<HostNetInterfaceInfo>,
    pub ethernet_physically_disabled: bool,
    pub wifi_interface_name: Option<String>,
    pub connected_wifi_ssid: Option<String>,
    pub wifi_signal_percent: Option<u8>,
    pub connected_to_target_hotspot: bool,
    pub demoted_auto_wifi_profiles: Vec<String>,
    pub status_headline: String,
    pub status_detail: String,
    pub violation_reason: Option<String>,
}

#[derive(Debug, Clone)]
struct SimulatedNetState {
    interfaces: Vec<HostNetInterfaceInfo>,
    saved_profiles_order: Vec<String>,
    profile_modes: BTreeMap<String, WifiProfileConnectionMode>,
    connected_ssid: Option<String>,
    hotspot_transmitting: bool,
    hotspot_signal_percent: u8,
    fail_disable_ethernet: bool,
    fail_demote_wifi_profile: Option<String>,
    dns_flush_count: usize,
}

/// Backend em memória determinístico e thread-safe para testes unitários, de estresse, segurança e caos,
/// garantindo zero efeito colateral nas placas reais do host Windows durante `cargo test`.
#[derive(Debug, Clone)]
pub struct SimulatedNet4GBackend {
    inner: Arc<Mutex<SimulatedNetState>>,
}

impl Default for SimulatedNet4GBackend {
    fn default() -> Self {
        Self::new_default_host()
    }
}

impl SimulatedNet4GBackend {
    /// Espelha fielmente a topologia real do PC Windows 11 inspecionada no plano `ALT-005`:
    /// - `Ethernet` física dedicada ligada;
    /// - `Wi-Fi` dedicada desligada/desconectada;
    /// - `vEthernet (WSL (Hyper-V firewall))` virtual ativa (intocável);
    /// - Perfis salvos: `iPhone de Brenda` (Auto), `cbk` (Manual), `SOBRALFIT` (Manual),
    ///   `brisa-4745389` (Auto) e `S24+ de Brenda` (Manual).
    pub fn new_default_host() -> Self {
        let interfaces = vec![
            HostNetInterfaceInfo {
                name: "Ethernet".to_string(),
                admin_enabled: true,
                connected: true,
                dedicated: true,
                kind: NetInterfaceKind::PhysicalEthernet,
            },
            HostNetInterfaceInfo {
                name: "Wi-Fi".to_string(),
                admin_enabled: true,
                connected: false,
                dedicated: true,
                kind: NetInterfaceKind::Wifi,
            },
            HostNetInterfaceInfo {
                name: "vEthernet (WSL (Hyper-V firewall))".to_string(),
                admin_enabled: true,
                connected: true,
                dedicated: true,
                kind: NetInterfaceKind::VirtualOrIgnored,
            },
        ];

        let saved_profiles_order = vec![
            "iPhone de Brenda".to_string(),
            "cbk".to_string(),
            "SOBRALFIT".to_string(),
            "brisa-4745389".to_string(),
            "S24+ de Brenda".to_string(),
        ];

        let mut profile_modes = BTreeMap::new();
        profile_modes.insert("iPhone de Brenda".to_string(), WifiProfileConnectionMode::Auto);
        profile_modes.insert("cbk".to_string(), WifiProfileConnectionMode::Manual);
        profile_modes.insert("SOBRALFIT".to_string(), WifiProfileConnectionMode::Manual);
        profile_modes.insert("brisa-4745389".to_string(), WifiProfileConnectionMode::Auto);
        profile_modes.insert("S24+ de Brenda".to_string(), WifiProfileConnectionMode::Manual);

        Self {
            inner: Arc::new(Mutex::new(SimulatedNetState {
                interfaces,
                saved_profiles_order,
                profile_modes,
                connected_ssid: None,
                hotspot_transmitting: true,
                hotspot_signal_percent: 94,
                fail_disable_ethernet: false,
                fail_demote_wifi_profile: None,
                dns_flush_count: 0,
            })),
        }
    }

    pub fn set_hotspot_transmitting(&self, transmitting: bool) {
        if let Ok(mut st) = self.inner.lock() {
            st.hotspot_transmitting = transmitting;
            if !transmitting && st.connected_ssid.as_deref() == Some("S24+ de Brenda") {
                st.connected_ssid = None;
                for iface in &mut st.interfaces {
                    if iface.kind == NetInterfaceKind::Wifi {
                        iface.connected = false;
                    }
                }
            }
        }
    }

    pub fn force_rogue_wifi_connection(&self, rogue_ssid: &str) {
        if let Ok(mut st) = self.inner.lock() {
            st.connected_ssid = Some(rogue_ssid.to_string());
            for iface in &mut st.interfaces {
                if iface.kind == NetInterfaceKind::Wifi {
                    iface.admin_enabled = true;
                    iface.connected = true;
                }
            }
        }
    }

    pub fn force_replug_ethernet(&self) {
        if let Ok(mut st) = self.inner.lock() {
            for iface in &mut st.interfaces {
                if iface.kind == NetInterfaceKind::PhysicalEthernet {
                    iface.admin_enabled = true;
                    iface.connected = true;
                }
            }
        }
    }

    pub fn set_fail_disable_ethernet(&self, fail: bool) {
        if let Ok(mut st) = self.inner.lock() {
            st.fail_disable_ethernet = fail;
        }
    }

    pub fn set_fail_demote_wifi_profile(&self, profile_name: Option<&str>) {
        if let Ok(mut st) = self.inner.lock() {
            st.fail_demote_wifi_profile = profile_name.map(str::to_string);
        }
    }

    pub fn is_interface_enabled(&self, name: &str) -> bool {
        self.inner
            .lock()
            .ok()
            .and_then(|st| {
                st.interfaces
                    .iter()
                    .find(|i| i.name == name)
                    .map(|i| i.admin_enabled)
            })
            .unwrap_or(false)
    }

    pub fn profile_mode(&self, profile: &str) -> Option<WifiProfileConnectionMode> {
        self.inner
            .lock()
            .ok()
            .and_then(|st| st.profile_modes.get(profile).copied())
    }

    pub fn connected_ssid(&self) -> Option<String> {
        self.inner
            .lock()
            .ok()
            .and_then(|st| st.connected_ssid.clone())
    }

    pub fn dns_flush_count(&self) -> usize {
        self.inner
            .lock()
            .map(|st| st.dns_flush_count)
            .unwrap_or(0)
    }
}

impl Net4GSystemBackend for SimulatedNet4GBackend {
    fn list_interfaces(&self) -> Result<Vec<HostNetInterfaceInfo>, Net4GError> {
        let st = self.inner.lock().map_err(|_| Net4GError::CommandFailed {
            operation: "sim list_interfaces",
            detail: "lock poisoned".to_string(),
        })?;
        Ok(st.interfaces.clone())
    }

    fn set_interface_admin_enabled(
        &self,
        interface_name: &str,
        enabled: bool,
    ) -> Result<(), Net4GError> {
        let safe_name = validate_safe_net_identifier("interface_name", interface_name)?;
        let mut st = self.inner.lock().map_err(|_| Net4GError::CommandFailed {
            operation: "sim set_interface_admin_enabled",
            detail: "lock poisoned".to_string(),
        })?;

        let fail_disable_eth = st.fail_disable_ethernet;
        let Some(iface) = st.interfaces.iter_mut().find(|i| i.name == safe_name) else {
            return Err(Net4GError::CommandFailed {
                operation: "sim set_interface_admin_enabled",
                detail: format!("interface '{safe_name}' não encontrada"),
            });
        };

        if iface.kind == NetInterfaceKind::PhysicalEthernet && !enabled && fail_disable_eth {
            // Simula recusa de UAC ou falha silenciosa do driver mantendo a placa ativa
            return Ok(());
        }

        iface.admin_enabled = enabled;
        if iface.kind == NetInterfaceKind::PhysicalEthernet {
            iface.connected = enabled;
        } else if iface.kind == NetInterfaceKind::Wifi && !enabled {
            iface.connected = false;
            st.connected_ssid = None;
        }
        Ok(())
    }

    fn list_saved_wifi_profiles(&self) -> Result<Vec<String>, Net4GError> {
        let st = self.inner.lock().map_err(|_| Net4GError::CommandFailed {
            operation: "sim list_saved_wifi_profiles",
            detail: "lock poisoned".to_string(),
        })?;
        Ok(st.saved_profiles_order.clone())
    }

    fn get_wifi_profile_connection_mode(
        &self,
        profile_name: &str,
    ) -> Result<WifiProfileConnectionMode, Net4GError> {
        let safe_profile = validate_safe_net_identifier("wifi_profile", profile_name)?;
        let st = self.inner.lock().map_err(|_| Net4GError::CommandFailed {
            operation: "sim get_wifi_profile_connection_mode",
            detail: "lock poisoned".to_string(),
        })?;
        Ok(st
            .profile_modes
            .get(&safe_profile)
            .copied()
            .unwrap_or(WifiProfileConnectionMode::Manual))
    }

    fn set_wifi_profile_connection_mode(
        &self,
        profile_name: &str,
        mode: WifiProfileConnectionMode,
    ) -> Result<(), Net4GError> {
        let safe_profile = validate_safe_net_identifier("wifi_profile", profile_name)?;
        let mut st = self.inner.lock().map_err(|_| Net4GError::CommandFailed {
            operation: "sim set_wifi_profile_connection_mode",
            detail: "lock poisoned".to_string(),
        })?;
        if mode == WifiProfileConnectionMode::Manual
            && st.fail_demote_wifi_profile.as_deref() == Some(safe_profile.as_str())
        {
            return Err(Net4GError::CommandFailed {
                operation: "sim set_wifi_profile_connection_mode",
                detail: format!("perfil '{safe_profile}' bloqueado por política de grupo simulada"),
            });
        }
        st.profile_modes.insert(safe_profile, mode);
        Ok(())
    }

    fn query_wlan_interfaces(&self) -> Result<Vec<WlanInterfaceStatus>, Net4GError> {
        let st = self.inner.lock().map_err(|_| Net4GError::CommandFailed {
            operation: "sim query_wlan_interfaces",
            detail: "lock poisoned".to_string(),
        })?;
        let mut out = Vec::new();
        for iface in st.interfaces.iter().filter(|i| i.kind == NetInterfaceKind::Wifi) {
            let connected = iface.admin_enabled && st.connected_ssid.is_some();
            out.push(WlanInterfaceStatus {
                name: iface.name.clone(),
                connected,
                ssid: if connected {
                    st.connected_ssid.clone()
                } else {
                    None
                },
                profile_name: if connected {
                    st.connected_ssid.clone()
                } else {
                    None
                },
                signal_percent: if connected {
                    Some(st.hotspot_signal_percent)
                } else {
                    None
                },
                radio_hardware_on: true,
                radio_software_on: iface.admin_enabled,
            });
        }
        Ok(out)
    }

    fn connect_saved_wifi(
        &self,
        wifi_interface: &str,
        profile_name: &str,
    ) -> Result<(), Net4GError> {
        let safe_iface = validate_safe_net_identifier("wifi_interface", wifi_interface)?;
        let safe_profile = validate_safe_net_identifier("wifi_profile", profile_name)?;
        let mut st = self.inner.lock().map_err(|_| Net4GError::CommandFailed {
            operation: "sim connect_saved_wifi",
            detail: "lock poisoned".to_string(),
        })?;

        if !st.saved_profiles_order.iter().any(|p| p == &safe_profile) {
            return Err(Net4GError::SavedHotspotProfileNotFound {
                requested: safe_profile,
                saved_summary: st.saved_profiles_order.join(", "),
            });
        }

        let hotspot_on = if safe_profile == "S24+ de Brenda" {
            st.hotspot_transmitting
        } else {
            true
        };

        let Some(iface) = st
            .interfaces
            .iter_mut()
            .find(|i| i.name == safe_iface && i.kind == NetInterfaceKind::Wifi)
        else {
            return Err(Net4GError::WifiInterfaceNotFound(safe_profile));
        };

        if !iface.admin_enabled {
            return Err(Net4GError::CommandFailed {
                operation: "sim connect_saved_wifi",
                detail: "interface Wi-Fi desativada".to_string(),
            });
        }

        if hotspot_on {
            iface.connected = true;
            st.connected_ssid = Some(safe_profile);
        } else {
            iface.connected = false;
            st.connected_ssid = None;
        }
        Ok(())
    }

    fn disconnect_wifi(&self, wifi_interface: &str) -> Result<(), Net4GError> {
        let safe_iface = validate_safe_net_identifier("wifi_interface", wifi_interface)?;
        let mut st = self.inner.lock().map_err(|_| Net4GError::CommandFailed {
            operation: "sim disconnect_wifi",
            detail: "lock poisoned".to_string(),
        })?;
        st.connected_ssid = None;
        for iface in &mut st.interfaces {
            if iface.name == safe_iface && iface.kind == NetInterfaceKind::Wifi {
                iface.connected = false;
            }
        }
        Ok(())
    }

    fn flush_dns(&self) -> Result<(), Net4GError> {
        if let Ok(mut st) = self.inner.lock() {
            st.dns_flush_count += 1;
        }
        Ok(())
    }
}

/// Controlador transacional do Modo 4G (`SP-23`), responsável por:
/// - Desligar o cabo `Ethernet` físico e impedir reconexão paralela;
/// - Rebaixar redes Wi-Fi concorrentes (`brisa-4745389`, `iPhone de Brenda`) para `manual`;
/// - Promover e conectar especificamente no perfil salvo do S24+ (`"S24+ de Brenda"`);
/// - Persistir e recuperar atomicamente `net4g_state.json` mesmo após queda de energia ou crash.
pub struct Net4GSwitchController {
    backend: Arc<dyn Net4GSystemBackend>,
    state_file: PathBuf,
    wait_policy: Net4GConnectWaitPolicy,
    op_lock: Mutex<()>,
    active_snapshot: Mutex<Option<Pre4GNetworkSnapshot>>,
    recovery_loaded_on_boot: AtomicBool,
    corrupt_state_detected: AtomicBool,
}

impl Net4GSwitchController {
    pub fn new(
        backend: Arc<dyn Net4GSystemBackend>,
        catalog_dir: &Path,
        wait_policy: Net4GConnectWaitPolicy,
    ) -> Self {
        let state_file = catalog_dir.join("net4g_state.json");
        let mut initial_snap: Option<Pre4GNetworkSnapshot> = None;
        let mut recovered = false;
        let mut corrupt = false;

        if state_file.is_file() {
            match fs::read_to_string(&state_file) {
                Ok(raw) => match serde_json::from_str::<Pre4GNetworkSnapshot>(&raw) {
                    Ok(parsed) => {
                        initial_snap = Some(parsed);
                        recovered = true;
                    }
                    Err(_) => {
                        corrupt = true;
                        recovered = true;
                    }
                },
                Err(_) => {
                    corrupt = true;
                    recovered = true;
                }
            }
        }

        Self {
            backend,
            state_file,
            wait_policy,
            op_lock: Mutex::new(()),
            active_snapshot: Mutex::new(initial_snap),
            recovery_loaded_on_boot: AtomicBool::new(recovered),
            corrupt_state_detected: AtomicBool::new(corrupt),
        }
    }

    pub fn backend(&self) -> &Arc<dyn Net4GSystemBackend> {
        &self.backend
    }

    pub fn state_file_path(&self) -> &Path {
        &self.state_file
    }

    pub fn is_active(&self) -> bool {
        let has_snap = self
            .active_snapshot
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false);
        has_snap || self.corrupt_state_detected.load(Ordering::SeqCst)
    }

    /// Informa se há cabo Ethernet físico conectado agora e o Wi-Fi ainda não está no hotspot 4G
    /// (usado para capturar automaticamente o IP residencial fixo antes de cortar o cabo).
    pub fn is_on_wired_home_network_before_switch(&self, preferred_query: &str) -> bool {
        let Ok(ifaces) = self.backend.list_interfaces() else {
            return false;
        };
        let eth_connected = ifaces
            .iter()
            .any(|i| i.kind == NetInterfaceKind::PhysicalEthernet && i.admin_enabled && i.connected);
        if !eth_connected {
            return false;
        }

        let saved = self.backend.list_saved_wifi_profiles().unwrap_or_default();
        let target = resolve_saved_hotspot_profile(preferred_query, &saved).ok();
        let wlan = self.backend.query_wlan_interfaces().unwrap_or_default();
        let already_on_hotspot = target
            .as_ref()
            .map(|t| {
                wlan.iter()
                    .any(|w| w.connected && Self::ssid_matches_target(w, t))
            })
            .unwrap_or(false);

        !already_on_hotspot
    }

    fn ssid_matches_target(wlan: &WlanInterfaceStatus, target_profile: &str) -> bool {
        let t_fold = fold_ascii_lowercase(target_profile);
        if let Some(prof) = wlan.profile_name.as_deref() {
            fold_ascii_lowercase(prof) == t_fold
        } else {
            wlan.ssid
                .as_deref()
                .map(|s| fold_ascii_lowercase(s) == t_fold)
                .unwrap_or(false)
        }
    }

    fn persist_snapshot_atomic(&self, snapshot: &Pre4GNetworkSnapshot) -> Result<(), Net4GError> {
        if let Some(parent) = self.state_file.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                Net4GError::StatePersistence(format!("criar diretório {:?}: {e}", parent))
            })?;
        }
        let payload = serde_json::to_string_pretty(snapshot)
            .map_err(|e| Net4GError::StatePersistence(format!("serializar snapshot: {e}")))?;
        let tmp_name = format!("net4g_state.{}.tmp", Uuid::new_v4().simple());
        let tmp_path = self.state_file.with_file_name(tmp_name);
        let write_and_sync = (|| -> std::io::Result<()> {
            let mut file = fs::File::create(&tmp_path)?;
            file.write_all(payload.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_and_sync {
            let _ = fs::remove_file(&tmp_path);
            return Err(Net4GError::StatePersistence(format!(
                "gravar {:?}: {e}",
                tmp_path
            )));
        }
        if let Err(e) = fs::rename(&tmp_path, &self.state_file) {
            let _ = fs::remove_file(&tmp_path);
            return Err(Net4GError::StatePersistence(format!(
                "renomear {:?} -> {:?}: {e}",
                tmp_path, self.state_file
            )));
        }
        Ok(())
    }

    fn rollback_from_snapshot(&self, snapshot: &Pre4GNetworkSnapshot) {
        let _ = self.backend.disconnect_wifi(&snapshot.wifi_interface_name);
        let _ = self.backend.set_wifi_profile_connection_mode(
            &snapshot.target_wifi_profile,
            snapshot.target_original_mode,
        );
        for demoted in &snapshot.demoted_wifi_profiles {
            let _ = self
                .backend
                .set_wifi_profile_connection_mode(demoted, WifiProfileConnectionMode::Auto);
        }
        for eth_name in &snapshot.disabled_ethernet_interfaces {
            let _ = self.backend.set_interface_admin_enabled(eth_name, true);
        }
        if snapshot.wifi_was_admin_disabled {
            let _ = self
                .backend
                .set_interface_admin_enabled(&snapshot.wifi_interface_name, false);
        }
        let _ = fs::remove_file(&self.state_file);
        self.corrupt_state_detected.store(false, Ordering::SeqCst);
        self.recovery_loaded_on_boot.store(false, Ordering::SeqCst);
        if let Ok(mut guard) = self.active_snapshot.lock() {
            *guard = None;
        }
    }

    /// Liga o Modo 4G de forma transacional e Fail-Closed:
    /// 1. Recusa se houver navegador aberto (`R-4G-01`);
    /// 2. Resolve `"s24 plus"` -> `"S24+ de Brenda"` antes de mexer no cabo (`R-4G-04`);
    /// 3. Salva snapshot `net4g_state.json` em disco (`R-4G-08`);
    /// 4. Trava redes Wi-Fi concorrentes em `manual` e promove o S24+ para `auto` (`R-4G-05`);
    /// 5. Desliga todas as placas `PhysicalEthernet` (`Ethernet`) sem tocar em `vEthernet (WSL)` (`R-4G-02`, `R-4G-03`);
    /// 6. Habilita `Wi-Fi`, desconecta qualquer outro SSID e conecta especificamente no S24+.
    pub fn enable_4g_mode(
        &self,
        preferred_query: &str,
        has_active_sessions: bool,
    ) -> Result<Net4GSwitchStatusDto, Net4GError> {
        let _serial = self
            .op_lock
            .lock()
            .map_err(|_| Net4GError::StatePersistence("mutex de operação corrompido".to_string()))?;

        if has_active_sessions {
            return Err(Net4GError::ActiveBrowserSessionsOpen);
        }

        let saved_profiles = self.backend.list_saved_wifi_profiles()?;
        let target_profile = resolve_saved_hotspot_profile(preferred_query, &saved_profiles)?;

        let interfaces = self.backend.list_interfaces()?;
        let wifi_iface_info = interfaces
            .iter()
            .find(|i| i.kind == NetInterfaceKind::Wifi)
            .cloned();

        let (wifi_interface_name, wifi_was_admin_disabled) = match wifi_iface_info {
            Some(info) => (info.name, !info.admin_enabled),
            None => {
                let wlan_list = self.backend.query_wlan_interfaces()?;
                let Some(first_wlan) = wlan_list.first() else {
                    return Err(Net4GError::WifiInterfaceNotFound(target_profile));
                };
                (first_wlan.name.clone(), false)
            }
        };

        let existing_snapshot = self
            .active_snapshot
            .lock()
            .ok()
            .and_then(|g| g.clone());

        if self.corrupt_state_detected.load(Ordering::SeqCst) && existing_snapshot.is_none() {
            return Err(Net4GError::StatePersistence(
                "BLOQUEIO DE RECUPERAÇÃO (Fail-Closed): Estado 4G anterior corrompido detectado em disco. Clique em 'Desligar 4G & Religar Cabo Ethernet' primeiro para restaurar as placas antes de ativar novamente."
                    .to_string(),
            ));
        }

        let mut snapshot = if let Some(mut existing) = existing_snapshot {
            let mut changed = false;
            if existing.target_wifi_profile != target_profile {
                let _ = self.backend.set_wifi_profile_connection_mode(
                    &existing.target_wifi_profile,
                    existing.target_original_mode,
                );
                let new_orig_mode = self
                    .backend
                    .get_wifi_profile_connection_mode(&target_profile)?;
                existing.demoted_wifi_profiles.retain(|p| p != &target_profile);
                existing.target_wifi_profile = target_profile.clone();
                existing.target_original_mode = new_orig_mode;
                changed = true;
            }
            for prof in &saved_profiles {
                if prof == &target_profile {
                    continue;
                }
                if self.backend.get_wifi_profile_connection_mode(prof)?
                    == WifiProfileConnectionMode::Auto
                    && !existing.demoted_wifi_profiles.contains(prof)
                {
                    existing.demoted_wifi_profiles.push(prof.clone());
                    changed = true;
                }
            }
            if changed {
                self.persist_snapshot_atomic(&existing)?;
                if let Ok(mut guard) = self.active_snapshot.lock() {
                    *guard = Some(existing.clone());
                }
            }
            existing
        } else {
            let wlan_now = self.backend.query_wlan_interfaces().unwrap_or_default();
            let previous_connected_ssid = wlan_now
                .iter()
                .find(|w| w.connected)
                .and_then(|w| w.profile_name.clone().or_else(|| w.ssid.clone()));

            let target_original_mode = self
                .backend
                .get_wifi_profile_connection_mode(&target_profile)?;

            let mut demoted_wifi_profiles = Vec::new();
            for prof in &saved_profiles {
                if prof == &target_profile {
                    continue;
                }
                if self.backend.get_wifi_profile_connection_mode(prof)?
                    == WifiProfileConnectionMode::Auto
                {
                    demoted_wifi_profiles.push(prof.clone());
                }
            }

            let disabled_ethernet_interfaces: Vec<String> = interfaces
                .iter()
                .filter(|i| i.kind == NetInterfaceKind::PhysicalEthernet && i.admin_enabled)
                .map(|i| i.name.clone())
                .collect();

            let fresh = Pre4GNetworkSnapshot {
                activated_at: Utc::now().to_rfc3339(),
                target_wifi_profile: target_profile.clone(),
                wifi_interface_name: wifi_interface_name.clone(),
                disabled_ethernet_interfaces,
                wifi_was_admin_disabled,
                target_original_mode,
                demoted_wifi_profiles,
                previous_connected_ssid,
            };

            self.persist_snapshot_atomic(&fresh)?;
            self.corrupt_state_detected.store(false, Ordering::SeqCst);
            if let Ok(mut guard) = self.active_snapshot.lock() {
                *guard = Some(fresh.clone());
            }
            fresh
        };

        // Passo B: Rebaixa todos os outros perfis Auto -> Manual (Fail-Closed R-4G-05) e promove o S24+ -> Auto
        for prof in &saved_profiles {
            if prof == &target_profile {
                continue;
            }
            let curr_mode = match self.backend.get_wifi_profile_connection_mode(prof) {
                Ok(m) => m,
                Err(err) => {
                    self.rollback_from_snapshot(&snapshot);
                    return Err(err);
                }
            };
            if snapshot.demoted_wifi_profiles.contains(prof)
                || curr_mode == WifiProfileConnectionMode::Auto
            {
                if !snapshot.demoted_wifi_profiles.contains(prof) {
                    snapshot.demoted_wifi_profiles.push(prof.clone());
                    if let Err(err) = self.persist_snapshot_atomic(&snapshot) {
                        self.rollback_from_snapshot(&snapshot);
                        return Err(err);
                    }
                    if let Ok(mut guard) = self.active_snapshot.lock() {
                        *guard = Some(snapshot.clone());
                    }
                }
                if let Err(err) = self
                    .backend
                    .set_wifi_profile_connection_mode(prof, WifiProfileConnectionMode::Manual)
                {
                    self.rollback_from_snapshot(&snapshot);
                    return Err(err);
                }
            }
        }
        // Prova pós-condição Wi-Fi (R-4G-05): nenhum perfil concorrente pode permanecer em `Auto`!
        for prof in &saved_profiles {
            if prof == &target_profile {
                continue;
            }
            match self.backend.get_wifi_profile_connection_mode(prof) {
                Ok(WifiProfileConnectionMode::Manual) => {}
                Ok(WifiProfileConnectionMode::Auto) => {
                    self.rollback_from_snapshot(&snapshot);
                    return Err(Net4GError::CommandFailed {
                        operation: "verify_competing_wifi_demoted",
                        detail: format!(
                            "BLOQUEIO FAIL-CLOSED: O perfil Wi-Fi concorrente '{prof}' permaneceu em modo Automático!"
                        ),
                    });
                }
                Err(err) => {
                    self.rollback_from_snapshot(&snapshot);
                    return Err(err);
                }
            }
        }
        if let Err(err) = self
            .backend
            .set_wifi_profile_connection_mode(&target_profile, WifiProfileConnectionMode::Auto)
        {
            self.rollback_from_snapshot(&snapshot);
            return Err(err);
        }

        // Passo C: Desliga o cabo Ethernet físico dedicado (deixando vEthernet/WSL intactos!)
        for eth in interfaces
            .iter()
            .filter(|i| i.kind == NetInterfaceKind::PhysicalEthernet && i.admin_enabled)
        {
            if let Err(err) = self.backend.set_interface_admin_enabled(&eth.name, false) {
                self.rollback_from_snapshot(&snapshot);
                return Err(err);
            }
        }

        // Prova pós-condição: nenhuma placa Ethernet física pode continuar ativa!
        let verify_interfaces = match self.backend.list_interfaces() {
            Ok(list) => list,
            Err(err) => {
                self.rollback_from_snapshot(&snapshot);
                return Err(err);
            }
        };
        if let Some(still_up) = verify_interfaces
            .iter()
            .find(|i| i.kind == NetInterfaceKind::PhysicalEthernet && (i.admin_enabled || i.connected))
        {
            let offending = still_up.name.clone();
            self.rollback_from_snapshot(&snapshot);
            return Err(Net4GError::EthernetStillActiveAfterDisable {
                interface_name: offending,
            });
        }

        // Passo D: Garante placa Wi-Fi ligada, desconecta SSID alheio e conecta especificamente no S24+
        if verify_interfaces
            .iter()
            .any(|i| i.name == wifi_interface_name && !i.admin_enabled)
        {
            if let Err(err) = self
                .backend
                .set_interface_admin_enabled(&wifi_interface_name, true)
            {
                self.rollback_from_snapshot(&snapshot);
                return Err(err);
            }
        }

        let current_wlan = self.backend.query_wlan_interfaces().unwrap_or_default();
        for w in current_wlan.iter().filter(|w| {
            w.connected
                && (w.name != wifi_interface_name || !Self::ssid_matches_target(w, &target_profile))
        }) {
            let _ = self.backend.disconnect_wifi(&w.name);
        }

        // Se a placa primária ainda não estiver associada ao S24+, comanda conexão explícita e aguarda até `wait_policy`
        let already_associated = current_wlan.iter().any(|w| {
            w.name == wifi_interface_name
                && w.connected
                && Self::ssid_matches_target(w, &target_profile)
        });
        if !already_associated {
            let _ = self
                .backend
                .connect_saved_wifi(&wifi_interface_name, &target_profile);
            for poll_idx in 0..self.wait_policy.max_polls {
                let polled = self.backend.query_wlan_interfaces().unwrap_or_default();
                if polled.iter().any(|w| {
                    w.name == wifi_interface_name
                        && w.connected
                        && Self::ssid_matches_target(w, &target_profile)
                }) {
                    break;
                }
                if poll_idx + 1 < self.wait_policy.max_polls
                    && !self.wait_policy.poll_interval.is_zero()
                {
                    thread::sleep(self.wait_policy.poll_interval);
                }
            }
        }

        let _ = self.backend.flush_dns();
        Ok(self.build_status_unlocked(preferred_query, None))
    }

    /// Desliga o Modo 4G e restaura atomicamente o cabo Ethernet e os perfis Wi-Fi originais.
    pub fn disable_4g_mode(
        &self,
        preferred_query: &str,
        has_active_sessions: bool,
    ) -> Result<Net4GSwitchStatusDto, Net4GError> {
        let _serial = self
            .op_lock
            .lock()
            .map_err(|_| Net4GError::StatePersistence("mutex de operação corrompido".to_string()))?;

        if has_active_sessions {
            return Err(Net4GError::ActiveBrowserSessionsOpen);
        }

        let snap_opt = self.active_snapshot.lock().ok().and_then(|g| g.clone());

        if let Some(ref snap) = snap_opt {
            let _ = self.backend.disconnect_wifi(&snap.wifi_interface_name);
            let _ = self.backend.set_wifi_profile_connection_mode(
                &snap.target_wifi_profile,
                snap.target_original_mode,
            );
            for demoted in &snap.demoted_wifi_profiles {
                let _ = self
                    .backend
                    .set_wifi_profile_connection_mode(demoted, WifiProfileConnectionMode::Auto);
            }
            for eth_name in &snap.disabled_ethernet_interfaces {
                self.backend.set_interface_admin_enabled(eth_name, true)?;
            }
            if snap.wifi_was_admin_disabled {
                let _ = self
                    .backend
                    .set_interface_admin_enabled(&snap.wifi_interface_name, false);
            }
        } else {
            // Mesmo sem snapshot válido (ex.: arquivo corrompido ou acionamento manual), desconecta hotspot e religa cabos físicos desativados
            if let Ok(wlan_ifaces) = self.backend.query_wlan_interfaces() {
                for w in wlan_ifaces.iter().filter(|w| w.connected) {
                    let _ = self.backend.disconnect_wifi(&w.name);
                }
            }
        }

        // Garante que qualquer placa PhysicalEthernet desabilitada no PC volte a ficar habilitada
        if let Ok(ifaces) = self.backend.list_interfaces() {
            for eth in ifaces
                .iter()
                .filter(|i| i.kind == NetInterfaceKind::PhysicalEthernet && !i.admin_enabled)
            {
                self.backend.set_interface_admin_enabled(&eth.name, true)?;
            }
        }

        let _ = fs::remove_file(&self.state_file);
        self.corrupt_state_detected.store(false, Ordering::SeqCst);
        self.recovery_loaded_on_boot.store(false, Ordering::SeqCst);
        if let Ok(mut guard) = self.active_snapshot.lock() {
            *guard = None;
        }

        let _ = self.backend.flush_dns();
        Ok(self.build_status_unlocked(preferred_query, None))
    }

    /// Guardião contínuo chamado a cada pulso do Radar 4G e no pré-voo de abertura do navegador (`R-4G-06`):
    /// - Verifica se o cabo `Ethernet` permanece desligado;
    /// - Se o Windows tiver associado a um SSID intruso != S24+, corta o Wi-Fi intruso na hora e reconecta no S24+;
    /// - Se o Wi-Fi estiver desconectado (ex.: retorno do Modo Avião no S24+), dispara `connect_saved_wifi` no S24+.
    pub fn verify_strict_4g_isolation_or_heal(
        &self,
        preferred_query: &str,
        attempt_reconnect: bool,
    ) -> Net4GSwitchStatusDto {
        let Ok(_serial) = self.op_lock.lock() else {
            return self.build_status_unlocked(
                preferred_query,
                Some("BLOQUEIO INTERNO: Falha de sincronização no guardião 4G.".to_string()),
            );
        };

        let snap_opt = self.active_snapshot.lock().ok().and_then(|g| g.clone());
        let is_corrupt = self.corrupt_state_detected.load(Ordering::SeqCst);

        if snap_opt.is_none() && !is_corrupt {
            return self.build_status_unlocked(preferred_query, None);
        }

        if is_corrupt && snap_opt.is_none() {
            return self.build_status_unlocked(
                preferred_query,
                Some(
                    "BLOQUEIO DE RECUPERAÇÃO: Estado 4G anterior corrompido detectado em disco. Clique em 'Desligar 4G & Religar Cabo Ethernet' primeiro para restaurar as placas com segurança."
                        .to_string(),
                ),
            );
        }

        let Some(snap) = snap_opt else {
            return self.build_status_unlocked(preferred_query, None);
        };

        let mut violation: Option<String> = None;

        // 1. Verifica se alguma placa Ethernet física foi religada por fora
        if let Ok(ifaces) = self.backend.list_interfaces() {
            if let Some(active_eth) = ifaces.iter().find(|i| {
                i.kind == NetInterfaceKind::PhysicalEthernet && (i.admin_enabled || i.connected)
            }) {
                violation = Some(format!(
                    "BLOQUEIO FÍSICO (Fail-Closed): O cabo de rede '{}' foi religado durante o Modo 4G! Abertura de perfis bloqueada até cortar o cabo novamente.",
                    active_eth.name
                ));
            }
        } else {
            violation = Some(
                "BLOQUEIO FAIL-CLOSED: Não foi possível inspecionar as placas Ethernet do Windows."
                    .to_string(),
            );
        }

        // 2. Verifica estado de TODOS os adaptadores Wi-Fi contra sequestro de SSID ou retorno do Modo Avião
        if let Ok(wlan_list) = self.backend.query_wlan_interfaces() {
            for wlan in &wlan_list {
                if wlan.connected
                    && (wlan.name != snap.wifi_interface_name
                        || !Self::ssid_matches_target(wlan, &snap.target_wifi_profile))
                {
                    let rogue = wlan
                        .profile_name
                        .clone()
                        .or_else(|| wlan.ssid.clone())
                        .unwrap_or_else(|| "Rede Desconhecida".to_string());
                    let _ = self.backend.disconnect_wifi(&wlan.name);
                    let _ = self
                        .backend
                        .set_wifi_profile_connection_mode(&rogue, WifiProfileConnectionMode::Manual);
                    if wlan.name == snap.wifi_interface_name && attempt_reconnect {
                        let _ = self
                            .backend
                            .connect_saved_wifi(&wlan.name, &snap.target_wifi_profile);
                    }
                    violation = Some(format!(
                        "BLOQUEIO ANTI-SEQUESTRO WI-FI: O Windows conectou na rede intrusa '{}' ({}) em vez de '{}'! Conexão intrusa cortada imediatamente.",
                        rogue, wlan.name, snap.target_wifi_profile
                    ));
                }
            }

            if let Some(primary) = wlan_list
                .iter()
                .find(|w| w.name == snap.wifi_interface_name)
                .or_else(|| wlan_list.first())
            {
                if !primary.connected && attempt_reconnect {
                    let _ = self
                        .backend
                        .connect_saved_wifi(&primary.name, &snap.target_wifi_profile);
                }
            }
        } else if violation.is_none() {
            violation = Some(
                "BLOQUEIO FAIL-CLOSED: Não foi possível inspecionar os adaptadores Wi-Fi do Windows."
                    .to_string(),
            );
        }

        self.build_status_unlocked(preferred_query, violation)
    }

    pub fn status_snapshot(&self, preferred_query: &str) -> Net4GSwitchStatusDto {
        let _serial = self.op_lock.lock().ok();
        self.build_status_unlocked(preferred_query, None)
    }

    fn build_status_unlocked(
        &self,
        preferred_query: &str,
        explicit_violation: Option<String>,
    ) -> Net4GSwitchStatusDto {
        let snap_opt = self.active_snapshot.lock().ok().and_then(|g| g.clone());
        let corrupt = self.corrupt_state_detected.load(Ordering::SeqCst);
        let active = snap_opt.is_some() || corrupt;
        let recovery_pending = self.recovery_loaded_on_boot.load(Ordering::SeqCst);

        let saved_wifi_profiles = self
            .backend
            .list_saved_wifi_profiles()
            .unwrap_or_default();

        let resolved_target_profile = snap_opt
            .as_ref()
            .map(|s| s.target_wifi_profile.clone())
            .or_else(|| resolve_saved_hotspot_profile(preferred_query, &saved_wifi_profiles).ok());

        let (all_interfaces, list_ifaces_failed) = match self.backend.list_interfaces() {
            Ok(list) => (list, false),
            Err(_) => (Vec::new(), true),
        };
        let ethernet_interfaces: Vec<HostNetInterfaceInfo> = all_interfaces
            .iter()
            .filter(|i| i.kind == NetInterfaceKind::PhysicalEthernet)
            .cloned()
            .collect();

        let ethernet_physically_disabled = !list_ifaces_failed
            && ethernet_interfaces
                .iter()
                .all(|i| !i.admin_enabled && !i.connected);

        let wlan_interfaces = self.backend.query_wlan_interfaces().unwrap_or_default();
        let primary_wlan = snap_opt
            .as_ref()
            .and_then(|s| wlan_interfaces.iter().find(|w| w.name == s.wifi_interface_name))
            .or_else(|| wlan_interfaces.first());

        let wifi_interface_name = primary_wlan
            .map(|w| w.name.clone())
            .or_else(|| {
                all_interfaces
                    .iter()
                    .find(|i| i.kind == NetInterfaceKind::Wifi)
                    .map(|i| i.name.clone())
            });

        let connected_wifi_ssid = primary_wlan
            .filter(|w| w.connected)
            .and_then(|w| w.ssid.clone().or_else(|| w.profile_name.clone()));

        let wifi_signal_percent = primary_wlan
            .filter(|w| w.connected)
            .and_then(|w| w.signal_percent);

        let connected_to_target_hotspot = match (primary_wlan, resolved_target_profile.as_deref()) {
            (Some(w), Some(target)) => w.connected && Self::ssid_matches_target(w, target),
            _ => false,
        };

        let demoted_auto_wifi_profiles = snap_opt
            .as_ref()
            .map(|s| s.demoted_wifi_profiles.clone())
            .unwrap_or_default();

        let mut violation_reason = explicit_violation;
        if violation_reason.is_none() && active {
            if corrupt && snap_opt.is_none() {
                violation_reason = Some(
                    "BLOQUEIO DE RECUPERAÇÃO: Estado 4G anterior corrompido detectado em disco. Clique em 'Desligar 4G & Religar Cabo Ethernet' primeiro para restaurar as placas com segurança."
                        .to_string(),
                );
            } else if list_ifaces_failed {
                violation_reason = Some(
                    "BLOQUEIO FAIL-CLOSED: Não foi possível inspecionar as placas Ethernet do Windows."
                        .to_string(),
                );
            } else if let Some(eth_up) = ethernet_interfaces
                .iter()
                .find(|i| i.admin_enabled || i.connected)
            {
                violation_reason = Some(format!(
                    "BLOQUEIO FÍSICO: A placa de cabo '{}' está habilitada enquanto o Modo 4G está ativo.",
                    eth_up.name
                ));
            } else if let Some(target) = resolved_target_profile.as_deref() {
                if let Some(rogue_wlan) = wlan_interfaces.iter().find(|w| {
                    w.connected
                        && (primary_wlan.map(|p| p.name.as_str()) != Some(w.name.as_str())
                            || !Self::ssid_matches_target(w, target))
                }) {
                    let rogue_label = rogue_wlan
                        .profile_name
                        .as_deref()
                        .or(rogue_wlan.ssid.as_deref())
                        .unwrap_or("Rede Desconhecida");
                    violation_reason = Some(format!(
                        "BLOQUEIO WI-FI: Conectado em '{rogue_label}' ({}) em vez do hotspot '{target}'.",
                        rogue_wlan.name
                    ));
                } else if primary_wlan.is_some_and(|w| w.connected) && !connected_to_target_hotspot {
                    let curr = connected_wifi_ssid.as_deref().unwrap_or("SSID desconhecido");
                    violation_reason = Some(format!(
                        "BLOQUEIO WI-FI: Conectado em '{curr}' em vez do hotspot '{target}'."
                    ));
                }
            }
        }

        let target_label = resolved_target_profile
            .as_deref()
            .unwrap_or(preferred_query);

        let (status_headline, status_detail) = if let Some(ref viol) = violation_reason {
            (
                "🛑 Violação de Isolamento Físico 4G!".to_string(),
                viol.clone(),
            )
        } else if active && ethernet_physically_disabled && connected_to_target_hotspot {
            (
                format!("🟢 4G ATIVO & ISOLADO • Wi-Fi '{target_label}' + Cabo Desligado"),
                format!(
                    "Cabo Ethernet desativado no Windows e {} rede(s) Wi-Fi automática(s) travada(s) em manual.",
                    demoted_auto_wifi_profiles.len()
                ),
            )
        } else if active && ethernet_physically_disabled {
            (
                format!("📡 Cabo Desligado • Aguardando sinal do Wi-Fi '{target_label}'..."),
                "Nenhum vazamento pelo cabo ou Wi-Fi de casa! Ligue o Roteador Wi-Fi no S24+ (ou desligue o Modo Avião) para conectar sozinho."
                    .to_string(),
            )
        } else {
            (
                "🔌 Modo Cabo Padrão (4G Desligado)".to_string(),
                format!(
                    "Ao ligar o 4G, o painel desligará o cabo Ethernet e conectará especificamente em '{target_label}'."
                ),
            )
        };

        Net4GSwitchStatusDto {
            active,
            recovery_pending,
            process_elevated: is_current_process_elevated(),
            preferred_wifi_query: preferred_query.to_string(),
            resolved_target_profile,
            saved_wifi_profiles,
            ethernet_interfaces,
            ethernet_physically_disabled,
            wifi_interface_name,
            connected_wifi_ssid,
            wifi_signal_percent,
            connected_to_target_hotspot,
            demoted_auto_wifi_profiles,
            status_headline,
            status_detail,
            violation_reason,
        }
    }
}

#[cfg(test)]
mod sp22_tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    const SAMPLE_NETSH_INTERFACES_PTBR: &str = "\
Estado adm.    Estado         Tipo             Nome da interface
-------------------------------------------------------------------------
Habilitado     Conectado      Dedicado         Ethernet
Habilitado     Desconectado   Dedicado         Wi-Fi
Habilitado     Conectado      Dedicado         vEthernet (WSL (Hyper-V firewall))
Habilitado     Conectado      Interno          Loopback Pseudo-Interface 1
Habilitado     Conectado      Dedicado         WireGuard Tunnel wg-net-a
";

    const SAMPLE_NETSH_INTERFACES_ENUS: &str = "\
Admin State    State          Type             Interface Name
-------------------------------------------------------------------------
Disabled       Disconnected   Dedicated        Ethernet 2
Enabled        Connected      Dedicated        Wi-Fi
Enabled        Connected      Dedicated        VMware Network Adapter VMnet8
";

    const SAMPLE_WLAN_PROFILES_PTBR: &str = "\
Perfis na interface Wi-Fi:

Perfis da política de grupo (somente leitura)
---------------------------------
    <Nenhum>

Perfis do usuário
-------------
Todos os Perfis de Usuários: iPhone de Brenda
Todos os Perfis de Usuários: cbk
Todos os Perfis de Usuários: SOBRALFIT
Todos os Perfis de Usuários: brisa-4745389
Todos os Perfis de Usuários: S24+ de Brenda
";

    const SAMPLE_WLAN_INTERFACES_CONNECTED_PTBR: &str = "\
Há 1 interface no sistema: 

    Nome                   : Wi-Fi
    Descrição              : Realtek RTL8192EU Wireless LAN 802.11n USB 2.0 Network Adapter
    GUID                   : c7a94193-449f-40ef-b1f9-94ef9bc21f97
    Estado                 : conectado
    SSID                   : S24+ de Brenda
    BSSID                  : aa:bb:cc:dd:ee:ff
    Sinal                  : 94%
    Perfil                 : S24+ de Brenda
    Status de rádio        : hardware Ativado
                             software Ativado
";

    const SAMPLE_WLAN_INTERFACES_DISCONNECTED_PTBR: &str = "\
Há 1 interface no sistema: 

    Nome                   : Wi-Fi
    Descrição              : Realtek RTL8192EU Wireless LAN 802.11n USB 2.0 Network Adapter
    Estado                 : Desconectado
    Status de rádio        : hardware Ativado
                             software Desativado
";

    #[test]
    fn sp22_functional_parses_interfaces_protecting_virtual_nics_in_ptbr_and_enus() {
        let pt = parse_netsh_interfaces(SAMPLE_NETSH_INTERFACES_PTBR);
        assert_eq!(pt.len(), 5);

        assert_eq!(pt[0].name, "Ethernet");
        assert!(pt[0].admin_enabled);
        assert!(pt[0].connected);
        assert_eq!(pt[0].kind, NetInterfaceKind::PhysicalEthernet);

        assert_eq!(pt[1].name, "Wi-Fi");
        assert!(pt[1].admin_enabled);
        assert!(!pt[1].connected);
        assert_eq!(pt[1].kind, NetInterfaceKind::Wifi);

        // R-4G-03: vEthernet (WSL), Loopback e WireGuard JAMAIS são classificados como PhysicalEthernet!
        assert_eq!(pt[2].kind, NetInterfaceKind::VirtualOrIgnored);
        assert_eq!(pt[3].kind, NetInterfaceKind::VirtualOrIgnored);
        assert_eq!(pt[4].kind, NetInterfaceKind::VirtualOrIgnored);

        let en = parse_netsh_interfaces(SAMPLE_NETSH_INTERFACES_ENUS);
        assert_eq!(en.len(), 3);
        assert_eq!(en[0].name, "Ethernet 2");
        assert!(!en[0].admin_enabled);
        assert!(!en[0].connected);
        assert_eq!(en[0].kind, NetInterfaceKind::PhysicalEthernet);
        assert_eq!(en[1].kind, NetInterfaceKind::Wifi);
        assert_eq!(en[2].kind, NetInterfaceKind::VirtualOrIgnored);
    }

    #[test]
    fn sp22_functional_resolves_s24_plus_to_saved_s24_plus_de_brenda_profile() {
        let saved = parse_netsh_wlan_profiles(SAMPLE_WLAN_PROFILES_PTBR);
        assert_eq!(
            saved,
            vec![
                "iPhone de Brenda",
                "cbk",
                "SOBRALFIT",
                "brisa-4745389",
                "S24+ de Brenda",
            ]
        );

        // Todas as variações legítimas de "s24 plus" / "S24+" apontam com 100% de precisão para "S24+ de Brenda"
        for query in [
            "s24 plus",
            "S24 Plus",
            "S24+",
            "s24+",
            "S24+ de Brenda",
            "s24 plus de brenda",
        ] {
            let resolved = resolve_saved_hotspot_profile(query, &saved).unwrap();
            assert_eq!(resolved, "S24+ de Brenda", "falhou para query={query}");
        }

        // Modos auto vs manual
        assert_eq!(
            parse_netsh_profile_connection_mode(
                "    Opções de controle:\n        Modo de conexão : Conectar automaticamente\n"
            ),
            WifiProfileConnectionMode::Auto
        );
        assert_eq!(
            parse_netsh_profile_connection_mode(
                "    Control options:\n        Connection mode : Connect manually\n"
            ),
            WifiProfileConnectionMode::Manual
        );

        // Estado conectado vs desconectado da WLAN
        let wlan_conn = parse_netsh_wlan_interfaces(SAMPLE_WLAN_INTERFACES_CONNECTED_PTBR);
        assert_eq!(wlan_conn.len(), 1);
        assert!(wlan_conn[0].connected);
        assert_eq!(wlan_conn[0].ssid.as_deref(), Some("S24+ de Brenda"));
        assert_eq!(wlan_conn[0].profile_name.as_deref(), Some("S24+ de Brenda"));
        assert_eq!(wlan_conn[0].signal_percent, Some(94));
        assert!(wlan_conn[0].radio_hardware_on);
        assert!(wlan_conn[0].radio_software_on);

        let wlan_disc = parse_netsh_wlan_interfaces(SAMPLE_WLAN_INTERFACES_DISCONNECTED_PTBR);
        assert_eq!(wlan_disc.len(), 1);
        assert!(!wlan_disc[0].connected);
        assert!(!wlan_disc[0].radio_software_on);
    }

    #[test]
    fn sp22_cp850_decoder_recovers_portuguese_accents_without_utf8_loss() {
        // "Todos os Perfis de Usuários: S24+ de Brenda\r\n" em OEM CP850 ('á' = 0xA0)
        let mut raw_cp850 = b"Todos os Perfis de Usu".to_vec();
        raw_cp850.push(0xA0); // 'á' em CP850
        raw_cp850.extend_from_slice(b"rios: S24+ de Brenda\r\n");

        let decoded = decode_windows_cli_output(&raw_cp850);
        assert_eq!(decoded, "Todos os Perfis de Usuários: S24+ de Brenda\r\n");

        let parsed = parse_netsh_wlan_profiles(&decoded);
        assert_eq!(parsed, vec!["S24+ de Brenda"]);
    }

    #[test]
    fn sp22_security_blocks_command_injection_and_ambiguous_or_missing_profiles() {
        let hostile_payloads = [
            "",
            "   ",
            "Ethernet\" & calc.exe",
            "S24+; shutdown /s /t 0",
            "S24+ | whoami",
            "S24+ `id`",
            "S24+ $(reboot)",
            "Wi-Fi\r\nnetsh firewall",
            "Wi-Fi\0hidden",
            "C:\\Windows\\System32\\cmd.exe",
            "S24+ > out.txt",
            "S24+ %PATH%",
            &"A".repeat(65),
        ];

        for payload in hostile_payloads {
            assert!(
                matches!(
                    validate_safe_net_identifier("test", payload),
                    Err(Net4GError::UnsafeIdentifier { .. })
                ),
                "Payload hostil não foi bloqueado: {payload:?}"
            );
        }

        // Perfil inexistente -> Fail-Closed!
        let saved = vec!["brisa-4745389".to_string(), "SOBRALFIT".to_string()];
        assert!(matches!(
            resolve_saved_hotspot_profile("s24 plus", &saved),
            Err(Net4GError::SavedHotspotProfileNotFound { .. })
        ));

        // Dois perfis S24+ distintos sem match exato -> Fail-Closed contra ambiguidade!
        let ambiguous_saved = vec![
            "S24+ de Brenda".to_string(),
            "S24+ Reserva".to_string(),
        ];
        assert!(matches!(
            resolve_saved_hotspot_profile("s24 plus", &ambiguous_saved),
            Err(Net4GError::AmbiguousHotspotProfile { .. })
        ));
        // Mas informar o nome completo exato resolve a ambiguidade com segurança!
        assert_eq!(
            resolve_saved_hotspot_profile("S24+ de Brenda", &ambiguous_saved).unwrap(),
            "S24+ de Brenda"
        );
    }

    #[test]
    fn sp22_stress_concurrent_parsing_and_hotspot_resolution_2000_ops() {
        let saved = Arc::new(parse_netsh_wlan_profiles(SAMPLE_WLAN_PROFILES_PTBR));
        let mut handles = Vec::new();

        for tid in 0..16usize {
            let saved_ref = saved.clone();
            handles.push(thread::spawn(move || {
                for i in 0..125usize {
                    let ifaces = parse_netsh_interfaces(SAMPLE_NETSH_INTERFACES_PTBR);
                    assert_eq!(ifaces[0].kind, NetInterfaceKind::PhysicalEthernet);
                    assert_eq!(ifaces[2].kind, NetInterfaceKind::VirtualOrIgnored);

                    let q = if (tid + i) % 2 == 0 {
                        "s24 plus"
                    } else {
                        "S24+ de Brenda"
                    };
                    let resolved = resolve_saved_hotspot_profile(q, &saved_ref).unwrap();
                    assert_eq!(resolved, "S24+ de Brenda");
                }
            }));
        }

        for h in handles {
            h.join().expect("thread de estresse SP-22 não pode entrar em pânico");
        }
    }

    #[test]
    fn sp22_chaos_arbitrary_corrupted_bytes_and_truncated_netsh_outputs_never_panic() {
        // Varre todos os 256 valores de byte possíveis em sequências arbitrárias
        let all_bytes: Vec<u8> = (0u8..=255u8).collect();
        let decoded = decode_windows_cli_output(&all_bytes);
        assert_eq!(decoded.chars().count(), 256);

        // Saídas truncadas, vazias ou lixo binário jamais causam panic nos parsers
        for garbage in [
            "",
            "---",
            "Habilitado",
            "Habilitado Conectado",
            "Nome : \nEstado : conectado\nSinal : %%%",
            "Todos os Perfis de Usuários:   ",
            &decoded,
        ] {
            let _ = parse_netsh_interfaces(garbage);
            let _ = parse_netsh_wlan_profiles(garbage);
            let _ = parse_netsh_profile_connection_mode(garbage);
            let _ = parse_netsh_wlan_interfaces(garbage);
        }
    }
}
