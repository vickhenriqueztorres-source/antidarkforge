//! Sessão ETW (`Microsoft-Windows-TCPIP`, `Microsoft-Windows-DNS-Client`, `Microsoft-Windows-Kernel-Network`)
//! com buffer persistente em disco e redação de `domain` em logs (`SP-09`, `§6.8`, `§6.15.2`, `R-RN-22`, `R-SEC-16`).

use std::collections::VecDeque;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Provedores ETW obrigatórios declarados na §6.15.2.
pub const ETW_REQUIRED_PROVIDERS: &[&str] = &[
    "Microsoft-Windows-TCPIP",
    "Microsoft-Windows-DNS-Client",
    "Microsoft-Windows-Kernel-Network",
];

/// Evento bruto capturado pela sessão ETW associando `process_sid`, `pid`, IP remoto e domínio resolvido (`R-RN-22`).
/// Implementa `Debug` customizado que redige `resolved_domain` para nunca vazar em logs (`R-SEC-16`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtwNetworkEvent {
    pub event_id: Uuid,
    pub observed_at: DateTime<Utc>,
    pub provider_name: String,
    pub process_sid: String,
    pub pid: u32,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub protocol: String,
    /// Domínio resolvido correlacionado via `Microsoft-Windows-DNS-Client` (`R-RN-22`).
    pub resolved_domain: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub decision: String,
}

impl fmt::Debug for EtwNetworkEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EtwNetworkEvent")
            .field("event_id", &self.event_id)
            .field("observed_at", &self.observed_at)
            .field("provider_name", &self.provider_name)
            .field("process_sid", &self.process_sid)
            .field("pid", &self.pid)
            .field("remote_ip", &self.remote_ip)
            .field("remote_port", &self.remote_port)
            .field("protocol", &self.protocol)
            .field("resolved_domain", &"[REDACTED_R_SEC_16]")
            .field("bytes_up", &self.bytes_up)
            .field("bytes_down", &self.bytes_down)
            .field("decision", &self.decision)
            .finish()
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum EtwError {
    #[error("R-RN-22: evento ETW deve conter o domínio resolvido (não apenas o IP)")]
    MissingResolvedDomain,

    #[error("provedor ETW '{0}' não pertence aos 3 provedores autorizados da §6.15.2")]
    UnsupportedProvider(String),

    #[error("falha no buffer em disco ETW ({path}): {reason}")]
    DiskBufferIo { path: String, reason: String },
}

/// Sessão ETW com buffer em disco obrigatório para não perder eventos em pico ou falha de escrita (§6.8).
pub struct DiskBackedEtwSession {
    spool_path: PathBuf,
    active_providers: Vec<String>,
    pending_queue: VecDeque<EtwNetworkEvent>,
}

impl DiskBackedEtwSession {
    /// Inicializa a sessão ETW com os 3 provedores da §6.15.2 e cria/abre o arquivo de spool em disco.
    pub fn new(spool_path: &Path) -> Result<Self, EtwError> {
        if let Some(parent) = spool_path.parent() {
            fs::create_dir_all(parent).map_err(|e| EtwError::DiskBufferIo {
                path: spool_path.display().to_string(),
                reason: e.to_string(),
            })?;
        }

        let mut pending_queue = VecDeque::new();
        if spool_path.exists() {
            let content = fs::read_to_string(spool_path).map_err(|e| EtwError::DiskBufferIo {
                path: spool_path.display().to_string(),
                reason: e.to_string(),
            })?;
            for line in content.lines().filter(|l| !l.trim().is_empty()) {
                if let Ok(ev) = serde_json::from_str::<EtwNetworkEvent>(line) {
                    pending_queue.push_back(ev);
                }
            }
        } else {
            fs::write(spool_path, b"").map_err(|e| EtwError::DiskBufferIo {
                path: spool_path.display().to_string(),
                reason: e.to_string(),
            })?;
        }

        Ok(Self {
            spool_path: spool_path.to_path_buf(),
            active_providers: ETW_REQUIRED_PROVIDERS
                .iter()
                .map(|p| (*p).to_string())
                .collect(),
            pending_queue,
        })
    }

    pub fn active_providers(&self) -> &[String] {
        &self.active_providers
    }

    pub fn queued_len(&self) -> usize {
        self.pending_queue.len()
    }

    /// Registra um evento ETW validando `R-RN-22` (domínio resolvido obrigatório) e persistindo no spool em disco
    /// antes do envio ao banco para garantir zero perda em pico ou falha temporária de escrita.
    pub fn record_event(&mut self, event: EtwNetworkEvent) -> Result<(), EtwError> {
        if event.resolved_domain.trim().is_empty() {
            return Err(EtwError::MissingResolvedDomain);
        }
        if !ETW_REQUIRED_PROVIDERS.contains(&event.provider_name.as_str()) {
            return Err(EtwError::UnsupportedProvider(event.provider_name));
        }

        let serialized = serde_json::to_string(&event).map_err(|e| EtwError::DiskBufferIo {
            path: self.spool_path.display().to_string(),
            reason: e.to_string(),
        })?;

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.spool_path)
            .map_err(|e| EtwError::DiskBufferIo {
                path: self.spool_path.display().to_string(),
                reason: e.to_string(),
            })?;
        writeln!(file, "{serialized}").map_err(|e| EtwError::DiskBufferIo {
            path: self.spool_path.display().to_string(),
            reason: e.to_string(),
        })?;

        self.pending_queue.push_back(event);
        Ok(())
    }

    /// Tenta descarregar os eventos enfileirados usando a função `writer`.
    /// Se a escrita falhar, mantém o evento na fila e no disco para retentativa sem perda (§6.8).
    pub fn flush_with_retry<F>(&mut self, mut writer: F) -> Result<usize, EtwError>
    where
        F: FnMut(&EtwNetworkEvent) -> Result<(), String>,
    {
        let mut flushed = 0usize;
        while let Some(front) = self.pending_queue.front() {
            if writer(front).is_ok() {
                self.pending_queue.pop_front();
                flushed += 1;
            } else {
                break;
            }
        }

        let mut remaining_buf = String::new();
        for item in &self.pending_queue {
            if let Ok(line) = serde_json::to_string(item) {
                remaining_buf.push_str(&line);
                remaining_buf.push('\n');
            }
        }
        fs::write(&self.spool_path, remaining_buf.as_bytes()).map_err(|e| {
            EtwError::DiskBufferIo {
                path: self.spool_path.display().to_string(),
                reason: e.to_string(),
            }
        })?;

        Ok(flushed)
    }
}
