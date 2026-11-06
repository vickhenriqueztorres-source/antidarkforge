//! Lock de perfil por heartbeat, verificação de PID vivo e barreira SingletonLock (R-LCK-01..05).

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Intervalo nominal de renovação de heartbeat (§9.4 R-LCK-01).
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);

/// Tempo mínimo sem heartbeat para considerar um lock candidato a órfão (§9.4 R-LCK-02).
pub const ORPHAN_TTL: Duration = Duration::from_secs(30);

/// Erros de aquisição, renovação e liberação de lock de perfil.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum LockError {
    #[error("Diretório de perfil '{data_dir}' já está bloqueado pelo PID {owner_pid} (nonce {nonce}) (R-LCK-01)")]
    AlreadyLocked {
        data_dir: String,
        owner_pid: u32,
        nonce: Uuid,
    },

    #[error("Lock em '{data_dir}' ainda não expirou o TTL de 30s ({elapsed_secs}s decorridos) (R-LCK-02)")]
    TtlNotExpired {
        data_dir: String,
        elapsed_secs: u64,
    },

    #[error("Lock em '{data_dir}' tem heartbeat expirado, mas o PID {owner_pid} continua vivo (R-LCK-02)")]
    OwnerProcessStillAlive {
        data_dir: String,
        owner_pid: u32,
    },

    #[error("Arquivo SingletonLock do Chromium detectado em '{0}' (R-LCK-03)")]
    ChromiumSingletonLockPresent(String),

    #[error("Suspensão de máquina ou salto de relógio detectado ({jump_secs}s); heartbeat invalidado (R-LCK-04)")]
    ClockJumpDetected {
        jump_secs: u64,
    },

    #[error("Lock não encontrado ou nonce inválido para '{0}'")]
    InvalidLock(String),

    #[error("Falha interna de sincronização do gerenciador de locks")]
    PoisonedLock,
}

/// Estado interno de um lock ativo sobre um `data_dir`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockEntry {
    pub profile_id: String,
    pub normalized_data_dir: String,
    pub owner_pid: u32,
    pub nonce: Uuid,
    pub acquired_at: SystemTime,
    pub last_heartbeat: SystemTime,
}

/// Registro de auditoria gerado toda vez que um lock órfão é reivindicado (R-LCK-05).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanClaimAudit {
    pub profile_id: String,
    pub normalized_data_dir: String,
    pub previous_pid: u32,
    pub previous_nonce: Uuid,
    pub new_pid: u32,
    pub new_nonce: Uuid,
    pub silence_duration_secs: u64,
    pub reason: String,
}

/// Normaliza caminhos manualmente sem usar `std::fs::canonicalize`
/// (que no Windows adiciona o prefixo `\\?\` e exige existência prévia).
pub fn normalize_data_dir_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let unified = stripped.replace('/', r"\");

    let mut parts: Vec<String> = Vec::new();
    let normalized_path = PathBuf::from(&unified);

    for comp in normalized_path.components() {
        match comp {
            Component::Prefix(prefix) => {
                parts.push(prefix.as_os_str().to_string_lossy().to_lowercase());
            }
            Component::RootDir => {
                if parts.is_empty() {
                    parts.push(String::new());
                }
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if parts.len() > 1 {
                    parts.pop();
                }
            }
            Component::Normal(segment) => {
                let s = segment.to_string_lossy();
                #[cfg(windows)]
                parts.push(s.to_lowercase());
                #[cfg(not(windows))]
                parts.push(s.into_owned());
            }
        }
    }

    parts.join(r"\")
}

/// Verifica se o arquivo `SingletonLock` do Chromium existe no `data_dir` (R-LCK-03).
pub fn check_chromium_singleton_lock(data_dir: &Path) -> Result<(), LockError> {
    let candidates = [
        data_dir.join("SingletonLock"),
        data_dir.join("Default").join("SingletonLock"),
    ];
    for candidate in candidates {
        if candidate.exists() || candidate.symlink_metadata().is_ok() {
            return Err(LockError::ChromiumSingletonLockPresent(
                candidate.display().to_string(),
            ));
        }
    }
    Ok(())
}

/// Verifica no SO se um PID está vivo.
#[cfg(windows)]
pub fn default_is_pid_alive(pid: u32) -> bool {
    use windows::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return false;
    }

    // SAFETY: Chamada FFI padrão do Win32 com handle fechado imediatamente.
    unsafe {
        let handle = match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            Ok(h) => h,
            Err(_) => return false,
        };
        let mut exit_code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut exit_code).is_ok();
        let _ = CloseHandle(handle);
        ok && exit_code == STILL_ACTIVE.0 as u32
    }
}

#[cfg(not(windows))]
pub fn default_is_pid_alive(_pid: u32) -> bool {
    false
}

type PidChecker = Arc<dyn Fn(u32) -> bool + Send + Sync>;
type ClockFn = Arc<dyn Fn() -> SystemTime + Send + Sync>;

struct LockState {
    entries: HashMap<String, LockEntry>,
    orphan_audits: Vec<OrphanClaimAudit>,
}

/// Gerenciador de locks de perfil com suporte a heartbeat e detecção de órfãos.
#[derive(Clone)]
pub struct ProfileLockManager {
    state: Arc<Mutex<LockState>>,
    pid_checker: PidChecker,
    clock: ClockFn,
}

impl Default for ProfileLockManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ProfileLockManager {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(LockState {
                entries: HashMap::new(),
                orphan_audits: Vec::new(),
            })),
            pid_checker: Arc::new(default_is_pid_alive),
            clock: Arc::new(SystemTime::now),
        }
    }

    /// Construtor com verificador de PID e relógio injetáveis para testes determinísticos.
    pub fn with_inspector(pid_checker: PidChecker, clock: ClockFn) -> Self {
        Self {
            state: Arc::new(Mutex::new(LockState {
                entries: HashMap::new(),
                orphan_audits: Vec::new(),
            })),
            pid_checker,
            clock,
        }
    }

    /// Tenta adquirir o lock exclusivo de `data_dir` para `(profile_id, pid)`.
    /// Retorna um `ProfileLockGuard` que libera o lock automaticamente no `Drop` (R-LCK-04).
    pub fn acquire(
        &self,
        profile_id: &str,
        data_dir: &Path,
        pid: u32,
    ) -> Result<ProfileLockGuard, LockError> {
        check_chromium_singleton_lock(data_dir)?;

        let key = normalize_data_dir_path(data_dir);
        let now = (self.clock)();

        let mut guard = self.state.lock().map_err(|_| LockError::PoisonedLock)?;

        if let Some(existing) = guard.entries.get(&key).cloned() {
            let elapsed = now
                .duration_since(existing.last_heartbeat)
                .unwrap_or(Duration::ZERO);
            let pid_alive = (self.pid_checker)(existing.owner_pid);

            if elapsed < ORPHAN_TTL {
                return Err(LockError::AlreadyLocked {
                    data_dir: key,
                    owner_pid: existing.owner_pid,
                    nonce: existing.nonce,
                });
            }

            if pid_alive {
                return Err(LockError::OwnerProcessStillAlive {
                    data_dir: key,
                    owner_pid: existing.owner_pid,
                });
            }

            // R-LCK-02 e R-LCK-05: TTL >= 30s E PID morto => reivindica lock órfão e audita.
            let new_nonce = Uuid::new_v4();
            guard.orphan_audits.push(OrphanClaimAudit {
                profile_id: profile_id.to_string(),
                normalized_data_dir: key.clone(),
                previous_pid: existing.owner_pid,
                previous_nonce: existing.nonce,
                new_pid: pid,
                new_nonce,
                silence_duration_secs: elapsed.as_secs(),
                reason: format!(
                    "Heartbeat ausente há {}s (>= 30s) e PID {} inexistente",
                    elapsed.as_secs(),
                    existing.owner_pid
                ),
            });

            let entry = LockEntry {
                profile_id: profile_id.to_string(),
                normalized_data_dir: key.clone(),
                owner_pid: pid,
                nonce: new_nonce,
                acquired_at: now,
                last_heartbeat: now,
            };
            guard.entries.insert(key.clone(), entry);

            return Ok(ProfileLockGuard {
                manager: self.clone(),
                key,
                nonce: new_nonce,
                released: false,
            });
        }

        let nonce = Uuid::new_v4();
        let entry = LockEntry {
            profile_id: profile_id.to_string(),
            normalized_data_dir: key.clone(),
            owner_pid: pid,
            nonce,
            acquired_at: now,
            last_heartbeat: now,
        };
        guard.entries.insert(key.clone(), entry);

        Ok(ProfileLockGuard {
            manager: self.clone(),
            key,
            nonce,
            released: false,
        })
    }

    /// Renova o heartbeat de um lock ativo. Detecta salto de relógio > 30s (R-LCK-04).
    pub fn heartbeat(&self, data_dir: &Path, nonce: Uuid) -> Result<(), LockError> {
        let key = normalize_data_dir_path(data_dir);
        let now = (self.clock)();
        let mut guard = self.state.lock().map_err(|_| LockError::PoisonedLock)?;

        let entry = guard
            .entries
            .get_mut(&key)
            .ok_or_else(|| LockError::InvalidLock(key.clone()))?;

        if entry.nonce != nonce {
            return Err(LockError::InvalidLock(key));
        }

        let elapsed = now
            .duration_since(entry.last_heartbeat)
            .unwrap_or(Duration::ZERO);
        if elapsed >= ORPHAN_TTL {
            guard.entries.remove(&key);
            return Err(LockError::ClockJumpDetected {
                jump_secs: elapsed.as_secs(),
            });
        }

        entry.last_heartbeat = now;
        Ok(())
    }

    /// Libera explicitamente um lock pelo seu `data_dir` e `nonce`.
    pub fn release(&self, data_dir: &Path, nonce: Uuid) -> Result<(), LockError> {
        let key = normalize_data_dir_path(data_dir);
        self.release_by_key(&key, nonce)
    }

    fn release_by_key(&self, key: &str, nonce: Uuid) -> Result<(), LockError> {
        let mut guard = self.state.lock().map_err(|_| LockError::PoisonedLock)?;
        if let Some(existing) = guard.entries.get(key) {
            if existing.nonce == nonce {
                guard.entries.remove(key);
                return Ok(());
            }
        }
        Err(LockError::InvalidLock(key.to_string()))
    }

    /// Retorna os registros de auditoria de locks órfãos reivindicados (R-LCK-05).
    pub fn orphan_audits(&self) -> Result<Vec<OrphanClaimAudit>, LockError> {
        let guard = self.state.lock().map_err(|_| LockError::PoisonedLock)?;
        Ok(guard.orphan_audits.clone())
    }
}

/// Guard RAII que garante liberação do lock no encerramento ou panic/crash da tarefa (R-LCK-04).
pub struct ProfileLockGuard {
    manager: ProfileLockManager,
    key: String,
    nonce: Uuid,
    released: bool,
}

impl ProfileLockGuard {
    pub fn nonce(&self) -> Uuid {
        self.nonce
    }

    pub fn normalized_key(&self) -> &str {
        &self.key
    }

    pub fn release(mut self) -> Result<(), LockError> {
        self.released = true;
        self.manager.release_by_key(&self.key, self.nonce)
    }
}

impl Drop for ProfileLockGuard {
    fn drop(&mut self) {
        if !self.released {
            let _ = self.manager.release_by_key(&self.key, self.nonce);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::fs;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Barrier;
    use std::thread;

    #[test]
    fn test_concurrency_10_threads_exactly_one_wins() {
        let manager = ProfileLockManager::new();
        let data_dir = env::temp_dir().join(format!("antidetect-lock-race-{}", Uuid::new_v4()));
        fs::create_dir_all(&data_dir).unwrap();

        let barrier = Arc::new(Barrier::new(10));
        let mut handles = Vec::new();

        for idx in 0..10u32 {
            let mgr = manager.clone();
            let dir = data_dir.clone();
            let bar = barrier.clone();
            handles.push(thread::spawn(move || {
                bar.wait();
                // Mantém o guard vivo até o fim da disputa para que o vencedor segure o lock
                let res = mgr.acquire("prof-race", &dir, 1000 + idx);
                thread::sleep(Duration::from_millis(50));
                res.is_ok()
            }));
        }

        let winners = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|won| *won)
            .count();

        assert_eq!(winners, 1, "Exatamente 1 thread deve vencer o lock concorrente");
        let _ = fs::remove_dir_all(&data_dir);
    }

    #[test]
    fn test_r_lck_02_orphan_lock_requires_30s_and_dead_pid() {
        let base_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let offset_secs = Arc::new(AtomicU64::new(0));
        let pid_alive = Arc::new(AtomicBool::new(true));

        let clock_offset = offset_secs.clone();
        let clock: ClockFn = Arc::new(move || {
            base_time + Duration::from_secs(clock_offset.load(Ordering::SeqCst))
        });

        let pid_flag = pid_alive.clone();
        let checker: PidChecker = Arc::new(move |_pid| pid_flag.load(Ordering::SeqCst));

        let manager = ProfileLockManager::with_inspector(checker, clock);
        let data_dir = env::temp_dir().join(format!("antidetect-orphan-{}", Uuid::new_v4()));
        fs::create_dir_all(&data_dir).unwrap();

        // Adquire lock inicial e simula crash do supervisor esquecendo o guard sem Drop (mem::forget)
        let first_guard = manager.acquire("prof-01", &data_dir, 4242).unwrap();
        std::mem::forget(first_guard);

        // Caso 1: 20s (< 30s) e PID morto => NÃO pode reivindicar
        offset_secs.store(20, Ordering::SeqCst);
        pid_alive.store(false, Ordering::SeqCst);
        let err_early = manager.acquire("prof-01", &data_dir, 5555).err().unwrap();
        assert!(matches!(err_early, LockError::AlreadyLocked { .. }));

        // Caso 2: 35s (>= 30s) mas PID ainda vivo => NÃO pode reivindicar
        offset_secs.store(35, Ordering::SeqCst);
        pid_alive.store(true, Ordering::SeqCst);
        let err_alive = manager.acquire("prof-01", &data_dir, 5555).err().unwrap();
        assert_eq!(
            err_alive,
            LockError::OwnerProcessStillAlive {
                data_dir: normalize_data_dir_path(&data_dir),
                owner_pid: 4242
            }
        );

        // Caso 3: 35s (>= 30s) E PID morto => reivindica lock órfão e gera auditoria (R-LCK-05)
        pid_alive.store(false, Ordering::SeqCst);
        let new_guard = manager.acquire("prof-01", &data_dir, 5555).unwrap();
        let audits = manager.orphan_audits().unwrap();
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].previous_pid, 4242);
        assert_eq!(audits[0].new_pid, 5555);
        assert_eq!(audits[0].silence_duration_secs, 35);

        drop(new_guard);
        let _ = fs::remove_dir_all(&data_dir);
    }

    #[test]
    fn test_r_lck_03_singleton_lock_detected_and_refused() {
        let manager = ProfileLockManager::new();
        let data_dir = env::temp_dir().join(format!("antidetect-singleton-{}", Uuid::new_v4()));
        fs::create_dir_all(&data_dir).unwrap();
        let singleton = data_dir.join("SingletonLock");
        fs::write(&singleton, b"locked").unwrap();

        let err = manager.acquire("prof-02", &data_dir, 1234).err().unwrap();
        assert!(matches!(err, LockError::ChromiumSingletonLockPresent(_)));

        let _ = fs::remove_dir_all(&data_dir);
    }

    #[test]
    fn test_r_lck_04_lock_released_on_drop_and_path_normalized_without_canonicalize() {
        let manager = ProfileLockManager::new();
        let data_dir = env::temp_dir().join(format!("antidetect-drop-{}", Uuid::new_v4()));
        fs::create_dir_all(&data_dir).unwrap();

        {
            let _guard = manager.acquire("prof-03", &data_dir, 2222).unwrap();
            // Mesmo caminho com barras invertidas/normais e `/./` deve ser considerado o mesmo data_dir
            let variant = PathBuf::from(format!("{}/./", data_dir.display()));
            assert!(manager.acquire("prof-03", &variant, 3333).is_err());
        }

        // Após o Drop do _guard, nova aquisição deve funcionar imediatamente
        let second = manager.acquire("prof-03", &data_dir, 3333);
        assert!(second.is_ok());

        let _ = fs::remove_dir_all(&data_dir);
    }
}
