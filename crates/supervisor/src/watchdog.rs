//! Watchdog isolado por perfil em thread separada (R-RES-02, R-RES-03).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use antidetect_core::lock::ProfileLockManager;
use uuid::Uuid;

/// Controle de um watchdog dedicado a um único perfil.
/// Nunca encerra nem interfere nos processos de outros perfis.
pub struct ProfileWatchdogHandle {
    profile_id: String,
    pid: u32,
    stop_flag: Arc<AtomicBool>,
    lock_released: Arc<AtomicBool>,
    join_handle: Option<JoinHandle<()>>,
}

impl ProfileWatchdogHandle {
    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Indica se o watchdog detectou a morte do processo e liberou o lock automaticamente.
    pub fn was_lock_released_by_watchdog(&self) -> bool {
        self.lock_released.load(Ordering::SeqCst)
    }

    /// Solicita a parada da thread do watchdog e aguarda seu término.
    pub fn stop(mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ProfileWatchdogHandle {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

/// Inicia um watchdog em thread separada exclusivamente para `(profile_id, pid)`.
/// Enquanto o processo estiver vivo, renova o heartbeat no `lock_manager`;
/// quando detecta que o processo morreu, libera o lock imediatamente sem tocar em outros perfis.
pub fn spawn_profile_watchdog(
    profile_id: String,
    pid: u32,
    data_dir: PathBuf,
    lock_nonce: Uuid,
    lock_manager: ProfileLockManager,
    poll_interval: Duration,
) -> ProfileWatchdogHandle {
    let stop_flag = Arc::new(AtomicBool::new(false));
    let lock_released = Arc::new(AtomicBool::new(false));

    let stop_clone = stop_flag.clone();
    let released_clone = lock_released.clone();

    let handle = thread::spawn(move || {
        while !stop_clone.load(Ordering::SeqCst) {
            if !antidetect_core::lock::default_is_pid_alive(pid) {
                let _ = lock_manager.release(&data_dir, lock_nonce);
                released_clone.store(true, Ordering::SeqCst);
                break;
            }
            let _ = lock_manager.heartbeat(&data_dir, lock_nonce);
            thread::sleep(poll_interval);
        }
    });

    ProfileWatchdogHandle {
        profile_id,
        pid,
        stop_flag,
        lock_released,
        join_handle: Some(handle),
    }
}
