//! Encerramento em cascata: `Browser.close` via CDP -> `WM_CLOSE` -> `TerminateProcess` (T-006, R-RES-05, R-RES-07).

use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::launch::{SupervisedProfile, SupervisorError};

/// Etapas de encerramento em cascata na ordem estrita da especificação (R-RES-07).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TerminationStage {
    /// Etapa 1: `Browser.close` via CDP.
    BrowserClose,
    /// Etapa 2: `WM_CLOSE` enviado às janelas de topo do processo.
    WmClose,
    /// Etapa 3: `TerminateProcess` / fechamento do Job Object da árvore do perfil.
    TerminateProcess,
}

/// Timeouts configuráveis por etapa da cascata (R-RES-05).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct CascadeTimeouts {
    pub browser_close_timeout: Duration,
    pub wm_close_timeout: Duration,
    pub poll_interval: Duration,
}

impl Default for CascadeTimeouts {
    fn default() -> Self {
        Self {
            browser_close_timeout: Duration::from_secs(5),
            wm_close_timeout: Duration::from_secs(5),
            poll_interval: Duration::from_millis(25),
        }
    }
}

/// Relatório detalhado retornado após a execução da cascata de encerramento.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminationReport {
    pub profile_id: String,
    pub pid: u32,
    pub stages_attempted: Vec<TerminationStage>,
    pub terminated_at_stage: TerminationStage,
    pub elapsed_ms: u64,
}

/// Aguarda até `timeout` verificando se o processo encerrou.
fn wait_until_exited(profile: &SupervisedProfile, timeout: Duration, poll: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !profile.is_alive() {
            return true;
        }
        thread::sleep(poll);
    }
    !profile.is_alive()
}

/// Envia `WM_CLOSE` para todas as janelas pertencentes ao `pid` no Windows.
#[cfg(windows)]
pub fn post_wm_close_to_pid(pid: u32) -> Result<u32, SupervisorError> {
    use windows::Win32::Foundation::{ HWND, LPARAM, WPARAM };
    use windows::core::BOOL;
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, PostMessageW, WM_CLOSE,
    };

    struct EnumContext {
        target_pid: u32,
        posted_count: u32,
    }

    unsafe extern "system" fn enum_windows_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = &mut *(lparam.0 as *mut EnumContext);
        let mut window_pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, Some(&mut window_pid));
        if window_pid == ctx.target_pid {
            let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
            ctx.posted_count += 1;
        }
        BOOL(1)
    }

    let mut ctx = EnumContext {
        target_pid: pid,
        posted_count: 0,
    };

    // SAFETY: EnumWindows itera de forma síncrona sobre o ponteiro `ctx` na stack.
    unsafe {
        let _ = EnumWindows(
            Some(enum_windows_proc),
            LPARAM((&mut ctx as *mut EnumContext) as isize),
        );
    }

    Ok(ctx.posted_count)
}

#[cfg(not(windows))]
pub fn post_wm_close_to_pid(_pid: u32) -> Result<u32, SupervisorError> {
    Err(SupervisorError::UnsupportedPlatform)
}

/// Força o encerramento do processo via `TerminateProcess` e fechamento do Job Object (última etapa da cascata).
#[cfg(windows)]
fn force_terminate_profile(profile: &SupervisedProfile) -> Result<(), SupervisorError> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    // SAFETY: Última etapa da cascata; abre o handle de processo para TerminateProcess e fecha o Job Object.
    unsafe {
        if let Ok(proc_handle) = OpenProcess(PROCESS_TERMINATE, false, profile.pid()) {
            let _ = TerminateProcess(proc_handle, 1);
            let _ = CloseHandle(proc_handle);
        }
    }
    profile.close_job()?;
    Ok(())
}

#[cfg(not(windows))]
fn force_terminate_profile(_profile: &SupervisedProfile) -> Result<(), SupervisorError> {
    Err(SupervisorError::UnsupportedPlatform)
}

/// Executa o encerramento em cascata na ordem estrita:
/// 1. `Browser.close` (via hook CDP fornecido)
/// 2. `WM_CLOSE` (via mensagem de janela do Windows + hook opcional)
/// 3. `TerminateProcess` + fechamento do Job Object (nunca como primeira opção!)
pub fn terminate_cascade<F, W>(
    profile: &SupervisedProfile,
    timeouts: &CascadeTimeouts,
    mut cdp_browser_close: F,
    mut wm_close_hook: W,
) -> Result<TerminationReport, SupervisorError>
where
    F: FnMut(u32) -> bool,
    W: FnMut(u32) -> bool,
{
    let started = Instant::now();
    let mut stages_attempted = Vec::with_capacity(3);

    // Etapa 1: Browser.close via CDP
    stages_attempted.push(TerminationStage::BrowserClose);
    let _ = cdp_browser_close(profile.pid());
    if wait_until_exited(profile, timeouts.browser_close_timeout, timeouts.poll_interval) {
        let _ = profile.close_job();
        return Ok(TerminationReport {
            profile_id: profile.profile_id().to_string(),
            pid: profile.pid(),
            stages_attempted,
            terminated_at_stage: TerminationStage::BrowserClose,
            elapsed_ms: started.elapsed().as_millis() as u64,
        });
    }

    // Etapa 2: WM_CLOSE
    stages_attempted.push(TerminationStage::WmClose);
    let _ = post_wm_close_to_pid(profile.pid());
    let _ = wm_close_hook(profile.pid());
    if wait_until_exited(profile, timeouts.wm_close_timeout, timeouts.poll_interval) {
        let _ = profile.close_job();
        return Ok(TerminationReport {
            profile_id: profile.profile_id().to_string(),
            pid: profile.pid(),
            stages_attempted,
            terminated_at_stage: TerminationStage::WmClose,
            elapsed_ms: started.elapsed().as_millis() as u64,
        });
    }

    // Etapa 3: TerminateProcess + fechamento do Job Object
    stages_attempted.push(TerminationStage::TerminateProcess);
    force_terminate_profile(profile)?;
    let _ = wait_until_exited(profile, Duration::from_secs(2), timeouts.poll_interval);

    Ok(TerminationReport {
        profile_id: profile.profile_id().to_string(),
        pid: profile.pid(),
        stages_attempted,
        terminated_at_stage: TerminationStage::TerminateProcess,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}
