//! Criação de Job Object exclusivo por perfil e spawn de processo supervisionado (T-002, R-RES-01..06).

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Erros de supervisão, Job Object e ciclo de vida do processo do perfil.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SupervisorError {
    #[error("unsupported platform")]
    UnsupportedPlatform,

    #[error("Falha ao criar Job Object exclusivo para o perfil '{profile_id}': {reason}")]
    JobCreationFailed { profile_id: String, reason: String },

    #[error("Falha ao configurar limites do Job Object para '{profile_id}': {reason}")]
    JobLimitFailed { profile_id: String, reason: String },

    #[error("Falha ao iniciar processo para o perfil '{profile_id}': {reason}")]
    SpawnFailed { profile_id: String, reason: String },

    #[error("Falha ao associar PID {pid} ao Job Object do perfil '{profile_id}': {reason}")]
    JobAssignFailed {
        profile_id: String,
        pid: u32,
        reason: String,
    },

    #[error("Falha ao consultar SID do processo PID {pid}: {reason}")]
    SidQueryFailed { pid: u32, reason: String },

    #[error("Falha ao encerrar processo PID {pid} do perfil '{profile_id}': {reason}")]
    TerminationFailed {
        profile_id: String,
        pid: u32,
        reason: String,
    },
}

/// Configuração de lançamento de um processo supervisionado para um perfil.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaunchConfig {
    pub profile_id: String,
    pub executable: PathBuf,
    pub args: Vec<String>,
    pub memory_limit_bytes: Option<usize>,
}

#[cfg(windows)]
#[derive(Debug)]
struct RawJobHandle(isize);

#[cfg(windows)]
impl Drop for RawJobHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Handle exclusivo deste Job Object; ao fechar, o kernel encerra todos os processos do Job (R-RES-04).
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(
                    windows::Win32::Foundation::HANDLE(self.0 as *mut core::ffi::c_void),
                );
            }
            self.0 = 0;
        }
    }
}

/// Representa uma instância de perfil em execução dentro de seu próprio Job Object exclusivo.
pub struct SupervisedProfile {
    profile_id: String,
    pid: u32,
    process_sid: String,
    #[cfg(windows)]
    job_handle: Mutex<Option<RawJobHandle>>,
    child: Mutex<Option<Child>>,
}

impl SupervisedProfile {
    /// Identificador do perfil supervisionado.
    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    /// PID do processo principal do perfil.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// SID do processo associado ao perfil (exposto para uso pelo WFP no SP-07 — R-RES-06).
    pub fn process_sid(&self) -> &str {
        &self.process_sid
    }

    /// Verifica se o processo principal do perfil ainda está vivo no sistema operacional.
    pub fn is_alive(&self) -> bool {
        antidetect_core::lock::default_is_pid_alive(self.pid)
    }

    /// Fecha explicitamente o handle do Job Object exclusivo deste perfil, acionando `KILL_ON_JOB_CLOSE`.
    #[cfg(windows)]
    pub fn close_job(&self) -> Result<(), SupervisorError> {
        if let Ok(mut guard) = self.job_handle.lock() {
            let _ = guard.take();
        }
        if let Ok(mut child_guard) = self.child.lock() {
            if let Some(ref mut child) = *child_guard {
                let _ = child.wait();
            }
        }
        Ok(())
    }

    #[cfg(not(windows))]
    pub fn close_job(&self) -> Result<(), SupervisorError> {
        Err(SupervisorError::UnsupportedPlatform)
    }
}

/// Consulta o SID (`S-1-5-...`) de um processo em execução pelo seu PID (R-RES-06).
#[cfg(windows)]
pub fn query_process_sid(pid: u32) -> Result<String, SupervisorError> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    // SAFETY: Abre processo com permissão mínima de leitura de informações e fecha todos os handles.
    unsafe {
        let proc_handle =
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).map_err(|err| {
                SupervisorError::SidQueryFailed {
                    pid,
                    reason: err.to_string(),
                }
            })?;

        let mut token_handle = HANDLE::default();
        let token_res = OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token_handle);
        let _ = CloseHandle(proc_handle);
        token_res.map_err(|err| SupervisorError::SidQueryFailed {
            pid,
            reason: err.to_string(),
        })?;

        let mut needed: u32 = 0;
        let _ = GetTokenInformation(token_handle, TokenUser, None, 0, &mut needed);
        if needed == 0 {
            let _ = CloseHandle(token_handle);
            return Err(SupervisorError::SidQueryFailed {
                pid,
                reason: "GetTokenInformation retornou tamanho 0".to_string(),
            });
        }

        let mut buffer = vec![0u8; needed as usize];
        let info_res = GetTokenInformation(
            token_handle,
            TokenUser,
            Some(buffer.as_mut_ptr().cast()),
            needed,
            &mut needed,
        );
        let _ = CloseHandle(token_handle);
        info_res.map_err(|err| SupervisorError::SidQueryFailed {
            pid,
            reason: err.to_string(),
        })?;

        let token_user = &*(buffer.as_ptr() as *const TOKEN_USER);
        let mut sid_ptr = PWSTR::null();
        ConvertSidToStringSidW(token_user.User.Sid, &mut sid_ptr).map_err(|err| {
            SupervisorError::SidQueryFailed {
                pid,
                reason: err.to_string(),
            }
        })?;

        let sid_str = sid_ptr
            .to_string()
            .map_err(|err| SupervisorError::SidQueryFailed {
                pid,
                reason: err.to_string(),
            })?;
        let _ = LocalFree(Some(HLOCAL(sid_ptr.0.cast())));
        Ok(sid_str)
    }
}

#[cfg(not(windows))]
pub fn query_process_sid(_pid: u32) -> Result<String, SupervisorError> {
    Err(SupervisorError::UnsupportedPlatform)
}

/// Cria um Job Object exclusivo para o perfil com `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` ativo
/// e inicia o processo dentro dele (R-RES-01, R-RES-02, R-RES-04, R-RES-06).
#[cfg(windows)]
pub fn launch_in_profile_job(config: &LaunchConfig) -> Result<SupervisedProfile, SupervisorError> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
    };

    // SAFETY: Cria um Job Object anônimo exclusivo (nunca compartilhado) e configura KILL_ON_JOB_CLOSE.
    let job_raw = unsafe {
        let job = CreateJobObjectW(None, PCWSTR::null()).map_err(|err| {
            SupervisorError::JobCreationFailed {
                profile_id: config.profile_id.clone(),
                reason: err.to_string(),
            }
        })?;

        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if let Some(mem_bytes) = config.memory_limit_bytes {
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            info.ProcessMemoryLimit = mem_bytes;
        }

        let set_res = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if let Err(err) = set_res {
            let _ = CloseHandle(job);
            return Err(SupervisorError::JobLimitFailed {
                profile_id: config.profile_id.clone(),
                reason: err.to_string(),
            });
        }

        RawJobHandle(job.0 as isize)
    };

    let mut child = Command::new(&config.executable)
        .args(&config.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| SupervisorError::SpawnFailed {
            profile_id: config.profile_id.clone(),
            reason: err.to_string(),
        })?;

    let pid = child.id();

    // SAFETY: Associa o processo recém-criado ao Job Object exclusivo do perfil.
    unsafe {
        let job_handle =
            windows::Win32::Foundation::HANDLE(job_raw.0 as *mut core::ffi::c_void);
        let proc_handle = match OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, false, pid) {
            Ok(h) => h,
            Err(err) => {
                let _ = child.kill();
                return Err(SupervisorError::JobAssignFailed {
                    profile_id: config.profile_id.clone(),
                    pid,
                    reason: err.to_string(),
                });
            }
        };

        let assign_res = AssignProcessToJobObject(job_handle, proc_handle);
        let _ = CloseHandle(proc_handle);
        if let Err(err) = assign_res {
            let _ = child.kill();
            return Err(SupervisorError::JobAssignFailed {
                profile_id: config.profile_id.clone(),
                pid,
                reason: err.to_string(),
            });
        }
    }

    let process_sid = match query_process_sid(pid) {
        Ok(sid) => sid,
        Err(err) => {
            let _ = child.kill();
            return Err(err);
        }
    };

    Ok(SupervisedProfile {
        profile_id: config.profile_id.clone(),
        pid,
        process_sid,
        job_handle: Mutex::new(Some(job_raw)),
        child: Mutex::new(Some(child)),
    })
}

#[cfg(not(windows))]
pub fn launch_in_profile_job(_config: &LaunchConfig) -> Result<SupervisedProfile, SupervisorError> {
    Err(SupervisorError::UnsupportedPlatform)
}
