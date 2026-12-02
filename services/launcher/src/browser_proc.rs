//! Lançador dedicado para o Google Chrome / Chromium real no Windows:
//! 1. Habilita `JOB_OBJECT_LIMIT_BREAKAWAY_OK` no Job Object para que o sandbox de GPU/Renderer do Chrome
//!    (`CREATE_BREAKAWAY_FROM_JOB`) nunca falhe com `ERROR_ACCESS_DENIED` (que fazia o Chrome fechar em ~1s).
//! 2. Se o painel (`launcher.exe`) tiver sido aberto como Administrador (elevado), inicia o Chrome com o token
//!    de usuário padrão do `explorer.exe` (ou `--do-not-de-elevate` como fallback), evitando que o `AttemptToDeElevate`
//!    do Chrome feche o processo inicial ou perca o `--user-data-dir`.
//! 3. Verifica atividade tanto pelo PID quanto pelo bloqueio de kernel do arquivo `<data_dir>\lockfile` do Chrome,
//!    garantindo que o reconciliador nunca mate uma janela viva prematuramente.

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use antidetect_core::lock::default_is_pid_alive;
use supervisor::terminate::post_wm_close_to_pid;

#[cfg(windows)]
#[derive(Debug)]
struct RawHandleGuard(isize);

#[cfg(windows)]
impl Drop for RawHandleGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(
                    windows::Win32::Foundation::HANDLE(self.0 as *mut core::ffi::c_void),
                );
            }
            self.0 = 0;
        }
    }
}

/// Representa uma instância real de navegador isolado em execução para um perfil.
pub struct BrowserProcessHandle {
    profile_id: String,
    pid: u32,
    data_dir: PathBuf,
    #[cfg(windows)]
    job_handle: Mutex<Option<RawHandleGuard>>,
}

impl BrowserProcessHandle {
    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Verifica se o navegador deste perfil continua aberto (pelo PID principal OU pelo lock exclusivo
    /// que o Chromium mantém aberto em `<data_dir>\lockfile` no Windows).
    pub fn is_alive(&self) -> bool {
        if default_is_pid_alive(self.pid) {
            return true;
        }
        is_chromium_lockfile_locked(&self.data_dir)
    }

    /// Encerra graciosamente a janela do navegador (`WM_CLOSE` para salvar cookies no SQLite)
    /// e só força encerramento se não fechar após o timeout.
    pub fn close_gracefully(&self, wm_timeout: Duration) {
        if default_is_pid_alive(self.pid) {
            let _ = post_wm_close_to_pid(self.pid);
        }

        let deadline = Instant::now() + wm_timeout;
        while Instant::now() < deadline {
            if !self.is_alive() {
                break;
            }
            thread::sleep(Duration::from_millis(60));
        }

        #[cfg(windows)]
        {
            if default_is_pid_alive(self.pid) {
                unsafe {
                    use windows::Win32::Foundation::CloseHandle;
                    use windows::Win32::System::Threading::{
                        OpenProcess, TerminateProcess, PROCESS_TERMINATE,
                    };
                    if let Ok(h) = OpenProcess(PROCESS_TERMINATE, false, self.pid) {
                        let _ = TerminateProcess(h, 0);
                        let _ = CloseHandle(h);
                    }
                }
            }
            if let Ok(mut guard) = self.job_handle.lock() {
                let _ = guard.take();
            }
        }
    }
}

/// No Windows, enquanto o Chromium está aberto com `--user-data-dir`, ele mantém `<data_dir>\lockfile`
/// aberto sem `FILE_SHARE_WRITE` / `FILE_SHARE_DELETE`. Tentar abrir para escrita sem compartilhamento
/// falha com `ERROR_SHARING_VIOLATION` (32) enquanto qualquer janela daquele perfil estiver viva!
pub fn is_chromium_lockfile_locked(data_dir: &Path) -> bool {
    let lockfile = data_dir.join("lockfile");
    if !lockfile.exists() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        match OpenOptions::new()
            .write(true)
            .share_mode(0)
            .open(&lockfile)
        {
            Ok(_) => false,
            Err(err) => err.raw_os_error() == Some(32), // ERROR_SHARING_VIOLATION = Chrome está vivo segurando o perfil!
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Verifica se o processo atual (`launcher.exe`) está rodando elevado como Administrador.
#[cfg(windows)]
pub fn is_current_process_elevated() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_current_process_elevated() -> bool {
    false
}

/// Formata um argumento para linha de comando Win32 (`CreateProcessW` / `CreateProcessWithTokenW`).
#[cfg(windows)]
fn quote_win32_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Quando `launcher.exe` está elevado (Administrador), tenta iniciar o Chrome usando o token de usuário
/// padrão (Medium Integrity) do `explorer.exe` para que o Chrome nunca execute `AttemptToDeElevate()`
/// nem bloqueie arrastar-e-soltar vídeos do Windows Explorer no YouTube Studio.
#[cfg(windows)]
fn try_spawn_via_shell_user_token(executable: &Path, args: &[String]) -> Result<u32, String> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, HANDLE, LUID};
    use windows::Win32::Security::{
        AdjustTokenPrivileges, DuplicateTokenEx, LookupPrivilegeValueW, SecurityImpersonation,
         TokenPrimary, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
        TOKEN_ALL_ACCESS, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{
        CreateProcessWithTokenW, GetCurrentProcess, OpenProcess, OpenProcessToken,
        CREATE_UNICODE_ENVIRONMENT, LOGON_WITH_PROFILE, PROCESS_INFORMATION,
        PROCESS_QUERY_INFORMATION, STARTUPINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};

    unsafe {
        // 1. Habilita SeImpersonatePrivilege e SeIncreaseQuotaPrivilege no token atual (se presentes)
        let mut self_token = HANDLE::default();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut self_token,
        )
        .is_ok()
        {
            for priv_name in ["SeImpersonatePrivilege", "SeIncreaseQuotaPrivilege"] {
                let wide: Vec<u16> = priv_name.encode_utf16().chain(std::iter::once(0)).collect();
                let mut luid = LUID::default();
                if LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(wide.as_ptr()), &mut luid).is_ok() {
                    let tp = TOKEN_PRIVILEGES {
                        PrivilegeCount: 1,
                        Privileges: [LUID_AND_ATTRIBUTES {
                            Luid: luid,
                            Attributes: SE_PRIVILEGE_ENABLED,
                        }],
                    };
                    let _ = AdjustTokenPrivileges(self_token, false, Some(&tp), 0, None, None);
                }
            }
            let _ = CloseHandle(self_token);
        }

        // 2. Obtém o PID da janela do Explorer (usuário interativo não-elevado)
        let shell_hwnd = GetShellWindow();
        if shell_hwnd.0.is_null() {
            return Err("GetShellWindow retornou nulo".to_string());
        }
        let mut explorer_pid: u32 = 0;
        GetWindowThreadProcessId(shell_hwnd, Some(&mut explorer_pid));
        if explorer_pid == 0 {
            return Err("PID do explorer.exe não encontrado".to_string());
        }

        let explorer_proc = OpenProcess(PROCESS_QUERY_INFORMATION, false, explorer_pid)
            .map_err(|e| format!("OpenProcess(explorer) falhou: {e}"))?;

        let mut shell_token = HANDLE::default();
        let tok_res = OpenProcessToken(
            explorer_proc,
            TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY,
            &mut shell_token,
        );
        let _ = CloseHandle(explorer_proc);
        tok_res.map_err(|e| format!("OpenProcessToken(explorer) falhou: {e}"))?;

        let mut primary_token = HANDLE::default();
        let dup_res = DuplicateTokenEx(
            shell_token,
            TOKEN_ALL_ACCESS,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut primary_token,
        );
        let _ = CloseHandle(shell_token);
        dup_res.map_err(|e| format!("DuplicateTokenEx falhou: {e}"))?;

        // 3. Monta linha de comando completa e inicia o Chrome como usuário normal
        let exe_str = executable.to_string_lossy();
        let mut cmdline = quote_win32_arg(&exe_str);
        for a in args {
            cmdline.push(' ');
            cmdline.push_str(&quote_win32_arg(a));
        }

        let exe_wide: Vec<u16> = exe_str.encode_utf16().chain(std::iter::once(0)).collect();
        let mut cmd_wide: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();

        let si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();

        let spawn_res = CreateProcessWithTokenW(
            primary_token,
            LOGON_WITH_PROFILE,
            PCWSTR(exe_wide.as_ptr()),
            Some(PWSTR(cmd_wide.as_mut_ptr())),
            CREATE_UNICODE_ENVIRONMENT,
            None,
            PCWSTR::null(),
            &si,
            &mut pi,
        );
        let _ = CloseHandle(primary_token);

        spawn_res.map_err(|e| format!("CreateProcessWithTokenW falhou: {e}"))?;

        let pid = pi.dwProcessId;
        let _ = CloseHandle(pi.hThread);
        let _ = CloseHandle(pi.hProcess);
        Ok(pid)
    }
}

/// Aplica um arquivo `.ico` diretamente nas janelas de topo (`HWND`) pertencentes ao `pid` via `WM_SETICON`
/// (`ICON_BIG` e `ICON_SMALL`), atualizando o ícone de título, Alt+Tab e barra de tarefas do Windows.
#[cfg(windows)]
pub fn apply_window_icon_async(pid: u32, ico_path: PathBuf) {
    thread::spawn(move || {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::{BOOL, PCWSTR};
        use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
        use windows::Win32::UI::WindowsAndMessaging::{
            EnumWindows, GetWindowThreadProcessId, IsWindowVisible, LoadImageW, SendMessageW,
            ICON_BIG, ICON_SMALL, IMAGE_ICON, LR_LOADFROMFILE, WM_SETICON,
        };

        let wide: Vec<u16> = ico_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let (hicon_big, hicon_small) = unsafe {
            let big = LoadImageW(
                None,
                PCWSTR(wide.as_ptr()),
                IMAGE_ICON,
                48,
                48,
                LR_LOADFROMFILE,
            )
            .ok();
            let small = LoadImageW(
                None,
                PCWSTR(wide.as_ptr()),
                IMAGE_ICON,
                16,
                16,
                LR_LOADFROMFILE,
            )
            .ok();
            (big, small)
        };

        let ( Some(big_h), Some(small_h) ) = (hicon_big, hicon_small) else {
            return;
        };

        struct IconCtx {
            target_pid: u32,
            big: isize,
            small: isize,
            applied: u32,
        }

        unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let ctx = &mut *(lparam.0 as *mut IconCtx);
            let mut wpid: u32 = 0;
            GetWindowThreadProcessId(hwnd, Some(&mut wpid));
            if wpid == ctx.target_pid && IsWindowVisible(hwnd).as_bool() {
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    Some(WPARAM(ICON_BIG as usize)),
                    Some(LPARAM(ctx.big)),
                );
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    Some(WPARAM(ICON_SMALL as usize)),
                    Some(LPARAM(ctx.small)),
                );
                ctx.applied += 1;
            }
            BOOL(1)
        }

        // Tenta algumas vezes nos primeiros segundos enquanto a janela principal do navegador termina de renderizar
        for delay_ms in [350u64, 900, 1800, 3200] {
            thread::sleep(Duration::from_millis(delay_ms));
            if !default_is_pid_alive(pid) {
                break;
            }
            let mut ctx = IconCtx {
                target_pid: pid,
                big: big_h.0 as isize,
                small: small_h.0 as isize,
                applied: 0,
            };
            unsafe {
                let _ = EnumWindows(Some(enum_cb), LPARAM((&mut ctx as *mut IconCtx) as isize));
            }
        }
    });
}

#[cfg(not(windows))]
pub fn apply_window_icon_async(_pid: u32, _ico_path: PathBuf) {}

/// Inicia o navegador isolado do perfil com compatibilidade total para o sandbox do Chromium no Windows.
#[cfg(windows)]
pub fn spawn_isolated_browser(
    profile_id: &str,
    executable: &Path,
    data_dir: &Path,
    base_args: &[String],
) -> Result<BrowserProcessHandle, String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
    };
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE};

    // 1. Cria Job Object permitindo `CREATE_BREAKAWAY_FROM_JOB` para que o sandbox de GPU/Renderer do Chrome funcione!
    let job_guard = unsafe {
        let job = CreateJobObjectW(None, PCWSTR::null())
            .map_err(|e| format!("Falha ao criar Job Object: {e}"))?;

        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        // IMPORTANTE: JOB_OBJECT_LIMIT_BREAKAWAY_OK é indispensável para o Chromium no Windows!
        // Sem essa flag, o broker do sandbox do Chrome falha com ERROR_ACCESS_DENIED ao criar GPU/Renderer e fecha sozinho.
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_BREAKAWAY_OK
            | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;

        if let Err(e) = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        ) {
            let _ = CloseHandle(job);
            return Err(format!("Falha ao configurar Job Object do navegador: {e}"));
        }
        RawHandleGuard(job.0 as isize)
    };

    // 2. Inicia o Chrome (deselevando via token do Explorer se `launcher.exe` estiver como Administrador)
    let pid = if is_current_process_elevated() {
        match try_spawn_via_shell_user_token(executable, base_args) {
            Ok(p) => p,
            Err(_) => {
                // Fallback seguro caso o token do Explorer não esteja acessível:
                // passa `--do-not-de-elevate` para impedir que o Chrome feche o processo inicial!
                let mut fallback_args = Vec::with_capacity(base_args.len() + 1);
                fallback_args.push("--do-not-de-elevate".to_string());
                fallback_args.extend_from_slice(base_args);
                let child = Command::new(executable)
                    .args(&fallback_args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .map_err(|e| format!("Falha ao iniciar navegador: {e}"))?;
                child.id()
            }
        }
    } else {
        let child = Command::new(executable)
            .args(base_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Falha ao iniciar navegador: {e}"))?;
        child.id()
    };

    // 3. Tenta associar ao Job Object (não fatal caso o Windows já mantenha o processo em um PCA Job incompatível)
    let job_opt = unsafe {
        if let Ok(proc_h) = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, false, pid) {
            let job_h =
                windows::Win32::Foundation::HANDLE(job_guard.0 as *mut core::ffi::c_void);
            let ok = AssignProcessToJobObject(job_h, proc_h).is_ok();
            let _ = CloseHandle(proc_h);
            if ok {
                Some(job_guard)
            } else {
                None
            }
        } else {
            None
        }
    };

    // 4. Aguarda brevemente (até 800ms) para confirmar que o processo não abortou na largada
    thread::sleep(Duration::from_millis(350));
    if !default_is_pid_alive(pid) && !is_chromium_lockfile_locked(data_dir) {
        return Err(
            "O navegador iniciou e fechou imediatamente. Verifique se há algum antivírus bloqueando a pasta ou tente fechar outras instâncias travadas."
                .to_string(),
        );
    }

    Ok(BrowserProcessHandle {
        profile_id: profile_id.to_string(),
        pid,
        data_dir: data_dir.to_path_buf(),
        job_handle: Mutex::new(job_opt),
    })
}

#[cfg(not(windows))]
pub fn spawn_isolated_browser(
    _profile_id: &str,
    _executable: &Path,
    _data_dir: &Path,
    _base_args: &[String],
) -> Result<BrowserProcessHandle, String> {
    Err("Plataforma não suportada".to_string())
}

/// Abre uma URL estritamente allowlisted em uma janela do Chrome já aberta via mecanismo nativo
/// `ProcessSingleton` (`--user-data-dir=<dir> <url>`), sem flags de automação nem Job Object `KILL_ON_JOB_CLOSE`.
/// Falha de forma segura (fail-closed) se o `lockfile` do Chromium não estiver travado.
pub fn spawn_process_singleton_url(
    executable: &Path,
    data_dir: &Path,
    url: &str,
) -> Result<(), String> {
    if !executable.is_file() {
        return Err(format!(
            "Executável do navegador não encontrado em '{}'.",
            executable.display()
        ));
    }
    if !crate::analytics::is_allowed_native_studio_url(url) {
        return Err("URL bloqueada pela allowlist do Motor Nativo Fallback.".to_string());
    }
    if !is_chromium_lockfile_locked(data_dir) {
        return Err("Lockfile do Chromium não está ativo; abertura fria bloqueada.".to_string());
    }

    let args = vec![
        format!("--user-data-dir={}", data_dir.display()),
        url.to_string(),
    ];

    #[cfg(windows)]
    {
        if is_current_process_elevated() {
            if try_spawn_via_shell_user_token(executable, &args).is_ok() {
                return Ok(());
            }
            let mut fallback_args = Vec::with_capacity(args.len() + 1);
            fallback_args.push("--do-not-de-elevate".to_string());
            fallback_args.extend(args);
            Command::new(executable)
                .args(&fallback_args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| format!("Falha ao encaminhar URL via ProcessSingleton: {e}"))?;
            return Ok(());
        }
    }

    Command::new(executable)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Falha ao encaminhar URL via ProcessSingleton: {e}"))?;
    Ok(())
}
