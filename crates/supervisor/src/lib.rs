//! Camada de supervisão de processos: Job Object por perfil, cascata de encerramento e watchdog isolado.

pub mod launch;
pub mod terminate;
pub mod watchdog;

/// Retorna o identificador do crate.
pub fn crate_id() -> &'static str {
    "supervisor"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launch::{launch_in_profile_job, LaunchConfig};
    use crate::terminate::{terminate_cascade, CascadeTimeouts, TerminationStage};
    use crate::watchdog::spawn_profile_watchdog;
    use antidetect_core::lock::{default_is_pid_alive, ProfileLockManager};
    use std::env;
    use std::fs;
    use std::path::PathBuf;
    use std::thread;
    use std::time::{Duration, Instant};
    use uuid::Uuid;

    fn sleep_command_config(profile_id: &str) -> LaunchConfig {
        LaunchConfig {
            profile_id: profile_id.to_string(),
            executable: PathBuf::from("ping.exe"),
            args: vec![
                "-n".to_string(),
                "60".to_string(),
                "127.0.0.1".to_string(),
            ],
            memory_limit_bytes: Some(256 * 1024 * 1024),
        }
    }

    #[test]
    fn test_bootstrap_supervisor() {
        assert_eq!(crate_id(), "supervisor");
    }

    #[test]
    fn test_process_sid_accessible_by_public_api() {
        let cfg = sleep_command_config("prof-sid-01");
        let supervised = launch_in_profile_job(&cfg).unwrap();
        assert!(supervised.process_sid().starts_with("S-1-"));
        assert!(supervised.is_alive());
        supervised.close_job().unwrap();
    }

    #[test]
    fn test_five_profiles_kill_one_four_remain_alive() {
        // R-RES-01 e R-RES-02: 5 perfis em Job Objects distintos; matar 1 à força preserva os outros 4 vivos.
        let mut profiles = Vec::new();
        for idx in 1..=5 {
            let cfg = sleep_command_config(&format!("prof-0{idx}"));
            let sup = launch_in_profile_job(&cfg).unwrap();
            assert!(sup.is_alive());
            profiles.push(sup);
        }

        // Mata o perfil 2 à força fechando seu Job Object
        profiles[2].close_job().unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && profiles[2].is_alive() {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(!profiles[2].is_alive(), "O perfil encerrado deve estar morto");

        // Verifica que os outros 4 perfis seguem vivos
        for (idx, prof) in profiles.iter().enumerate() {
            if idx != 2 {
                assert!(
                    prof.is_alive(),
                    "O perfil {idx} ({}) deveria continuar vivo após queda do vizinho",
                    prof.profile_id()
                );
            }
        }

        for prof in profiles {
            let _ = prof.close_job();
        }
    }

    #[test]
    fn test_kill_supervisor_job_closes_children_and_grandchildren() {
        // R-RES-03 e R-RES-04: abre um processo pai (cmd.exe) que gera um processo filho/neto (ping.exe)
        // e grava o PID do neto em arquivo temporário. Ao derrubar o supervisor (Drop do Job Object),
        // tanto o pai quanto o neto devem ser mortos pelo kernel via JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.
        let pid_file = env::temp_dir().join(format!("grandchild-pid-{}.txt", Uuid::new_v4()));
        let ps_script = format!(
            "$p = Start-Process -FilePath 'ping.exe' -ArgumentList '-n','60','127.0.0.1' -PassThru -WindowStyle Hidden; \
             Set-Content -Path '{}' -Value $p.Id; \
             Start-Sleep -Seconds 60",
            pid_file.display()
        );

        let cfg = LaunchConfig {
            profile_id: "prof-tree".to_string(),
            executable: PathBuf::from("powershell.exe"),
            args: vec![
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-Command".to_string(),
                ps_script,
            ],
            memory_limit_bytes: None,
        };

        let supervised = launch_in_profile_job(&cfg).unwrap();
        let parent_pid = supervised.pid();

        // Aguarda o processo neto ser criado e ter seu PID gravado
        let mut grandchild_pid: Option<u32> = None;
        let wait_start = Instant::now();
        while wait_start.elapsed() < Duration::from_secs(10) {
            if let Ok(content) = fs::read_to_string(&pid_file) {
                if let Ok(parsed) = content.trim().parse::<u32>() {
                    grandchild_pid = Some(parsed);
                    break;
                }
            }
            thread::sleep(Duration::from_millis(50));
        }

        let gc_pid = grandchild_pid.expect("Processo neto deveria ter sido iniciado");
        assert!(default_is_pid_alive(parent_pid));
        assert!(default_is_pid_alive(gc_pid));

        // Simula morte/queda do supervisor do perfil destruindo o SupervisedProfile (fecha o HANDLE do Job)
        drop(supervised);

        let check_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < check_deadline
            && (default_is_pid_alive(parent_pid) || default_is_pid_alive(gc_pid))
        {
            thread::sleep(Duration::from_millis(25));
        }

        assert!(
            !default_is_pid_alive(parent_pid),
            "Processo pai deve ser encerrado pelo KILL_ON_JOB_CLOSE"
        );
        assert!(
            !default_is_pid_alive(gc_pid),
            "Processo filho/neto deve ser encerrado pelo KILL_ON_JOB_CLOSE"
        );

        let _ = fs::remove_file(&pid_file);
    }

    #[test]
    fn test_cascade_respects_order_and_timeouts() {
        // Caso 1: processo não fecha em Browser.close nem em WM_CLOSE => passa pelas 3 etapas em ordem
        let cfg1 = sleep_command_config("prof-cascade-full");
        let sup1 = launch_in_profile_job(&cfg1).unwrap();
        let timeouts = CascadeTimeouts {
            browser_close_timeout: Duration::from_millis(80),
            wm_close_timeout: Duration::from_millis(80),
            poll_interval: Duration::from_millis(15),
        };

        let report1 = terminate_cascade(&sup1, &timeouts, |_pid| false, |_pid| false).unwrap();
        assert_eq!(
            report1.stages_attempted,
            vec![
                TerminationStage::BrowserClose,
                TerminationStage::WmClose,
                TerminationStage::TerminateProcess
            ]
        );
        assert_eq!(report1.terminated_at_stage, TerminationStage::TerminateProcess);
        assert!(report1.elapsed_ms >= 150);
        assert!(!sup1.is_alive());

        // Caso 2: processo encerra já no Browser.close => não executa WM_CLOSE nem TerminateProcess
        let cfg2 = sleep_command_config("prof-cascade-cdp");
        let sup2 = launch_in_profile_job(&cfg2).unwrap();
        let report2 = terminate_cascade(
            &sup2,
            &timeouts,
            |_pid| {
                let _ = sup2.close_job();
                true
            },
            |_pid| false,
        )
        .unwrap();
        assert_eq!(report2.stages_attempted, vec![TerminationStage::BrowserClose]);
        assert_eq!(report2.terminated_at_stage, TerminationStage::BrowserClose);
    }

    #[test]
    fn test_watchdog_releases_dead_profile_lock_without_affecting_neighbor() {
        let lock_manager = ProfileLockManager::new();
        let dir1 = env::temp_dir().join(format!("wd-prof1-{}", Uuid::new_v4()));
        let dir2 = env::temp_dir().join(format!("wd-prof2-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir1).unwrap();
        fs::create_dir_all(&dir2).unwrap();

        let sup1 = launch_in_profile_job(&sleep_command_config("prof-wd-1")).unwrap();
        let sup2 = launch_in_profile_job(&sleep_command_config("prof-wd-2")).unwrap();

        let guard1 = lock_manager.acquire("prof-wd-1", &dir1, sup1.pid()).unwrap();
        let nonce1 = guard1.nonce();
        std::mem::forget(guard1); // O watchdog será responsável por liberar quando o processo morrer

        let _guard2 = lock_manager.acquire("prof-wd-2", &dir2, sup2.pid()).unwrap();

        let wd1 = spawn_profile_watchdog(
            "prof-wd-1".to_string(),
            sup1.pid(),
            dir1.clone(),
            nonce1,
            lock_manager.clone(),
            Duration::from_millis(25),
        );

        // Encerra o processo 1
        sup1.close_job().unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && !wd1.was_lock_released_by_watchdog() {
            thread::sleep(Duration::from_millis(25));
        }

        assert!(wd1.was_lock_released_by_watchdog());
        // O lock do perfil 1 foi liberado imediatamente pelo watchdog (sem precisar esperar 30s)
        assert!(lock_manager.acquire("prof-wd-1", &dir1, 9999).is_ok());
        // O perfil 2 continua vivo e com seu lock intacto
        assert!(sup2.is_alive());
        assert!(lock_manager.acquire("prof-wd-2", &dir2, 9999).is_err());

        wd1.stop();
        let _ = sup2.close_job();
        let _ = fs::remove_dir_all(&dir1);
        let _ = fs::remove_dir_all(&dir2);
    }
}
