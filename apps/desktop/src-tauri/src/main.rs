#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::Mutex;
use std::time::Duration;

struct ChildLauncherGuard(Mutex<Option<Child>>);

impl Drop for ChildLauncherGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.0.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

fn spawn_local_launcher_if_needed() -> Option<Child> {
    let addr = "127.0.0.1:4580".parse().ok()?;
    if TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok() {
        return None;
    }

    let candidates = [
        PathBuf::from(r"..\..\target\release\launcher.exe"),
        PathBuf::from(r"..\..\target\debug\launcher.exe"),
        PathBuf::from(r"target\release\launcher.exe"),
        PathBuf::from(r"target\debug\launcher.exe"),
    ];

    for bin in candidates {
        if bin.is_file() {
            if let Ok(child) = Command::new(bin).spawn() {
                return Some(child);
            }
        }
    }
    None
}

fn main() {
    let _launcher_guard = ChildLauncherGuard(Mutex::new(spawn_local_launcher_if_needed()));

    if let Err(err) = tauri::Builder::default().run(tauri::generate_context!()) {
        eprintln!("Erro ao iniciar aplicação Tauri: {err}");
        std::process::exit(1);
    }
}
