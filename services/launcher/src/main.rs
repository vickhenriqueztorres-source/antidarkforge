//! Binário local do Painel de Perfis Isolados (`painel.exe`).

use std::env;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use anyhow::Context;
use launcher::analytics::write_profile_analytics_extension;
use launcher::browser_proc::{apply_window_icon_async, spawn_isolated_browser};
use launcher::http::{build_launcher_router, LauncherHttpState};
use launcher::logo::generate_cyber_logo_ico;
use launcher::runner::LauncherRuntime;
use launcher::store::ProfileCatalogStore;

fn resolve_default_paths() -> (PathBuf, PathBuf) {
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    let data_root = env::var("ANTIDETECT_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| cwd.join("dados-perfis"));

    let frontend_dist = env::var("ANTIDETECT_FRONTEND_DIST")
        .map(PathBuf::from)
        .unwrap_or_else(|_| cwd.join("apps").join("desktop").join("dist"));

    (data_root, frontend_dist)
}

fn open_app_window(url: &str) {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(pfx86) = env::var("ProgramFiles(x86)") {
        candidates.push(PathBuf::from(pfx86).join(r"Microsoft\Edge\Application\msedge.exe"));
    }
    if let Ok(pf) = env::var("ProgramFiles") {
        candidates.push(PathBuf::from(&pf).join(r"Microsoft\Edge\Application\msedge.exe"));
        candidates.push(PathBuf::from(&pf).join(r"Google\Chrome\Application\chrome.exe"));
    }

    for bin in candidates {
        if bin.is_file() {
            let ui_profile_dir = env::temp_dir().join("antidetect-painel-ui-window-v2");
            let _ = std::fs::create_dir_all(&ui_profile_dir);
            let painel_ico = ui_profile_dir.join("antidetect-painel.ico");
            let ico_bytes = generate_cyber_logo_ico("#52f21d");
            let _ = std::fs::write(&painel_ico, &ico_bytes);
            let default_sub = ui_profile_dir.join("Default");
            if std::fs::create_dir_all(&default_sub).is_ok() {
                let _ = std::fs::write(default_sub.join("Google Profile.ico"), &ico_bytes);
            }

            let args = vec![
                format!("--user-data-dir={}", ui_profile_dir.display()),
                format!("--app={url}"),
                "--window-size=1320,860".to_string(),
                "--no-first-run".to_string(),
            ];
            if let Ok(handle) =
                spawn_isolated_browser("painel-ui", &bin, &ui_profile_dir, &args)
            {
                apply_window_icon_async(handle.pid(), painel_ico);
                return;
            }
        }
    }

    let _ = Command::new("explorer.exe").arg(url).spawn();
}

async fn bind_available_local_port() -> anyhow::Result<(tokio::net::TcpListener, String)> {
    if let Ok(explicit) = env::var("LAUNCHER_BIND") {
        let listener = tokio::net::TcpListener::bind(&explicit)
            .await
            .with_context(|| format!("Não foi possível fazer bind em {explicit}"))?;
        return Ok((listener, explicit));
    }

    // Solicita desligamento limpo de instância anterior (se suportar /api/shutdown)
    let _ = Command::new("curl.exe")
        .args([
            "-s",
            "--max-time",
            "1",
            "-X",
            "POST",
            "http://127.0.0.1:4580/api/shutdown",
        ])
        .output();
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;

    for port in 4580..=4590 {
        let addr = format!("127.0.0.1:{port}");
        if let Ok(listener) = tokio::net::TcpListener::bind(&addr).await {
            return Ok((listener, addr));
        }
    }

    anyhow::bail!("Nenhuma porta local livre encontrada entre 4580 e 4590.")
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let (data_root, frontend_dist) = resolve_default_paths();
    let auto_open = env::args().any(|a| a == "--open-window");

    let store = ProfileCatalogStore::load_or_init(&data_root)
        .with_context(|| format!("falha ao inicializar catálogo em {:?}", data_root))?;

    let mut updated_extensions = 0usize;
    for prof in &store.state().profiles {
        let dir = if !prof.data_dir.trim().is_empty() {
            PathBuf::from(&prof.data_dir)
        } else {
            data_root.join("profiles").join(&prof.id)
        };
        if dir.is_dir() && write_profile_analytics_extension(prof, &dir).is_ok() {
            updated_extensions += 1;
        }
    }
    if updated_extensions > 0 {
        println!("  Extensão Zero-Pegada v3.1.0 atualizada em {updated_extensions} perfil(is).");
    }

    let runtime = Arc::new(LauncherRuntime::new(store));
    {
        let rt_clone = runtime.clone();
        tokio::task::spawn_blocking(move || {
            let _ = rt_clone.refresh_network();
        });
    }

    let app = build_launcher_router(LauncherHttpState {
        runtime,
        frontend_dist,
    });

    let (listener, bind_addr) = bind_available_local_port().await?;
    let url = format!("http://{bind_addr}");

    println!("==============================================================");
    println!("  PAINEL DE PERFIS ISOLADOS ATIVO EM: {url}");
    println!("  Pasta de Dados Isolados: {}", data_root.display());
    println!("  (Mantenha esta janela aberta enquanto usa os perfis)");
    println!("==============================================================");

    if auto_open {
        open_app_window(&url);
    }

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .context("erro no servidor local do painel")?;

    Ok(())
}
