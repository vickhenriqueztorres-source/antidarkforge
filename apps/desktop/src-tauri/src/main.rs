#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

// TODO(SP-11): integrar comandos nativos se necessário no app desktop.
fn main() {
    if let Err(err) = tauri::Builder::default().run(tauri::generate_context!()) {
        eprintln!("Erro ao iniciar aplicação Tauri: {err}");
        std::process::exit(1);
    }
}
