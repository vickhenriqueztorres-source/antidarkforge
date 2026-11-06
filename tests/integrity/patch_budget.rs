use std::path::PathBuf;

use core::cohort::{is_patch_path_allowed, load_allowed_patch_modules_from_appendix_b};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

#[test]
fn test_r_bld_03_f18_ci_patch_budget_gate_reads_appendix_b_and_blocks_unauthorized_modules() {
    let arch_doc = repo_root()
        .join("docs")
        .join("ARQUITETURA-ANTIDETECT-YOUTUBE.md");
    let allowed = load_allowed_patch_modules_from_appendix_b(&arch_doc)
        .expect("deve extrair padrões de módulos permitidos do Apêndice B");

    assert_eq!(
        allowed,
        vec![
            "third_party/blink/renderer/core/frame/navigator*".to_string(),
            "third_party/blink/renderer/core/frame/screen*".to_string(),
        ]
    );

    // Módulos permitidos pelo Apêndice B (D-02: fork próprio de 2 módulos - modo A)
    let valid_patch_files = [
        "third_party/blink/renderer/core/frame/navigator.cc",
        "third_party/blink/renderer/core/frame/navigator_concurrent_hardware.cc",
        "third_party/blink/renderer/core/frame/navigator_device_memory.cc",
        "third_party/blink/renderer/core/frame/screen.cc",
        "third_party/blink/renderer/core/frame/screen_info.h",
    ];
    for file in valid_patch_files {
        assert!(
            is_patch_path_allowed(file, &allowed),
            "arquivo permitido no Apêndice B foi rejeitado indevidamente: {file}"
        );
    }

    // Módulos proibidos pelo Apêndice B (Canvas, WebGL, AudioContext, TLS/JA3, HTTP/2) -> DEVEM FALHAR (F18)
    let forbidden_patch_files = [
        "net/socket/ssl_client_socket_impl.cc",
        "net/spdy/spdy_session.cc",
        "third_party/blink/renderer/modules/canvas/canvas2d/base_rendering_context_2d.cc",
        "third_party/blink/renderer/modules/webgl/webgl_rendering_context_base.cc",
        "third_party/blink/renderer/modules/webaudio/base_audio_context.cc",
    ];
    for file in forbidden_patch_files {
        assert!(
            !is_patch_path_allowed(file, &allowed),
            "F18 / R-BLD-03 violado: arquivo fora do orçamento de integridade passou no gate: {file}"
        );
    }
}
