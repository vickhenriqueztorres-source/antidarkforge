//! Suíte de conformidade e paridade da build contra o Google Chrome oficial (`SP-17` / `ALT-003`).
//!
//! Verifica `R-PAR-01..07`, `D-19` e `D-20`.

use core::mode::{BrowserIdentityPath, FullDeploymentFile, ModeError};
use core::parity::{
    ParityDiffSeverity, ParityError, ParityGateState, ParityHarness, ParityVerdict,
    XClientDataStatus,
};
use std::path::PathBuf;
use uuid::Uuid;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

#[test]
fn test_sp17_r_par_01_04_07_fork_a_remediation_attempts_produce_honest_red_report_and_keep_gate_closed()
{
    let build_id = Uuid::new_v4();
    let reference_version = "130.0.6723.58";

    let attempts = ParityHarness::attempt_fork_a_parity_remediation(build_id, reference_version)
        .expect("tentativas legítimas no Caminho A devem executar sem violar D-19/D-20");
    assert_eq!(attempts.len(), 3);

    // Tentativa 1: 5 diferenças bloqueantes (branding, toString, codecs, Widevine VMP, X-Client-Data)
    assert_eq!(attempts[0].attempt_number, 1);
    assert_eq!(attempts[0].blocking_diff_count, 5);
    assert_eq!(attempts[0].verdict, ParityVerdict::Red);
    assert_eq!(attempts[0].gate_state, ParityGateState::Closed);

    // Tentativa 2: resolve branding e codecs H.264/AAC -> restam 3 diferenças bloqueantes
    assert_eq!(attempts[1].attempt_number, 2);
    assert_eq!(attempts[1].blocking_diff_count, 3);
    assert_eq!(attempts[1].verdict, ParityVerdict::Red);
    assert_eq!(attempts[1].gate_state, ParityGateState::Closed);

    // Tentativa 3: resolve Function.prototype.toString nos getters C++ -> restam 2 diferenças reais
    // intrínsecas ao Caminho A sem chaves privadas da Google (Widevine VMP e X-Client-Data ausente)
    let final_report = &attempts[2];
    assert_eq!(final_report.attempt_number, 3);
    assert_eq!(final_report.identity_path, BrowserIdentityPath::ForkA);
    assert_eq!(
        final_report.x_client_data_status,
        XClientDataStatus::AbsentReported,
        "D-20: X-Client-Data não emitido pelo variations oficial deve constar como AbsentReported"
    );
    assert_eq!(final_report.blocking_diff_count, 2);
    assert_eq!(final_report.verdict, ParityVerdict::Red);
    assert_eq!(
        final_report.gate_state,
        ParityGateState::Closed,
        "R-PAR-07: enquanto houver diferença bloqueante, a trava permanece fechada"
    );

    let surfaces: Vec<&str> = final_report
        .diffs
        .iter()
        .map(|d| d.surface.as_str())
        .collect();
    assert!(surfaces.contains(&"eme_widevine_cdm_vmp"));
    assert!(surfaces.contains(&"x_client_data_variations"));
    assert!(final_report
        .diffs
        .iter()
        .all(|d| d.severity == ParityDiffSeverity::Blocking));

    // R-PAR-07: Perfil real (is_synthetic = false) é bloqueado pela trava fechada
    let real_profile_id = Uuid::new_v4();
    let err_real =
        ParityHarness::enforce_parity_gate_for_profile_open(final_report, real_profile_id, false)
            .expect_err("R-PAR-07: perfil real não pode abrir com trava fechada");
    assert_eq!(
        err_real,
        ParityError::RealProfileBlockedByParityGate {
            profile_id: real_profile_id,
            build_id,
            blocking_diff_count: 2,
        }
    );

    // R-PAR-06: Perfil sintético (is_synthetic = true) pode abrir para diagnóstico e E2E
    let synthetic_profile_id = Uuid::new_v4();
    assert!(ParityHarness::enforce_parity_gate_for_profile_open(
        final_report,
        synthetic_profile_id,
        true
    )
    .is_ok());
}

#[test]
fn test_sp17_d20_r_par_03_forged_x_client_data_is_immediately_rejected() {
    let build_id = Uuid::new_v4();
    let reference_version = "130.0.6723.58";
    let reference = ParityHarness::official_chrome_reference_baseline(reference_version);

    let mut forged_snapshot = reference.clone();
    forged_snapshot.attempted_synthetic_x_client_data = Some("CIi2yQEIpbbJAQ==".to_string());

    let res = ParityHarness::evaluate_snapshot(
        build_id,
        reference_version,
        BrowserIdentityPath::ForkA,
        1,
        &forged_snapshot,
        &reference,
    );
    assert_eq!(
        res,
        Err(ParityError::SyntheticXClientDataForbidden(
            "CIi2yQEIpbbJAQ==".to_string()
        )),
        "D-20 / R-PAR-03: inventar ou injetar X-Client-Data deve reprovar imediatamente a avaliação"
    );
}

#[test]
fn test_sp17_d19_r_par_05_autonomous_switch_to_path_b_is_blocked() {
    let deploy_path = repo_root().join("config").join("deployment.yaml");
    let cfg = FullDeploymentFile::from_config_file(&deploy_path)
        .expect("config/deployment.yaml deve carregar");
    assert!(cfg.deployment.is_some());

    // D-19: Mesmo após a paridade do Caminho A ficar Red, o agente NUNCA pode trocar sozinho para o Caminho B
    let err = FullDeploymentFile::validate_identity_path_transition(
        BrowserIdentityPath::ThirdPartyB,
        true,
        Some("paridade red no Caminho A"),
    )
    .expect_err("D-19: troca autônoma para Caminho B deve ser bloqueada");
    assert_eq!(err, ModeError::AutonomousSwitchToPathBForbidden);
}

#[test]
fn test_sp17_green_parity_when_all_surfaces_match_reference() {
    let build_id = Uuid::new_v4();
    let reference_version = "130.0.6723.58";
    let reference = ParityHarness::official_chrome_reference_baseline(reference_version);

    let report = ParityHarness::evaluate_snapshot(
        build_id,
        reference_version,
        BrowserIdentityPath::ForkA,
        1,
        &reference,
        &reference,
    )
    .expect("snapshot idêntico ao Chrome oficial deve ser avaliado");

    assert_eq!(report.blocking_diff_count, 0);
    assert_eq!(report.verdict, ParityVerdict::Green);
    assert_eq!(report.gate_state, ParityGateState::Open);
    assert!(ParityHarness::enforce_parity_gate_for_profile_open(&report, Uuid::new_v4(), false).is_ok());
}
