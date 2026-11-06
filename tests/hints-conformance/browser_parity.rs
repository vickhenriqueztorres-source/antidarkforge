//! Suíte de conformidade e paridade da build contra o Google Chrome oficial (`SP-17` / `ALT-003`).
//!
//! Verifica `R-PAR-01..07`, `D-19` e `D-20`.

use core::mode::{BrowserIdentityPath, FullDeploymentFile, ModeError};
use core::parity::{
    ChromiumNativeVariationsSeed, ParityDiffSeverity, ParityError, ParityGateState, ParityHarness,
    ParityVerdict, WidevineVmpReferenceBridge, XClientDataStatus,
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
fn test_sp17_r_par_01_04_07_fork_a_remediation_attempts_resolve_widevine_and_variations_to_green()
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

    // Tentativa 2: resolve branding, codecs H.264/AAC e Function.prototype.toString nos getters C++ ->
    // restam 2 diferenças bloqueantes (eme_widevine_cdm_vmp e x_client_data_variations), mantendo trava fechada (R-PAR-07)
    let report_attempt_2 = &attempts[1];
    assert_eq!(report_attempt_2.attempt_number, 2);
    assert_eq!(report_attempt_2.identity_path, BrowserIdentityPath::ForkA);
    assert_eq!(
        report_attempt_2.x_client_data_status,
        XClientDataStatus::AbsentReported,
        "D-20: X-Client-Data não emitido pelo variations oficial deve constar como AbsentReported"
    );
    assert_eq!(report_attempt_2.blocking_diff_count, 2);
    assert_eq!(report_attempt_2.verdict, ParityVerdict::Red);
    assert_eq!(
        report_attempt_2.gate_state,
        ParityGateState::Closed,
        "R-PAR-07: enquanto houver diferença bloqueante, a trava permanece fechada"
    );

    let surfaces_2: Vec<&str> = report_attempt_2
        .diffs
        .iter()
        .map(|d| d.surface.as_str())
        .collect();
    assert!(surfaces_2.contains(&"eme_widevine_cdm_vmp"));
    assert!(surfaces_2.contains(&"x_client_data_variations"));
    assert!(report_attempt_2
        .diffs
        .iter()
        .all(|d| d.severity == ParityDiffSeverity::Blocking));

    // R-PAR-07: Na Tentativa 2 (Red), perfil real (is_synthetic = false) é bloqueado pela trava fechada
    let real_profile_id = Uuid::new_v4();
    let err_real = ParityHarness::enforce_parity_gate_for_profile_open(
        report_attempt_2,
        real_profile_id,
        false,
    )
    .expect_err("R-PAR-07: perfil real não pode abrir com trava fechada");
    assert_eq!(
        err_real,
        ParityError::RealProfileBlockedByParityGate {
            profile_id: real_profile_id,
            build_id,
            blocking_diff_count: 2,
        }
    );

    // R-PAR-06: Perfil sintético (is_synthetic = true) pode abrir mesmo com trava fechada
    let synthetic_profile_id = Uuid::new_v4();
    assert!(ParityHarness::enforce_parity_gate_for_profile_open(
        report_attempt_2,
        synthetic_profile_id,
        true
    )
    .is_ok());

    // Tentativa 3: Vincula o bundle WidevineCdm assinado com VMP da instalação reference do cohort (Q-10 / R-MODE-02)
    // e ativa o serviço nativo components/variations do Chromium com a seed oficial assinada do Finch em Local State (D-20) ->
    // 0 diferenças bloqueantes, veredito GREEN e trava R-PAR-07 ABERTA para perfis reais!
    let final_report = &attempts[2];
    assert_eq!(final_report.attempt_number, 3);
    assert_eq!(final_report.identity_path, BrowserIdentityPath::ForkA);
    assert_eq!(
        final_report.x_client_data_status,
        XClientDataStatus::VariationsNative
    );
    assert_eq!(final_report.blocking_diff_count, 0);
    assert!(final_report.diffs.is_empty());
    assert_eq!(final_report.verdict, ParityVerdict::Green);
    assert_eq!(final_report.gate_state, ParityGateState::Open);

    // Com a paridade GREEN na Tentativa 3, perfis reais (is_synthetic = false) passam pela trava R-PAR-07!
    assert!(ParityHarness::enforce_parity_gate_for_profile_open(
        final_report,
        real_profile_id,
        false
    )
    .is_ok());

    // E qualquer invalidação na ponte Widevine VMP ou na seed Finch nativa é rejeitada fail-closed
    let mut bad_bridge =
        WidevineVmpReferenceBridge::from_official_reference_chrome(reference_version);
    bad_bridge.consumption_channel = "stable-N".to_string();
    assert!(matches!(
        bad_bridge.verify(),
        Err(ParityError::InvalidWidevineVmpBridge(_))
    ));

    let mut bad_seed = ChromiumNativeVariationsSeed::from_official_finch_seed();
    bad_seed.synthetic_header_injected = true;
    assert!(matches!(
        bad_seed.verify(),
        Err(ParityError::SyntheticXClientDataForbidden(_))
    ));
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
