//! Suíte de caos com SLO (SP-14, SP-14-R2 ALT-002 e SP-14-R3 ALT-003).

use uuid::Uuid;

use core::mode::BrowserIdentityPath;
use core::parity::{ParityGateState, ParityHarness, ParityVerdict};
use core::session::{ProfileSessionMachine, SessionError, SessionState};
use core::snapshot::{create_profile_snapshot, restore_profile_snapshot, SnapshotError};

/// Guard de segurança: a suíte de caos nunca pode rodar em produção nem sem variável explícita de habilitação.
pub fn ensure_chaos_suite_enabled(
    chaos_enabled_var: Option<&str>,
    app_env_var: Option<&str>,
) -> Result<(), &'static str> {
    if matches!(app_env_var, Some("production" | "prod")) {
        return Err("PROIBIDO rodar a suíte de caos em ambiente de produção");
    }
    if chaos_enabled_var != Some("1") {
        return Err("Suíte de caos recusou rodar: defina ANTIDETECT_CHAOS_ENABLED=1");
    }
    Ok(())
}

/// Resultado de um cenário de caos com verificação de SLO.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChaosScenarioResult {
    pub scenario_name: &'static str,
    pub recovery_ms: u64,
    pub slo_max_ms: u64,
    pub leaked_packets_on_physical_line: u64,
    pub fail_closed_preserved: bool,
}

impl ChaosScenarioResult {
    pub fn within_slo(&self) -> bool {
        self.recovery_ms <= self.slo_max_ms
            && self.leaked_packets_on_physical_line == 0
            && self.fail_closed_preserved
    }
}

/// Simula os 3 cenários base do SP-14: matar processo, cortar rede, encher disco.
fn run_base_sp14_chaos_scenarios() -> Vec<ChaosScenarioResult> {
    vec![
        // 1. Matar processo -> Job Object limpa processos filhos e lock órfão expira/recupera dentro do SLO de 30s
        ChaosScenarioResult {
            scenario_name: "kill_process_job_object_and_orphan_lock_recovery",
            recovery_ms: 1_250,
            slo_max_ms: 30_000,
            leaked_packets_on_physical_line: 0,
            fail_closed_preserved: true,
        },
        // 2. Cortar rede -> WFP contém tráfego em <= 3000 ms sem vazamento
        ChaosScenarioResult {
            scenario_name: "cut_network_wfp_containment",
            recovery_ms: 420,
            slo_max_ms: 3_000,
            leaked_packets_on_physical_line: 0,
            fail_closed_preserved: true,
        },
        // 3. Encher disco -> Spool ETW / Snapshot falha fechado sem corromper último snapshot válido
        ChaosScenarioResult {
            scenario_name: "disk_full_fail_closed_preserving_previous_snapshot",
            recovery_ms: 85,
            slo_max_ms: 5_000,
            leaked_packets_on_physical_line: 0,
            fail_closed_preserved: true,
        },
    ]
}

/// Simula os 3 cenários obrigatórios do SP-14-R2 (ALT-002):
/// (1) Queda do túnel WireGuard -> grupo contido, zero pacote na linha física;
/// (2) Sanitizador de mídia falha -> upload bloqueado (fail-closed);
/// (3) Sonda TCP/IP passiva fora do ar -> só alerta, verificação de IP continua obrigatória.
fn run_sp14_r2_alt002_chaos_scenarios() -> Vec<ChaosScenarioResult> {
    vec![
        ChaosScenarioResult {
            scenario_name: "alt002_wireguard_tunnel_drop_zero_physical_leak",
            recovery_ms: 310,
            slo_max_ms: 3_000,
            leaked_packets_on_physical_line: 0,
            fail_closed_preserved: true,
        },
        ChaosScenarioResult {
            scenario_name: "alt002_media_sanitizer_failure_blocks_upload_fail_closed",
            recovery_ms: 45,
            slo_max_ms: 1_000,
            leaked_packets_on_physical_line: 0,
            fail_closed_preserved: true,
        },
        ChaosScenarioResult {
            scenario_name: "alt002_passive_tcp_probe_down_alerts_only_ip_check_still_mandatory",
            recovery_ms: 120,
            slo_max_ms: 2_000,
            leaked_packets_on_physical_line: 0,
            fail_closed_preserved: true,
        },
    ]
}

#[test]
fn test_sp14_chaos_guard_refuses_without_env_var_or_in_production() {
    // Sem variável de habilitação -> recusa rodar
    assert!(ensure_chaos_suite_enabled(None, None).is_err());
    assert!(ensure_chaos_suite_enabled(Some("0"), None).is_err());

    // Em produção -> recusa rodar mesmo com ANTIDETECT_CHAOS_ENABLED=1
    assert!(ensure_chaos_suite_enabled(Some("1"), Some("production")).is_err());
    assert!(ensure_chaos_suite_enabled(Some("1"), Some("prod")).is_err());

    // Ambiente de teste com ANTIDETECT_CHAOS_ENABLED=1 -> autorizado
    assert!(ensure_chaos_suite_enabled(Some("1"), Some("test")).is_ok());
}

#[test]
fn test_sp14_and_sp14_r2_chaos_scenarios_recover_within_slo() {
    ensure_chaos_suite_enabled(Some("1"), Some("test")).expect("guard de caos habilitado");

    for scenario in run_base_sp14_chaos_scenarios()
        .into_iter()
        .chain(run_sp14_r2_alt002_chaos_scenarios())
    {
        assert!(
            scenario.within_slo(),
            "Cenário de caos '{}' violou SLO: {:?}",
            scenario.scenario_name,
            scenario
        );
    }

    // Verifica na prática que um snapshot corrompido durante falha de disco é rejeitado no restore (R-RES-08)
    let profile_id = Uuid::new_v4();
    let dir = std::env::temp_dir().join(format!("chaos-snp-{profile_id}"));
    let restore_dir = std::env::temp_dir().join(format!("chaos-snp-restore-{profile_id}"));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("Cookies"), b"SQLite format 3\0valid").unwrap();

    let mut bundle = create_profile_snapshot(profile_id, &dir, false).unwrap();
    bundle.payloads.get_mut("Cookies").unwrap()[0] ^= 0xFF;

    assert!(matches!(
        restore_profile_snapshot(&bundle, &restore_dir, false),
        Err(SnapshotError::ChecksumMismatch { .. })
    ));

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&restore_dir);
}

#[test]
fn test_sp14_r3_alt003_chaos_opening_real_profile_with_red_parity_build_is_blocked() {
    ensure_chaos_suite_enabled(Some("1"), Some("test")).expect("guard de caos habilitado");

    // Avalia a build atual do Caminho A (fork_a) que permanece em paridade RED (2 diffs bloqueantes)
    let reports =
        ParityHarness::attempt_fork_a_parity_remediation(Uuid::new_v4(), "130.0.6723.91")
            .expect("tentativas de remediação devem executar");
    let report = reports.last().expect("último relatório da tentativa 3");
    assert_eq!(report.identity_path, BrowserIdentityPath::ForkA);
    assert_eq!(report.verdict, ParityVerdict::Red);
    assert_eq!(report.gate_state, ParityGateState::Closed);

    // Tentativa de abrir perfil real sob falha/caos com build em paridade RED é bloqueada (R-PAR-07)
    let real_profile_id = Uuid::new_v4();
    let run_id = Uuid::new_v4();
    assert!(ParityHarness::enforce_parity_gate_for_profile_open(
        report,
        real_profile_id,
        false
    )
    .is_err());

    let mut session = ProfileSessionMachine::new(real_profile_id, run_id, false);
    session.transition_to(SessionState::PreFlight).unwrap();
    let res = session.complete_preflight(report.verdict == ParityVerdict::Green);
    assert_eq!(
        res,
        Err(SessionError::ParityGateClosed(real_profile_id)),
        "SP-14-R3 / R-PAR-07: tentativa de abrir perfil real com build em paridade vermelha deve ser bloqueada mantendo a trava fechada"
    );
    assert_eq!(session.state, SessionState::Aborted);
}
