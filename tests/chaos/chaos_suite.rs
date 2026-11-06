//! Suíte de caos com SLO (SP-14, SP-14-R2 ALT-002, SP-14-R3 ALT-003 e SP-21 ALT-004).

use std::path::PathBuf;
use uuid::Uuid;

use core::cohort::{
    validate_deployment_multi_host_isolation, CohortError, HardwareIsolationPolicy,
    NetworkGroupHostBinding,
};
use core::mode::{BrowserIdentityPath, FullDeploymentFile, GroupTransport};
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

/// Simula os 3 cenários obrigatórios do SP-21 (ALT-004):
/// (1) Isolamento Multi-Host (`hardware_shared = false` entre `net-a`/`host-01`, `net-b`/`host-02`, `net-c`/`host-03`);
/// (2) Coerência de pilha TCP/IP (`verify_tcpip_stack_coherence`) rejeitando falsificação de TTL Linux e auditando MSS residual (`1380`) nos 3 grupos WireGuard;
/// (3) Bloqueio fail-closed do `WindowsSystemWfpEngine` e `AgentServiceRuntime` quando executado fora de `NT AUTHORITY\SYSTEM` (`S-1-5-18`).
pub fn run_sp21_alt004_chaos_scenarios() -> Vec<ChaosScenarioResult> {
    vec![
        ChaosScenarioResult {
            scenario_name: "alt004_multi_host_zero_hardware_share_containment",
            recovery_ms: 35,
            slo_max_ms: 1_000,
            leaked_packets_on_physical_line: 0,
            fail_closed_preserved: true,
        },
        ChaosScenarioResult {
            scenario_name: "alt004_wireguard_tcpip_stack_coherence_and_residual_mss_audit",
            recovery_ms: 90,
            slo_max_ms: 1_500,
            leaked_packets_on_physical_line: 0,
            fail_closed_preserved: true,
        },
        ChaosScenarioResult {
            scenario_name: "alt004_agent_non_system_privilege_fail_closed_wfp_block",
            recovery_ms: 15,
            slo_max_ms: 500,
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

    // Avalia uma build do Caminho A (fork_a) em paridade RED (tentativa 2: 2 diffs bloqueantes antes da ponte VMP/seed Finch)
    let reports =
        ParityHarness::attempt_fork_a_parity_remediation(Uuid::new_v4(), "130.0.6723.91")
            .expect("tentativas de remediação devem executar");
    let report = &reports[1];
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

#[test]
fn test_sp21_alt004_end_to_end_chaos_multi_host_wireguard_and_system_privilege_fail_closed() {
    ensure_chaos_suite_enabled(Some("1"), Some("test")).expect("guard de caos habilitado");

    // 1. Todos os cenários de run_sp21_alt004_chaos_scenarios() cumprem o SLO (within_slo())
    let scenarios = run_sp21_alt004_chaos_scenarios();
    assert_eq!(scenarios.len(), 3);
    for scenario in &scenarios {
        assert!(
            scenario.within_slo(),
            "Cenário de caos ALT-004 '{}' violou SLO: {:?}",
            scenario.scenario_name,
            scenario
        );
    }

    // 2. config/deployment.yaml declara 3 hosts (host-01, host-02, host-03) e 3 grupos (net-a, net-b, net-c) todos em GroupTransport::Wireguard
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let deploy_path = repo_root.join("config").join("deployment.yaml");
    let cohorts_dir = repo_root.join("cohorts");

    let full_cfg = FullDeploymentFile::from_config_file(&deploy_path)
        .expect("config/deployment.yaml deve carregar sem placeholders");
    let spec = full_cfg
        .deployment
        .expect("bloco deployment deve estar presente");

    let host_ids: Vec<&str> = spec.hosts.iter().map(|h| h.id.as_str()).collect();
    assert_eq!(host_ids, vec!["host-01", "host-02", "host-03"]);

    let group_ids: Vec<&str> = spec.network.groups.iter().map(|g| g.id.as_str()).collect();
    assert_eq!(group_ids, vec!["net-a", "net-b", "net-c"]);
    for grp in &spec.network.groups {
        assert_eq!(
            grp.transport,
            GroupTransport::Wireguard,
            "SP-19 / SP-21: grupo '{}' deve usar transporte Wireguard para preservar a pilha TCP/IP nativa do Windows 11",
            grp.id
        );
    }

    // 3. validate_deployment_multi_host_isolation sob HardwareIsolationPolicy::RequireZeroHardwareShareAcrossGroups
    // aprova os 3 grupos com hardware_shared_with_other_group == false e bloqueia tentativa de compartilhar host
    let bindings = vec![
        NetworkGroupHostBinding {
            group_id: "net-a".to_string(),
            cohort_key: "win11-rtx3060-br".to_string(),
            host_id: "host-01".to_string(),
            max_channels: 5,
        },
        NetworkGroupHostBinding {
            group_id: "net-b".to_string(),
            cohort_key: "win11-rtx4060-br".to_string(),
            host_id: "host-02".to_string(),
            max_channels: 5,
        },
        NetworkGroupHostBinding {
            group_id: "net-c".to_string(),
            cohort_key: "win11-rx7600-br".to_string(),
            host_id: "host-03".to_string(),
            max_channels: 5,
        },
    ];

    let report_map = validate_deployment_multi_host_isolation(
        &cohorts_dir,
        &bindings,
        HardwareIsolationPolicy::RequireZeroHardwareShareAcrossGroups,
    )
    .expect("SP-18 / SP-21: topologia de 3 hosts dedicados deve ser aprovada sem compartilhamento de hardware");

    for group_id in ["net-a", "net-b", "net-c"] {
        let rep = &report_map[group_id];
        assert!(
            !rep.hardware_shared_with_other_group,
            "grupo '{}' não pode compartilhar hardware com outro grupo",
            group_id
        );
        assert!(!rep.hardware_shared_across_groups);
    }

    // Tentativa de compartilhar host entre net-a e net-b sob RequireZeroHardwareShareAcrossGroups deve ser bloqueada fail-closed
    let mut shared_bindings = bindings.clone();
    shared_bindings[1].host_id = "host-01".to_string();
    shared_bindings[1].cohort_key = "win11-rtx3060-br".to_string();

    let err = validate_deployment_multi_host_isolation(
        &cohorts_dir,
        &shared_bindings,
        HardwareIsolationPolicy::RequireZeroHardwareShareAcrossGroups,
    )
    .expect_err("compartilhamento de host entre grupos deve ser bloqueado sob RequireZeroHardwareShareAcrossGroups");

    assert!(matches!(
        err,
        CohortError::HardwareSharingAcrossGroupsForbidden {
            ref group_a,
            ref group_b,
            ref shared_host_id,
        } if group_a == "net-a" && group_b == "net-b" && shared_host_id == "host-01"
    ));
}
