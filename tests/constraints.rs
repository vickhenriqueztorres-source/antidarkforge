//! Testes de integração de constraints, particionamento e regras de negócio do banco (SP-03 e SP-03-R2 / ALT-002).

use core::db::{
    append_audit_event, create_pool, default_database_url, health_check, rebuild_traffic_daily,
    run_migrations, verify_audit_chain,
};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

#[tokio::test]
async fn test_sp03_schema_constraints_and_business_rules() {
    let db_url = default_database_url();
    let pool = create_pool(&db_url, 5)
        .await
        .expect("Deve conectar ao PostgreSQL");

    run_migrations(&pool)
        .await
        .expect("Migrations devem rodar sem erro");
    health_check(&pool)
        .await
        .expect("Health check do banco deve passar");

    // Limpa dados anteriores para execução determinística do teste
    sqlx::query(
        "TRUNCATE TABLE
            build_parity_reports,
            egress_probe,
            media_asset,
            phase_event,
            profile_phase,
            persona,
            audit_events,
            allowlist_entries,
            rtt_samples,
            traffic_daily,
            network_events,
            bandwidth_usage,
            runs,
            fingerprint_drift_plan,
            fingerprints,
            profiles,
            proxies,
            builds,
            cohorts,
            host_interfaces,
            hosts
         RESTART IDENTITY CASCADE",
    )
    .execute(&pool)
    .await
    .expect("Truncate deve funcionar");

    // 1. Verifica que todas as 15 tabelas da §10 + 5 tabelas da ALT-002 (SP-03-R2) + 1 tabela da ALT-003 (SP-03-R3) e a view v_network_bypass existem
    let expected_tables = [
        "hosts",
        "host_interfaces",
        "cohorts",
        "builds",
        "profiles",
        "fingerprints",
        "fingerprint_drift_plan",
        "proxies",
        "runs",
        "bandwidth_usage",
        "network_events",
        "traffic_daily",
        "rtt_samples",
        "allowlist_entries",
        "audit_events",
        "persona",
        "profile_phase",
        "phase_event",
        "media_asset",
        "egress_probe",
        "build_parity_reports",
    ];
    for table_name in expected_tables {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (
               SELECT 1 FROM information_schema.tables
               WHERE table_schema = 'public' AND table_name = $1
             )",
        )
        .bind(table_name)
        .fetch_one(&pool)
        .await
        .expect("Consulta information_schema deve funcionar");
        assert!(exists, "Tabela obrigatória ausente: {table_name}");
    }

    // 2. Verifica que TODA FK possui ON DELETE explícito (nenhuma FK com 'a' = NO ACTION default)
    let implicit_fk_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM pg_constraint c
         JOIN pg_namespace n ON n.oid = c.connamespace
         WHERE n.nspname = 'public'
           AND c.contype = 'f'
           AND c.confdeltype = 'a'",
    )
    .fetch_one(&pool)
    .await
    .expect("Consulta de FKs deve funcionar");
    assert_eq!(
        implicit_fk_count, 0,
        "Todas as FKs devem ter ON DELETE explícito (RESTRICT, CASCADE ou SET NULL)"
    );

    // 3. Verifica que network_events é particionada por RANGE (mês)
    let part_strat: String = sqlx::query_scalar(
        "SELECT pt.partstrat::text
         FROM pg_partitioned_table pt
         JOIN pg_class c ON c.oid = pt.partrelid
         WHERE c.relname = 'network_events'",
    )
    .fetch_one(&pool)
    .await
    .expect("network_events deve estar em pg_partitioned_table");
    assert_eq!(part_strat, "r");

    // 4. R-SEC-01: profiles.interface_id obrigatório quando o host tem >1 interface ativa
    let host_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO hosts (id, label, os_template, gpu_renderer, driver_version, fonts_profile, timezone, locale, display_scale)
         VALUES ($1, 'host-01', 'win11-23h2', 'Intel UHD 630', '31.0.101', 'win11-base', 'America/Sao_Paulo', 'pt-BR', 1.25)",
    )
    .bind(host_id)
    .execute(&pool)
    .await
    .expect("Deve inserir host");

    let cohort_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO cohorts (id, host_id, build_channel, max_profiles)
         VALUES ($1, $2, 'stable-N', 15)",
    )
    .bind(cohort_id)
    .bind(host_id)
    .execute(&pool)
    .await
    .expect("Deve inserir cohort");

    let build_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO builds (id, channel, chromium_version, patch_set, integrity_budget, binary_sha256, status)
         VALUES ($1, 'stable-N', '130.0.6723.58', 'v3-nav-screen', 'low', 'abc123sha256', 'active')",
    )
    .bind(build_id)
    .execute(&pool)
    .await
    .expect("Deve inserir build");

    let iface1_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO host_interfaces (id, host_id, name, kind, status)
         VALUES ($1, $2, 'Ethernet 1', 'ethernet', 'up')",
    )
    .bind(iface1_id)
    .bind(host_id)
    .execute(&pool)
    .await
    .expect("Deve inserir interface 1");

    // Com apenas 1 interface ativa, interface_id NULL é permitido
    let prof_single_iface = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO profiles (id, name, cohort_id, build_id, seed_enc, fingerprint_id, interface_id, network_mode, data_dir, status, channel_id)
         VALUES ($1, 'prof-single', $2, $3, $4, $5, NULL, 'direct', 'D:\\profiles\\prof-single', 'created', 'UC_CHANNEL_0001')",
    )
    .bind(prof_single_iface)
    .bind(cohort_id)
    .bind(build_id)
    .bind(vec![1u8, 2, 3, 4])
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .expect("Com 1 interface ativa, interface_id NULL deve ser aceito");

    // Verifica SP-03-R2: automation_enabled default false e host_id preenchido automaticamente pelo trigger
    let prof_row = sqlx::query("SELECT automation_enabled, host_id FROM profiles WHERE id = $1")
        .bind(prof_single_iface)
        .fetch_one(&pool)
        .await
        .expect("Deve buscar perfil inserido");
    let auto_enabled: bool = prof_row.try_get("automation_enabled").unwrap();
    let recorded_host_id: Uuid = prof_row.try_get("host_id").unwrap();
    assert!(
        !auto_enabled,
        "D-14 / R-MAN-01: automation_enabled deve ter default false"
    );
    assert_eq!(recorded_host_id, host_id);

    // SP-03-R2 (R-ACC-01 / D-18): channel_id repetido DEVE ser recusado
    let prof_dup_channel = Uuid::new_v4();
    let dup_channel_res = sqlx::query(
        "INSERT INTO profiles (id, name, cohort_id, build_id, seed_enc, fingerprint_id, interface_id, network_mode, data_dir, status, channel_id)
         VALUES ($1, 'prof-dup-channel', $2, $3, $4, $5, NULL, 'direct', 'D:\\profiles\\prof-dup-channel', 'created', 'UC_CHANNEL_0001')",
    )
    .bind(prof_dup_channel)
    .bind(cohort_id)
    .bind(build_id)
    .bind(vec![1u8, 2, 3, 4])
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await;
    assert!(
        dup_channel_res.is_err(),
        "R-ACC-01 / D-18: channel_id repetido deve ser recusado pela constraint UNIQUE"
    );

    // Adiciona 2ª interface ativa no mesmo host
    let iface2_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO host_interfaces (id, host_id, name, kind, status)
         VALUES ($1, $2, 'Wi-Fi', 'wifi', 'up')",
    )
    .bind(iface2_id)
    .bind(host_id)
    .execute(&pool)
    .await
    .expect("Deve inserir interface 2");

    // Agora o host tem 2 interfaces ativas: inserir perfil sem interface_id DEVE falhar (R-SEC-01)
    let prof_missing_iface = Uuid::new_v4();
    let missing_iface_res = sqlx::query(
        "INSERT INTO profiles (id, name, cohort_id, build_id, seed_enc, fingerprint_id, interface_id, network_mode, data_dir, status)
         VALUES ($1, 'prof-missing-iface', $2, $3, $4, $5, NULL, 'direct', 'D:\\profiles\\prof-missing', 'created')",
    )
    .bind(prof_missing_iface)
    .bind(cohort_id)
    .bind(build_id)
    .bind(vec![1u8, 2, 3, 4])
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await;
    assert!(
        missing_iface_res.is_err(),
        "R-SEC-01: profiles.interface_id deve ser obrigatório quando o host tem >1 interface ativa"
    );

    // Com interface_id preenchido, a inserção funciona
    let prof_valid_iface = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO profiles (id, name, cohort_id, build_id, seed_enc, fingerprint_id, interface_id, network_mode, data_dir, status, channel_id)
         VALUES ($1, 'prof-valid-iface', $2, $3, $4, $5, $6, 'direct', 'D:\\profiles\\prof-valid', 'opened', 'UC_CHANNEL_0002')",
    )
    .bind(prof_valid_iface)
    .bind(cohort_id)
    .bind(build_id)
    .bind(vec![5u8, 6, 7, 8])
    .bind(Uuid::new_v4())
    .bind(iface1_id)
    .execute(&pool)
    .await
    .expect("Com interface_id válido deve inserir");

    // SP-03-R2 (R-HW-01): Mudar host_id de perfil aberto DEVE ser recusado pelo trigger
    let host_2_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO hosts (id, label, os_template, gpu_renderer, driver_version, fonts_profile, timezone, locale, display_scale)
         VALUES ($1, 'host-02', 'win11-23h2', 'RTX 3060', '551.86', 'win11-base', 'America/Sao_Paulo', 'pt-BR', 1.0)",
    )
    .bind(host_2_id)
    .execute(&pool)
    .await
    .expect("Deve inserir host 2");

    let change_opened_host_res = sqlx::query("UPDATE profiles SET host_id = $1 WHERE id = $2")
        .bind(host_2_id)
        .bind(prof_valid_iface)
        .execute(&pool)
        .await;
    assert!(
        change_opened_host_res.is_err(),
        "R-HW-01: mudar host_id de perfil já aberto deve ser recusado pelo trigger do banco"
    );

    // 5. R-SEC-02: allowlist_entries.mode = 'enforce' exige approved_by não nulo
    let bad_allowlist = sqlx::query(
        "INSERT INTO allowlist_entries (id, cohort_id, domain, mode, approved_by)
         VALUES ($1, $2, 'youtube.com', 'enforce', NULL)",
    )
    .bind(Uuid::new_v4())
    .bind(cohort_id)
    .execute(&pool)
    .await;
    assert!(
        bad_allowlist.is_err(),
        "R-SEC-02: allowlist em modo enforce sem approved_by deve ser rejeitada"
    );

    sqlx::query(
        "INSERT INTO allowlist_entries (id, cohort_id, domain, mode, approved_by, approved_at)
         VALUES ($1, $2, 'youtube.com', 'enforce', 'sec-ops', now())",
    )
    .bind(Uuid::new_v4())
    .bind(cohort_id)
    .execute(&pool)
    .await
    .expect("Allowlist em modo enforce com approved_by deve ser aceita");

    // 5b. SP-03-R3 (ALT-003): Trava de paridade da build (R-PAR-07), perfil sintético (R-PAR-06), Caminho A default (D-19) e X-Client-Data (D-20)
    let build_row = sqlx::query("SELECT parity_status, identity_path FROM builds WHERE id = $1")
        .bind(build_id)
        .fetch_one(&pool)
        .await
        .expect("Deve consultar build");
    let initial_parity_status: String = build_row.try_get("parity_status").unwrap();
    let initial_identity_path: String = build_row.try_get("identity_path").unwrap();
    assert_eq!(initial_parity_status, "pending");
    assert_eq!(
        initial_identity_path, "fork_a",
        "D-19: identity_path default no banco deve ser fork_a"
    );

    // Com parity_status = 'pending', abrir run para perfil real (is_synthetic = false) DEVE falhar (R-PAR-07)
    let blocked_pending_run = sqlx::query(
        "INSERT INTO runs (id, profile_id, build_id, agent_id, pid, fingerprint_checksum)
         VALUES ($1, $2, $3, 'agent-01', 4100, 'chk-001')",
    )
    .bind(Uuid::new_v4())
    .bind(prof_valid_iface)
    .bind(build_id)
    .execute(&pool)
    .await;
    assert!(
        blocked_pending_run.is_err(),
        "R-PAR-07: perfil real não pode abrir run com build em parity_status = 'pending'"
    );

    // D-20: Tentar registrar relatório com x_client_data_status inventado/forjado DEVE falhar no CHECK
    let forged_xcd_report = sqlx::query(
        "INSERT INTO build_parity_reports (id, build_id, reference_version, identity_path, x_client_data_status, diffs, blocking_diff_count, verdict)
         VALUES ($1, $2, '130.0.6723.58', 'fork_a', 'forged_synthetic', '[]'::jsonb, 0, 'green')",
    )
    .bind(Uuid::new_v4())
    .bind(build_id)
    .execute(&pool)
    .await;
    assert!(
        forged_xcd_report.is_err(),
        "D-20: build_parity_reports deve rejeitar x_client_data_status sintético/forjado"
    );

    // Registra relatório de paridade RED (ex.: X-Client-Data ausente no fork e reportado) e atualiza build para 'red'
    let red_report_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO build_parity_reports (id, build_id, reference_version, identity_path, x_client_data_status, diffs, blocking_diff_count, verdict)
         VALUES ($1, $2, '130.0.6723.58', 'fork_a', 'absent_reported', '[{\"surface\":\"x_client_data\",\"severity\":\"blocking\"}]'::jsonb, 1, 'red')",
    )
    .bind(red_report_id)
    .bind(build_id)
    .execute(&pool)
    .await
    .expect("Deve inserir relatório de paridade red");

    sqlx::query("UPDATE builds SET parity_status = 'red', parity_report_id = $1 WHERE id = $2")
        .bind(red_report_id)
        .bind(build_id)
        .execute(&pool)
        .await
        .expect("Deve atualizar build para parity_status = 'red'");

    // Com parity_status = 'red', abrir run para perfil real DEVE continuar bloqueado (R-PAR-07)
    let blocked_red_run = sqlx::query(
        "INSERT INTO runs (id, profile_id, build_id, agent_id, pid, fingerprint_checksum)
         VALUES ($1, $2, $3, 'agent-01', 4100, 'chk-001')",
    )
    .bind(Uuid::new_v4())
    .bind(prof_valid_iface)
    .bind(build_id)
    .execute(&pool)
    .await;
    assert!(
        blocked_red_run.is_err(),
        "R-PAR-07: perfil real não pode abrir run com build em parity_status = 'red'"
    );

    // R-PAR-06: Perfil sintético (is_synthetic = true) PODE abrir mesmo com parity_status = 'red'
    let prof_synthetic = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO profiles (id, name, cohort_id, build_id, seed_enc, fingerprint_id, interface_id, network_mode, data_dir, status, is_synthetic)
         VALUES ($1, 'prof-synthetic-diag', $2, $3, $4, $5, $6, 'direct', 'D:\\profiles\\prof-synthetic', 'opened', true)",
    )
    .bind(prof_synthetic)
    .bind(cohort_id)
    .bind(build_id)
    .bind(vec![9u8, 9, 9, 9])
    .bind(Uuid::new_v4())
    .bind(iface1_id)
    .execute(&pool)
    .await
    .expect("Deve inserir perfil sintético");

    sqlx::query(
        "INSERT INTO runs (id, profile_id, build_id, agent_id, pid, fingerprint_checksum)
         VALUES ($1, $2, $3, 'agent-diag', 4200, 'chk-diag')",
    )
    .bind(Uuid::new_v4())
    .bind(prof_synthetic)
    .bind(build_id)
    .execute(&pool)
    .await
    .expect("R-PAR-06: perfil sintético deve poder abrir run mesmo com parity_status = 'red'");

    // Promove a build de teste para 'green' para que o teste seguinte (item 6) de run em perfil real prossiga
    sqlx::query("UPDATE builds SET parity_status = 'green' WHERE id = $1")
        .bind(build_id)
        .execute(&pool)
        .await
        .expect("Deve atualizar build para green para teste de run em perfil real");

    // 6. R-SEC-03 e R-SEC-05: View v_network_bypass (run_id IS NULL) e reconstrução de traffic_daily
    let run_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO runs (id, profile_id, build_id, agent_id, pid, fingerprint_checksum)
         VALUES ($1, $2, $3, 'agent-01', 4100, 'chk-001')",
    )
    .bind(run_id)
    .bind(prof_valid_iface)
    .bind(build_id)
    .execute(&pool)
    .await
    .expect("Deve inserir run");

    // Evento normal (com run_id)
    sqlx::query(
        "INSERT INTO network_events (at, run_id, profile_id, pid, domain, port, protocol, bytes_up, bytes_down, decision)
         VALUES ('2026-11-06T12:00:00Z', $1, $2, 4100, 'studio.youtube.com', 443, 'tcp', 1200, 4800, 'allowed')",
    )
    .bind(run_id)
    .bind(prof_valid_iface)
    .execute(&pool)
    .await
    .expect("Deve inserir network_event rastreado");

    // Evento de bypass (run_id IS NULL)
    sqlx::query(
        "INSERT INTO network_events (at, run_id, profile_id, pid, domain, port, protocol, bytes_up, bytes_down, decision)
         VALUES ('2026-11-06T12:05:00Z', NULL, $1, 9999, 'clients2.google.com', 443, 'tcp', 300, 700, 'blocked')",
    )
    .bind(prof_valid_iface)
    .execute(&pool)
    .await
    .expect("Deve inserir network_event de bypass");

    let bypass_rows = sqlx::query("SELECT pid, domain FROM v_network_bypass")
        .fetch_all(&pool)
        .await
        .expect("Consulta em v_network_bypass deve funcionar");
    assert_eq!(bypass_rows.len(), 1);
    let bypass_pid: i32 = bypass_rows[0].try_get("pid").unwrap();
    assert_eq!(bypass_pid, 9999);

    // Reconstrói traffic_daily a partir de network_events (R-SEC-05)
    let rebuilt_rows = rebuild_traffic_daily(&pool)
        .await
        .expect("Reconstrução de traffic_daily deve funcionar");
    assert_eq!(rebuilt_rows, 1);

    let daily_row = sqlx::query(
        "SELECT bytes_up, bytes_down FROM traffic_daily WHERE profile_id = $1",
    )
    .bind(prof_valid_iface)
    .fetch_one(&pool)
    .await
    .expect("Linha reconstruída em traffic_daily deve existir");
    let total_up: i64 = daily_row.try_get("bytes_up").unwrap();
    let total_down: i64 = daily_row.try_get("bytes_down").unwrap();
    assert_eq!(total_up, 1500);
    assert_eq!(total_down, 5500);

    // 7. R-SEC-04: audit_events.hash encadeia o hash anterior
    let (_, hash1) = append_audit_event(
        &pool,
        "system",
        "profile.create",
        Some(prof_valid_iface),
        &json!({"status": "created"}),
    )
    .await
    .expect("Primeiro audit_event deve ser inserido");

    // Tentativa de inserir segundo evento com prev_hash incorreto deve ser rejeitada pelo CHECK constraint
    let invalid_chain = sqlx::query(
        "INSERT INTO audit_events (actor, action, profile_id, detail, prev_hash, hash)
         VALUES ('attacker', 'profile.tamper', $1, '{}'::jsonb, 'hash-falso', 'hash-2')",
    )
    .bind(prof_valid_iface)
    .execute(&pool)
    .await;
    assert!(
        invalid_chain.is_err(),
        "R-SEC-04: audit_events deve rejeitar prev_hash que não encadeia o hash anterior"
    );

    let (_, hash2) = append_audit_event(
        &pool,
        "operator-1",
        "run.start",
        Some(prof_valid_iface),
        &json!({"run_id": run_id}),
    )
    .await
    .expect("Segundo audit_event válido deve ser inserido");
    assert_ne!(hash1, hash2);

    let verified_count = verify_audit_chain(&pool)
        .await
        .expect("Cadeia de auditoria deve ser íntegra");
    assert_eq!(verified_count, 2);

    // 8. Deletar um profile com runs associados falha conforme ON DELETE RESTRICT em runs.profile_id
    let delete_with_runs = sqlx::query("DELETE FROM profiles WHERE id = $1")
        .bind(prof_valid_iface)
        .execute(&pool)
        .await;
    assert!(
        delete_with_runs.is_err(),
        "Deletar profile com runs associados deve falhar por ON DELETE RESTRICT"
    );
}
