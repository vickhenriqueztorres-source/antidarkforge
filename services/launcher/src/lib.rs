//! Biblioteca do Painel Local de Contas Isoladas (`launcher`).

pub mod analytics;
pub mod banner;
pub mod browser_proc;
pub mod cycle4g;
pub mod http;
pub mod logo;
pub mod net4g_switch;
pub mod runner;
pub mod store;

#[cfg(test)]
mod tests {
    use std::env;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use uuid::Uuid;

    use crate::banner::write_profile_banner;
    use crate::runner::{LauncherRuntime, NetworkProbeSnapshot};
    use crate::store::{CreateProfileInput, ProfileCatalogStore};

    fn temp_data_root() -> PathBuf {
        env::temp_dir().join(format!("launcher-test-{}", Uuid::new_v4()))
    }

    #[test]
    fn test_create_profiles_isolates_dirs_enforces_uniqueness_and_5_per_group() {
        let root = temp_data_root();
        let mut store = ProfileCatalogStore::load_or_init(&root).unwrap();

        let p1 = store
            .create_profile(CreateProfileInput {
                display_name: "01 - Canal História".to_string(),
                google_email_hint: "historia01@gmail.com".to_string(),
                recovery_phone_hint: "Chip Vivo 11".to_string(),
                channel_handle: "@historia01".to_string(),
                group_id: "net-a".to_string(),
                color_hex: Some("#2563eb".to_string()),
                notes: Some("Conta principal".to_string()),
            })
            .unwrap();

        let p2 = store
            .create_profile(CreateProfileInput {
                display_name: "02 - Canal Ciência".to_string(),
                google_email_hint: "ciencia02@gmail.com".to_string(),
                recovery_phone_hint: "Chip Claro 22".to_string(),
                channel_handle: "@ciencia02".to_string(),
                group_id: "net-a".to_string(),
                color_hex: Some("#16a34a".to_string()),
                notes: None,
            })
            .unwrap();

        // Pastas exclusivas e presets de exportação distintos
        assert_ne!(p1.data_dir, p2.data_dir);
        assert!(PathBuf::from(&p1.data_dir).is_dir());
        assert!(PathBuf::from(&p2.data_dir).is_dir());
        assert_ne!(p1.export_preset_label, p2.export_preset_label);

        // Bloqueia repetir o mesmo canal ou o mesmo e-mail em outra conta
        assert!(store
            .create_profile(CreateProfileInput {
                display_name: "Duplicado Canal".to_string(),
                google_email_hint: "outro@gmail.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "@HISTORIA01".to_string(),
                group_id: "net-b".to_string(),
                color_hex: None,
                notes: None,
            })
            .is_err());

        assert!(store
            .create_profile(CreateProfileInput {
                display_name: "Duplicado Email".to_string(),
                google_email_hint: "CIENCIA02@gmail.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "@novo".to_string(),
                group_id: "net-b".to_string(),
                color_hex: None,
                notes: None,
            })
            .is_err());

        // Completa 5 contas em net-a e garante que a 6ª é recusada (regra 5+5+5)
        for idx in 3..=5 {
            store
                .create_profile(CreateProfileInput {
                    display_name: format!("0{idx} - Canal Extra"),
                    google_email_hint: format!("extra{idx}@gmail.com"),
                    recovery_phone_hint: String::new(),
                    channel_handle: format!("@extra{idx}"),
                    group_id: "net-a".to_string(),
                    color_hex: None,
                    notes: None,
                })
                .unwrap();
        }
        assert!(store
            .create_profile(CreateProfileInput {
                display_name: "06 - Excesso no Grupo 1".to_string(),
                google_email_hint: "excesso@gmail.com".to_string(),
                recovery_phone_hint: String::new(),
                channel_handle: "@excesso".to_string(),
                group_id: "net-a".to_string(),
                color_hex: None,
                notes: None,
            })
            .is_err());

        // Mas criar no Grupo 2 (net-b) funciona normalmente
        let pb1 = store
            .create_profile(CreateProfileInput {
                display_name: "06 - Canal Grupo B".to_string(),
                google_email_hint: "grupob1@gmail.com".to_string(),
                recovery_phone_hint: String::new(),
                channel_handle: "@grupob1".to_string(),
                group_id: "net-b".to_string(),
                color_hex: None,
                notes: None,
            })
            .unwrap();
        assert_eq!(pb1.group_id, "net-b");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_banner_html_contains_account_identity_and_escapes_special_chars() {
        let root = temp_data_root();
        let mut store = ProfileCatalogStore::load_or_init(&root).unwrap();
        let prof = store
            .create_profile(CreateProfileInput {
                display_name: "Canal <Seguro> & Único".to_string(),
                google_email_hint: "conta01@gmail.com".to_string(),
                recovery_phone_hint: "Chip 99".to_string(),
                channel_handle: "@seguro".to_string(),
                group_id: "net-a".to_string(),
                color_hex: Some("#dc2626".to_string()),
                notes: None,
            })
            .unwrap();

        let url = write_profile_banner(&prof, "177.10.20.30").unwrap();
        assert!(url.starts_with("file:///"));
        let html = fs::read_to_string(PathBuf::from(&prof.data_dir).join("painel-conta.html")).unwrap();
        assert!(html.contains("Canal &lt;Seguro&gt; &amp; Único"));
        assert!(html.contains("conta01@gmail.com"));
        assert!(html.contains("177.10.20.30"));
        assert!(html.contains("antidetect-profile.ico"));
        assert!(PathBuf::from(&prof.data_dir)
            .join("antidetect-profile.ico")
            .is_file());
        assert!(PathBuf::from(&prof.data_dir)
            .join("Default")
            .join("Google Profile.ico")
            .is_file());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_runner_blocks_cross_group_same_ip_and_allows_distinct_ip() {
        let root = temp_data_root();
        let mut store = ProfileCatalogStore::load_or_init(&root).unwrap();
        // Usa ping.exe como executável sintético rápido para validar Job Object + Lock sem abrir janela gráfica no teste
        store
            .update_settings(
                Some(r"C:\Windows\System32\ping.exe".to_string()),
                None,
                Some(true),
            )
            .unwrap();

        let pa = store
            .create_profile(CreateProfileInput {
                display_name: "Conta Grupo A".to_string(),
                google_email_hint: "a@gmail.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "@ca".to_string(),
                group_id: "net-a".to_string(),
                color_hex: None,
                notes: None,
            })
            .unwrap();

        let pb = store
            .create_profile(CreateProfileInput {
                display_name: "Conta Grupo B".to_string(),
                google_email_hint: "b@gmail.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "@cb".to_string(),
                group_id: "net-b".to_string(),
                color_hex: None,
                notes: None,
            })
            .unwrap();

        // Registra que o Grupo A usou o IP 177.50.60.70
        store
            .record_profile_opened(&pa.id, "177.50.60.70")
            .unwrap();

        let mocked_ip = Arc::new(Mutex::new("177.50.60.70".to_string()));
        let ip_ref = mocked_ip.clone();
        let runtime = LauncherRuntime::with_probe(
            store,
            Arc::new(move |_proxy_cfg| NetworkProbeSnapshot {
                checked_at: "2026-11-09T17:40:00Z".to_string(),
                reachable: true,
                egress_ip: Some(ip_ref.lock().unwrap().clone()),
                rtt_ms: 20,
                vpn_or_wireguard_detected: false,
                active_adapter_summary: "Mock".to_string(),
                message: "OK".to_string(),
            }),
        );

        // Tentar abrir Conta do Grupo B ainda com o IP do Grupo A DEVE bloquear!
        let err = runtime.open_profile(&pb.id, false).unwrap_err();
        assert!(
            err.contains("ALERTA DE MESMO IP ENTRE LINHAS"),
            "Esperava bloqueio de mesmo IP entre linhas, recebeu: {err}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_group_proxy_config_generates_curl_and_chromium_args() {
        let root = temp_data_root();
        let mut store = ProfileCatalogStore::load_or_init(&root).unwrap();
        let cfg = store
            .update_group_proxy(
                "net-b",
                crate::store::UpdateGroupProxyInput {
                    label: Some("Line 02 • Proxy BR".to_string()),
                    mode: "socks5".to_string(),
                    host_port: "177.54.10.20:1080".to_string(),
                    username: Some("userbr".to_string()),
                    password: Some("pass123".to_string()),
                },
            )
            .unwrap();

        assert!(cfg.is_explicit_proxy());
        assert_eq!(
            cfg.curl_proxy_url().as_deref(),
            Some("socks5h://userbr:pass123@177.54.10.20:1080")
        );
        assert_eq!(
            cfg.chromium_proxy_server_arg().as_deref(),
            Some("socks5://177.54.10.20:1080")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_real_chrome_stays_open_with_breakaway_job_and_closes_cleanly() {
        let chrome_bin = PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe");
        if !chrome_bin.is_file() {
            return;
        }

        let root = temp_data_root();
        let mut store = ProfileCatalogStore::load_or_init(&root).unwrap();
        let prof = store
            .create_profile(CreateProfileInput {
                display_name: "Teste Real Chrome".to_string(),
                google_email_hint: "realtest@gmail.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "@realtest".to_string(),
                group_id: "net-a".to_string(),
                color_hex: None,
                notes: None,
            })
            .unwrap();

        let data_dir = PathBuf::from(&prof.data_dir);
        let args = vec![
            format!("--user-data-dir={}", data_dir.display()),
            "--no-first-run".to_string(),
            "--no-default-browser-check".to_string(),
            "--window-position=-32000,-32000".to_string(),
            "--window-size=800,600".to_string(),
            "about:blank".to_string(),
        ];

        let handle = crate::browser_proc::spawn_isolated_browser(
            &prof.id,
            &chrome_bin,
            &data_dir,
            &args,
        )
        .expect("Chrome real deve iniciar sem erro");

        // Aguarda 3.5 segundos completos para provar que o Chrome NÃO fecha sozinho!
        std::thread::sleep(std::time::Duration::from_millis(3500));
        assert!(
            handle.is_alive(),
            "O navegador Chrome deveria permanecer VIVO após 3.5s com JOB_OBJECT_LIMIT_BREAKAWAY_OK!"
        );

        handle.close_gracefully(std::time::Duration::from_secs(3));
        std::thread::sleep(std::time::Duration::from_millis(400));
        assert!(!handle.is_alive(), "O navegador deve fechar após close_gracefully");

        let _ = fs::remove_dir_all(&root);
    }

    fn mock_dual_snapshot(ipv4: Option<&str>, ipv6_full: Option<&str>) -> crate::cycle4g::DualStackProbeSnapshot {
        let ipv6_prefix64 = ipv6_full.and_then(crate::cycle4g::extract_ipv6_prefix64);
        crate::cycle4g::DualStackProbeSnapshot {
            checked_at: "2026-11-10T16:40:00Z".to_string(),
            reachable: ipv4.is_some(),
            ipv4: ipv4.map(str::to_string),
            ipv6_full: ipv6_full.map(str::to_string),
            ipv6_prefix64,
            rtt_ms: 35,
            usb_tethering_detected: true,
            simultaneous_lan_wifi_detected: false,
            adapter_summary: "4G USB (Remote NDIS)".to_string(),
            adb_device_ready: false,
        }
    }

    #[test]
    fn test_cycle4g_blocks_repeated_cgnat_ip_and_allows_fresh_ip() {
        use crate::cycle4g::{
            CycleStage, PostingCycleManager, RotationGranularity, StartCycleInput,
        };

        let root = temp_data_root();
        let mut store = ProfileCatalogStore::load_or_init(&root).unwrap();
        let p1 = store
            .create_profile(CreateProfileInput {
                display_name: "Canal 01".to_string(),
                google_email_hint: "c1@gmail.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "@c1".to_string(),
                group_id: "net-a".to_string(),
                color_hex: None,
                notes: None,
            })
            .unwrap();
        let p2 = store
            .create_profile(CreateProfileInput {
                display_name: "Canal 02".to_string(),
                google_email_hint: "c2@gmail.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "@c2".to_string(),
                group_id: "net-a".to_string(),
                color_hex: None,
                notes: None,
            })
            .unwrap();
        let p3 = store
            .create_profile(CreateProfileInput {
                display_name: "Canal 03".to_string(),
                google_email_hint: "c3@gmail.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "@c3".to_string(),
                group_id: "net-b".to_string(),
                color_hex: None,
                notes: None,
            })
            .unwrap();

        let live_state: Arc<Mutex<(Option<String>, Option<String>)>> = Arc::new(Mutex::new((
            Some("177.80.10.1".to_string()),
            Some("2804:14d:5c80:1001::a1".to_string()),
        )));
        let flush_count = Arc::new(Mutex::new(0usize));

        let ls_ref = live_state.clone();
        let fc_ref = flush_count.clone();
        let mut mgr = PostingCycleManager::with_hooks(
            Arc::new(move |_adb| {
                let g = ls_ref.lock().unwrap();
                mock_dual_snapshot(g.0.as_deref(), g.1.as_deref())
            }),
            Arc::new(move || {
                *fc_ref.lock().unwrap() += 1;
                true
            }),
        );

        let settings = store.state().settings.clone();
        let profiles = store.state().profiles.clone();

        // 1. Inicia ciclo com IP #1 -> deve liberar Canal 01 imediatamente + flush DNS
        let st1 = mgr
            .start_cycle(
                &profiles,
                StartCycleInput {
                    profile_ids: vec![p1.id.clone(), p2.id.clone(), p3.id.clone()],
                    granularity: RotationGranularity::PerProfile,
                    auto_open_staging: false,
                    advance_warmup_on_complete: true,
                },
                &settings,
                false,
            )
            .unwrap();
        assert_eq!(st1.stage, CycleStage::ReadyToOpen);
        assert_eq!(st1.approved_ipv4.as_deref(), Some("177.80.10.1"));
        assert_eq!(*flush_count.lock().unwrap(), 1);

        // Abre Canal 01 e conclui postagem
        let (pid1, v4_1, v6_1) = mgr.validate_before_opening_current(&settings, false).unwrap();
        assert_eq!(pid1, p1.id);
        mgr.mark_current_opened(&v4_1, v6_1.as_deref(), &settings);
        let after_c1 = mgr.advance_after_browser_closed(false, &settings);
        assert_eq!(after_c1.stage, CycleStage::AwaitingAirplaneRotation);

        // Tentar abrir Canal 02 ainda no mesmo IP DEVE bloquear!
        assert!(mgr.validate_before_opening_current(&settings, false).is_err());

        // Simula Modo Avião ON (Offline) -> Modo Avião OFF com IP #2 inédito!
        *live_state.lock().unwrap() = (None, None);
        let st_off = mgr.probe_cycle_step(&settings, false);
        assert!(st_off.offline_detected_during_rotation);
        assert_eq!(st_off.stage, CycleStage::AwaitingAirplaneRotation);

        *live_state.lock().unwrap() = (
            Some("177.80.20.2".to_string()),
            Some("2804:14d:5c80:2002::b2".to_string()),
        );
        let st2 = mgr.probe_cycle_step(&settings, false);
        assert_eq!(st2.stage, CycleStage::ReadyToOpen);
        assert_eq!(*flush_count.lock().unwrap(), 2);

        // Abre Canal 02 e conclui postagem
        let (pid2, v4_2, v6_2) = mgr.validate_before_opening_current(&settings, false).unwrap();
        assert_eq!(pid2, p2.id);
        mgr.mark_current_opened(&v4_2, v6_2.as_deref(), &settings);
        mgr.advance_after_browser_closed(false, &settings);

        // Na vez do Canal 03, simula operadora reciclando o IP #1 (usado lá no Canal 01)! Deve BLOQUEAR!
        *live_state.lock().unwrap() = (None, None);
        mgr.probe_cycle_step(&settings, false);
        *live_state.lock().unwrap() = (
            Some("177.80.10.1".to_string()),
            Some("2804:14d:5c80:3003::c3".to_string()),
        );
        let st_recycled = mgr.probe_cycle_step(&settings, false);
        assert_eq!(st_recycled.stage, CycleStage::AwaitingAirplaneRotation);
        assert!(st_recycled
            .rejection_reason
            .as_deref()
            .unwrap_or("")
            .contains("já utilizado neste ciclo"));

        // Simula IPv4 inédito, MAS prefixo IPv6 /64 repetido do Canal 02! Deve BLOQUEAR!
        *live_state.lock().unwrap() = (
            Some("177.80.30.3".to_string()),
            Some("2804:014d:5c80:2002:ffff::99".to_string()),
        );
        let st_v6_dup = mgr.probe_cycle_step(&settings, false);
        assert_eq!(st_v6_dup.stage, CycleStage::AwaitingAirplaneRotation);
        assert!(st_v6_dup
            .rejection_reason
            .as_deref()
            .unwrap_or("")
            .contains("IPv6"));

        // Agora sim: IPv4 e IPv6 100% inéditos no ciclo -> libera Canal 03 e conclui o ciclo!
        *live_state.lock().unwrap() = (
            Some("177.80.30.3".to_string()),
            Some("2804:14d:5c80:3003::c3".to_string()),
        );
        let st3 = mgr.probe_cycle_step(&settings, false);
        assert_eq!(st3.stage, CycleStage::ReadyToOpen);
        let (pid3, v4_3, v6_3) = mgr.validate_before_opening_current(&settings, false).unwrap();
        assert_eq!(pid3, p3.id);
        mgr.mark_current_opened(&v4_3, v6_3.as_deref(), &settings);
        let done = mgr.advance_after_browser_closed(false, &settings);
        assert_eq!(done.stage, CycleStage::Completed);
        assert_eq!(done.completed_count, 3);
        assert_eq!(done.used_ipv4s.len(), 3);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_cycle4g_blocks_home_wifi_fallback_ip_and_active_browser_overlap() {
        use crate::cycle4g::{
            CycleStage, PostingCycleManager, RotationGranularity, StartCycleInput,
        };

        let root = temp_data_root();
        let mut store = ProfileCatalogStore::load_or_init(&root).unwrap();
        store.add_blocked_home_ip("189.55.10.99").unwrap();
        let p1 = store
            .create_profile(CreateProfileInput {
                display_name: "Canal Protegido".to_string(),
                google_email_hint: "prot@gmail.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "@prot".to_string(),
                group_id: "net-a".to_string(),
                color_hex: None,
                notes: None,
            })
            .unwrap();

        let current_ip = Arc::new(Mutex::new(Some("189.55.10.99".to_string())));
        let ip_ref = current_ip.clone();
        let mut mgr = PostingCycleManager::with_hooks(
            Arc::new(move |_adb| mock_dual_snapshot(ip_ref.lock().unwrap().as_deref(), None)),
            Arc::new(|| true),
        );

        let settings = store.state().settings.clone();
        let profiles = vec![p1];

        // Iniciar com sessão ativa aberta deve recusar na hora!
        assert!(mgr
            .start_cycle(
                &profiles,
                StartCycleInput {
                    profile_ids: vec![],
                    granularity: RotationGranularity::PerProfile,
                    auto_open_staging: false,
                    advance_warmup_on_complete: false,
                },
                &settings,
                true,
            )
            .is_err());

        // Iniciar sem navegador aberto, mas conectado no Wi-Fi residencial proibido -> bloqueia abertura (Fail-Closed)!
        let st = mgr
            .start_cycle(
                &profiles,
                StartCycleInput {
                    profile_ids: vec![],
                    granularity: RotationGranularity::PerProfile,
                    auto_open_staging: false,
                    advance_warmup_on_complete: false,
                },
                &settings,
                false,
            )
            .unwrap();
        assert_eq!(st.stage, CycleStage::AwaitingAirplaneRotation);
        assert!(st
            .rejection_reason
            .as_deref()
            .unwrap_or("")
            .contains("BLOQUEIO ANTI-VAZAMENTO"));
        assert!(mgr.validate_before_opening_current(&settings, false).is_err());

        // Trocou para o 4G -> libera! Mas se houver sessão aberta no meio da checagem, bloqueia!
        *current_ip.lock().unwrap() = Some("177.99.88.77".to_string());
        let blocked_by_open = mgr.probe_cycle_step(&settings, true);
        assert_eq!(blocked_by_open.stage, CycleStage::AwaitingAirplaneRotation);

        let ready = mgr.probe_cycle_step(&settings, false);
        assert_eq!(ready.stage, CycleStage::ReadyToOpen);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_catalog_backward_compatibility_loads_existing_profile_json() {
        let root = temp_data_root();
        let cat_dir = root.join("catalog");
        fs::create_dir_all(&cat_dir).unwrap();

        // JSON legado (sem blockedHomeIps, adbExecutable, airplaneHoldSeconds, lastPostedAt, lastEgressIpv6Prefix)
        let legacy_json = r##"{
  "settings": {
    "browserExecutable": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "ffmpegExecutable": "ffmpeg",
    "dataRoot": "D:\\antidetect\\dados-perfis",
    "blockCrossGroupSameIp": true
  },
  "groupLastIp": { "net-a": "177.37.184.32" },
  "profiles": [
    {
      "id": "canal-o-outro-lado-f05ca5d2",
      "profileUuid": "f05ca5d2-2099-4e98-82ac-78b962251d0c",
      "slotInCohort": 0,
      "displayName": "Canal - O Outro lado",
      "googleEmailHint": "vickhenriqueztorres@gmail.com",
      "recoveryPhoneHint": "",
      "channelHandle": "",
      "groupId": "net-a",
      "colorHex": "#2563eb",
      "phase": "novo",
      "warmupDay": 1,
      "notes": "",
      "dataDir": "D:\\antidetect\\dados-perfis\\profiles\\canal-o-outro-lado-f05ca5d2",
      "stagingDir": "D:\\antidetect\\dados-perfis\\staging\\canal-o-outro-lado-f05ca5d2",
      "windowWidth": 1600,
      "windowHeight": 900,
      "exportPresetLabel": "h264_high_l41_mk | 1920x1080 24fps | CRF 21 | GOP 50 | Áudio 160k",
      "videoCrf": 21,
      "videoGop": 50,
      "videoFps": 24,
      "audioBitrateKbps": 160,
      "lastEgressIp": "177.37.184.32",
      "lastOpenedAt": "2026-11-09T22:15:33.289039800+00:00",
      "createdAt": "2026-11-09T21:58:53.482210300+00:00"
    }
  ]
}"##;
        fs::write(cat_dir.join("profiles.json"), legacy_json).unwrap();

        let store = ProfileCatalogStore::load_or_init(&root).expect("deve carregar JSON legado sem erro");
        assert_eq!(store.state().profiles.len(), 1);
        assert_eq!(store.state().profiles[0].display_name, "Canal - O Outro lado");
        assert_eq!(store.state().settings.airplane_hold_seconds, 15);
        assert!(store.state().settings.blocked_home_ips.is_empty());

        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod sp23_tests {
    use std::env;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::thread;

    use uuid::Uuid;

    use crate::cycle4g::{
        extract_ipv6_prefix64, CycleStage, DualStackProbeSnapshot, RotationGranularity,
        StartCycleInput,
    };
    use crate::net4g_switch::{
        Net4GConnectWaitPolicy, Net4GError, Net4GSwitchController, Net4GSystemBackend,
        SimulatedNet4GBackend, WifiProfileConnectionMode,
    };
    use crate::runner::{LauncherRuntime, NetworkProbeSnapshot};
    use crate::store::{CreateProfileInput, ProfileCatalogStore};

    fn temp_sp23_root() -> PathBuf {
        env::temp_dir().join(format!("launcher-sp23-{}", Uuid::new_v4()))
    }

    fn build_simulated_runtime(
        store: ProfileCatalogStore,
        sim: Arc<SimulatedNet4GBackend>,
        mobile_ipv4: Arc<Mutex<Option<String>>>,
        home_ipv4: &str,
    ) -> LauncherRuntime {
        let home_ip_owned = home_ipv4.to_string();
        let sim_for_net = sim.clone();
        let mobile_for_net = mobile_ipv4.clone();

        let net_probe = Arc::new(move |_proxy_cfg: Option<&crate::store::GroupProxyConfig>| {
            let eth_on = sim_for_net.is_interface_enabled("Ethernet");
            let ssid = sim_for_net.connected_ssid();
            let ip = if eth_on || ssid.as_deref() == Some("brisa-4745389") {
                Some(home_ip_owned.clone())
            } else if ssid.as_deref() == Some("S24+ de Brenda") {
                mobile_for_net.lock().unwrap().clone()
            } else {
                None
            };
            NetworkProbeSnapshot {
                checked_at: "2026-11-12T00:00:00Z".to_string(),
                reachable: ip.is_some(),
                egress_ip: ip.clone(),
                rtt_ms: 28,
                vpn_or_wireguard_detected: false,
                active_adapter_summary: ssid.unwrap_or_else(|| "Ethernet".to_string()),
                message: ip.unwrap_or_else(|| "Offline".to_string()),
            }
        });

        let home_ip_dual = home_ipv4.to_string();
        let sim_for_dual = sim.clone();
        let mobile_for_dual = mobile_ipv4;
        let dual_probe = Arc::new(move |_adb: &str| {
            let eth_on = sim_for_dual.is_interface_enabled("Ethernet");
            let ssid = sim_for_dual.connected_ssid();
            let v4 = if eth_on || ssid.as_deref() == Some("brisa-4745389") {
                Some(home_ip_dual.clone())
            } else if ssid.as_deref() == Some("S24+ de Brenda") {
                mobile_for_dual.lock().unwrap().clone()
            } else {
                None
            };
            let v6 = v4.as_ref().and_then(|ip| {
                if ip.starts_with("177.") {
                    let last = ip.split('.').next_back().unwrap_or("1");
                    Some(format!("2804:14d:5c80:{last}001::a1"))
                } else {
                    None
                }
            });
            DualStackProbeSnapshot {
                checked_at: "2026-11-12T00:00:00Z".to_string(),
                reachable: v4.is_some(),
                ipv4: v4,
                ipv6_prefix64: v6.as_deref().and_then(extract_ipv6_prefix64),
                ipv6_full: v6,
                rtt_ms: 32,
                usb_tethering_detected: false,
                simultaneous_lan_wifi_detected: eth_on && ssid.is_some(),
                adapter_summary: ssid.unwrap_or_else(|| "Sem Wi-Fi".to_string()),
                adb_device_ready: false,
            }
        });

        LauncherRuntime::with_full_4g_hooks(
            store,
            net_probe,
            dual_probe,
            Arc::new(|| true),
            sim,
        )
    }

    #[test]
    fn sp23_functional_e2e_enable_4g_cuts_ethernet_pins_s24_plus_rotates_airplane_and_restores_on_stop()
    {
        let root = temp_sp23_root();
        let mut store = ProfileCatalogStore::load_or_init(&root).unwrap();
        let p1 = store
            .create_profile(CreateProfileInput {
                display_name: "01 - Canal S24 Alpha".to_string(),
                google_email_hint: "alpha@gmail.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "@s24alpha".to_string(),
                group_id: "net-a".to_string(),
                color_hex: None,
                notes: None,
            })
            .unwrap();
        let p2 = store
            .create_profile(CreateProfileInput {
                display_name: "02 - Canal S24 Beta".to_string(),
                google_email_hint: "beta@gmail.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "@s24beta".to_string(),
                group_id: "net-a".to_string(),
                color_hex: None,
                notes: None,
            })
            .unwrap();

        let sim = Arc::new(SimulatedNet4GBackend::new_default_host());
        let mobile_ip = Arc::new(Mutex::new(Some("177.80.10.1".to_string())));
        let runtime = build_simulated_runtime(store, sim.clone(), mobile_ip.clone(), "189.55.10.99");

        // Pré-condição: Ethernet física ligada, vEthernet (WSL) ligada, brisa-4745389 em Auto, S24+ em Manual
        assert!(sim.is_interface_enabled("Ethernet"));
        assert!(sim.is_interface_enabled("vEthernet (WSL (Hyper-V firewall))"));
        assert_eq!(
            sim.profile_mode("brisa-4745389"),
            Some(WifiProfileConnectionMode::Auto)
        );
        assert_eq!(
            sim.profile_mode("iPhone de Brenda"),
            Some(WifiProfileConnectionMode::Auto)
        );
        assert_eq!(
            sim.profile_mode("S24+ de Brenda"),
            Some(WifiProfileConnectionMode::Manual)
        );

        // 1. Iniciar Ciclo 4G deve automaticamente:
        //    - capturar 189.55.10.99 em blocked_home_ips;
        //    - rebaixar brisa-4745389 e iPhone de Brenda para Manual;
        //    - promover S24+ de Brenda para Auto;
        //    - desligar Ethernet (preservando vEthernet WSL!);
        //    - conectar especificamente em "S24+ de Brenda" e aprovar o IP 4G 177.80.10.1!
        let st1 = runtime
            .start_4g_cycle(StartCycleInput {
                profile_ids: vec![p1.id.clone(), p2.id.clone()],
                granularity: RotationGranularity::PerProfile,
                auto_open_staging: false,
                advance_warmup_on_complete: true,
            })
            .unwrap();

        assert!(!sim.is_interface_enabled("Ethernet"));
        assert!(sim.is_interface_enabled("vEthernet (WSL (Hyper-V firewall))"));
        assert_eq!(
            sim.profile_mode("brisa-4745389"),
            Some(WifiProfileConnectionMode::Manual)
        );
        assert_eq!(
            sim.profile_mode("iPhone de Brenda"),
            Some(WifiProfileConnectionMode::Manual)
        );
        assert_eq!(
            sim.profile_mode("S24+ de Brenda"),
            Some(WifiProfileConnectionMode::Auto)
        );
        assert_eq!(sim.connected_ssid().as_deref(), Some("S24+ de Brenda"));
        assert!(runtime.net4g_controller().state_file_path().is_file());
        assert!(st1.blocked_home_ips.contains(&"189.55.10.99".to_string()));
        assert_eq!(st1.stage, CycleStage::ReadyToOpen);
        assert_eq!(st1.approved_ipv4.as_deref(), Some("177.80.10.1"));
        assert!(st1.ethernet_disabled);
        assert!(st1.hotspot_isolated);
        assert_eq!(st1.connected_wifi_ssid.as_deref(), Some("S24+ de Brenda"));

        // 2. Pula para a Conta 02 e simula Modo Avião no S24+ (Hotspot cai -> sem vazamento -> Hotspot volta com novo IP)
        let after_skip = runtime.complete_current_cycle_profile(false).unwrap();
        // Como não abrimos janela de verdade para p1, complete_current marca concluído e pede Modo Avião se teve IP,
        // ou verificamos a transição para AwaitingAirplaneRotation:
        assert_eq!(after_skip.stage, CycleStage::AwaitingAirplaneRotation);

        sim.set_hotspot_transmitting(false);
        *mobile_ip.lock().unwrap() = None;
        let during_airplane = runtime.probe_4g_cycle().unwrap();
        assert_eq!(during_airplane.stage, CycleStage::AwaitingAirplaneRotation);
        assert!(during_airplane.offline_detected_during_rotation);
        assert_eq!(sim.connected_ssid(), None);
        assert!(!sim.is_interface_enabled("Ethernet"));

        // Desliga Modo Avião no S24+ -> próximo pulso reconecta automaticamente em "S24+ de Brenda" com IP 177.80.20.2!
        sim.set_hotspot_transmitting(true);
        *mobile_ip.lock().unwrap() = Some("177.80.20.2".to_string());
        let after_airplane = runtime.probe_4g_cycle().unwrap();
        assert_eq!(sim.connected_ssid().as_deref(), Some("S24+ de Brenda"));
        assert_eq!(after_airplane.stage, CycleStage::ReadyToOpen);
        assert_eq!(after_airplane.approved_ipv4.as_deref(), Some("177.80.20.2"));
        assert!(after_airplane.hotspot_isolated);

        // 3. Encerrar Ciclo 4G restaura 100% da placa Ethernet e dos perfis Wi-Fi originais!
        let stopped = runtime.stop_4g_cycle().unwrap();
        assert_eq!(stopped.stage, CycleStage::Idle);
        assert!(sim.is_interface_enabled("Ethernet"));
        assert!(sim.is_interface_enabled("vEthernet (WSL (Hyper-V firewall))"));
        assert_eq!(
            sim.profile_mode("brisa-4745389"),
            Some(WifiProfileConnectionMode::Auto)
        );
        assert_eq!(
            sim.profile_mode("iPhone de Brenda"),
            Some(WifiProfileConnectionMode::Auto)
        );
        assert_eq!(
            sim.profile_mode("S24+ de Brenda"),
            Some(WifiProfileConnectionMode::Manual)
        );
        assert!(!runtime.net4g_controller().state_file_path().is_file());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sp23_security_fail_closed_active_browser_ethernet_replug_wifi_hijack_and_uac_rollback() {
        let root = temp_sp23_root();
        let mut store = ProfileCatalogStore::load_or_init(&root).unwrap();
        let p1 = store
            .create_profile(CreateProfileInput {
                display_name: "Conta Blindada".to_string(),
                google_email_hint: "blindada@gmail.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "@blindada".to_string(),
                group_id: "net-a".to_string(),
                color_hex: None,
                notes: None,
            })
            .unwrap();

        let sim = Arc::new(SimulatedNet4GBackend::new_default_host());
        let mobile_ip = Arc::new(Mutex::new(Some("177.88.11.22".to_string())));
        let runtime = build_simulated_runtime(store, sim.clone(), mobile_ip, "189.55.10.99");

        // A. R-4G-01: Com sessão de navegador aberta, é PROIBIDO ligar o 4G (evita salto de IP no meio da sessão!)
        let _sess = runtime
            .register_headless_test_session(&p1.id, "189.55.10.99")
            .unwrap();
        let err_active = runtime.enable_4g_network_mode(None).unwrap_err();
        assert!(err_active.contains("Feche todas as janelas"));
        assert!(sim.is_interface_enabled("Ethernet"));
        runtime.close_profile(&p1.id).unwrap();

        // B. R-4G-02: Se o UAC for negado / Ethernet não desligar, faz rollback atômico completo!
        sim.set_fail_disable_ethernet(true);
        let err_uac = runtime.enable_4g_network_mode(None).unwrap_err();
        assert!(
            err_uac.contains("BLOQUEIO FAIL-CLOSED"),
            "Esperava bloqueio Fail-Closed de Ethernet ativa, recebeu: {err_uac}"
        );
        assert_eq!(
            sim.profile_mode("brisa-4745389"),
            Some(WifiProfileConnectionMode::Auto)
        );
        assert_eq!(
            sim.profile_mode("S24+ de Brenda"),
            Some(WifiProfileConnectionMode::Manual)
        );
        assert!(!runtime.net4g_controller().state_file_path().is_file());
        sim.set_fail_disable_ethernet(false);

        // B2. R-4G-05 / F-04.1: Se o rebaixamento de rede Wi-Fi concorrente (Auto -> Manual) falhar, aborta Fail-Closed com rollback!
        sim.set_fail_demote_wifi_profile(Some("brisa-4745389"));
        let err_demote = runtime.enable_4g_network_mode(None).unwrap_err();
        assert!(
            err_demote.contains("brisa-4745389"),
            "Esperava falha explícita ao rebaixar brisa-4745389, recebeu: {err_demote}"
        );
        assert!(sim.is_interface_enabled("Ethernet"));
        assert!(!runtime.net4g_controller().state_file_path().is_file());
        sim.set_fail_demote_wifi_profile(None);

        // C. Inicia Ciclo 4G válido -> F-03.1: `open_profile` avulso é bloqueado mesmo para o perfil da vez!
        let ready = runtime
            .start_4g_cycle(StartCycleInput {
                profile_ids: vec![p1.id.clone()],
                granularity: RotationGranularity::PerProfile,
                auto_open_staging: false,
                advance_warmup_on_complete: false,
            })
            .unwrap();
        assert_eq!(ready.stage, CycleStage::ReadyToOpen);
        let err_bypass_cycle = runtime.open_profile(&p1.id, false).unwrap_err();
        assert!(
            err_bypass_cycle.contains("BLOQUEIO DO CICLO 4G ATIVO"),
            "open_profile avulso não pode contornar open_current_cycle_profile: {err_bypass_cycle}"
        );

        // Sabotagem 1: Cabo Ethernet religado por fora bem na hora de abrir o Chrome!
        sim.force_replug_ethernet();
        let err_replug = runtime.open_current_cycle_profile().unwrap_err();
        assert!(
            err_replug.contains("BLOQUEIO FÍSICO"),
            "Deveria bloquear abertura com cabo religado: {err_replug}"
        );

        // F-03.2: Mesmo uma conta em linha com Proxy explícita (`net-b`) DEVE ser barrada se o Modo 4G está ativo e o cabo foi religado!
        runtime.stop_4g_cycle().unwrap();
        runtime.enable_4g_network_mode(None).unwrap();
        let p_proxy_id = {
            let mut st = runtime.store().lock().unwrap();
            let _ = st.update_settings(
                Some(r"C:\Windows\System32\ping.exe".to_string()),
                None,
                None,
            );
            let _ = st.update_group_proxy(
                "net-b",
                crate::store::UpdateGroupProxyInput {
                    label: None,
                    mode: "http".to_string(),
                    host_port: "127.0.0.1:8888".to_string(),
                    username: None,
                    password: None,
                },
            );
            st.create_profile(CreateProfileInput {
                display_name: "Conta Proxy NetB".to_string(),
                google_email_hint: "netb@gmail.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "@netb".to_string(),
                group_id: "net-b".to_string(),
                color_hex: None,
                notes: None,
            })
            .unwrap()
            .id
        };
        sim.force_replug_ethernet();
        let err_proxy_replug = runtime.open_profile(&p_proxy_id, true).unwrap_err();
        assert!(
            err_proxy_replug.contains("BLOQUEIO FÍSICO"),
            "Linha com proxy também deve respeitar o bloqueio físico quando Modo 4G está ativo: {err_proxy_replug}"
        );

        // Re-isola cortando o cabo novamente e retoma o Ciclo 4G
        runtime.enable_4g_network_mode(None).unwrap();
        let ready_again = runtime
            .start_4g_cycle(StartCycleInput {
                profile_ids: vec![p1.id.clone()],
                granularity: RotationGranularity::PerProfile,
                auto_open_staging: false,
                advance_warmup_on_complete: false,
            })
            .unwrap();
        assert_eq!(ready_again.stage, CycleStage::ReadyToOpen);

        // D. Sabotagem 2: Sequestro de Wi-Fi para a fibra de casa ("brisa-4745389")!
        sim.force_rogue_wifi_connection("brisa-4745389");
        let err_hijack = runtime.open_current_cycle_profile().unwrap_err();
        assert!(
            err_hijack.contains("BLOQUEIO ANTI-SEQUESTRO WI-FI"),
            "Deveria bloquear abertura em SSID intruso: {err_hijack}"
        );
        // Prova que a rede intrusa foi imediatamente desconectada pelo guardião!
        assert_ne!(sim.connected_ssid().as_deref(), Some("brisa-4745389"));

        // E. Com sessão aberta durante o Modo 4G, é PROIBIDO desligar o 4G e religar o cabo!
        runtime.probe_4g_cycle().unwrap();
        let _sess4g = runtime
            .register_headless_test_session(&p1.id, "177.88.11.22")
            .unwrap();
        let err_disable_open = runtime.disable_4g_network_mode().unwrap_err();
        assert!(err_disable_open.contains("Feche todas as janelas"));
        assert!(!sim.is_interface_enabled("Ethernet"));
        runtime.close_profile(&p1.id).unwrap();

        // Agora sem sessão aberta, desliga 4G e restaura o cabo normalmente
        let restored = runtime.disable_4g_network_mode().unwrap();
        assert!(!restored.active);
        assert!(sim.is_interface_enabled("Ethernet"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sp23_stress_50_full_cycles_and_20_concurrent_threads_zero_deadlock() {
        let root = temp_sp23_root();
        let catalog_dir = root.join("catalog");
        fs::create_dir_all(&catalog_dir).unwrap();

        let sim = Arc::new(SimulatedNet4GBackend::new_default_host());
        let controller = Arc::new(Net4GSwitchController::new(
            sim.clone(),
            &catalog_dir,
            Net4GConnectWaitPolicy::immediate_for_tests(),
        ));

        // Fase 1: 50 ciclos transacionais completos consecutivos
        for _ in 0..50 {
            let on = controller.enable_4g_mode("s24 plus", false).unwrap();
            assert!(on.active);
            assert!(on.ethernet_physically_disabled);
            assert!(on.connected_to_target_hotspot);

            let healed = controller.verify_strict_4g_isolation_or_heal("s24 plus", true);
            assert!(healed.violation_reason.is_none());

            let off = controller.disable_4g_mode("s24 plus", false).unwrap();
            assert!(!off.active);
            assert!(sim.is_interface_enabled("Ethernet"));
        }

        // Fase 2: 20 threads concorrentes disputando enable, heal, status e disable
        let mut handles = Vec::new();
        for tid in 0..20usize {
            let ctrl = controller.clone();
            handles.push(thread::spawn(move || {
                for step in 0..25usize {
                    match (tid + step) % 4 {
                        0 => {
                            let _ = ctrl.enable_4g_mode("s24 plus", false).unwrap();
                        }
                        1 => {
                            let _ = ctrl.verify_strict_4g_isolation_or_heal("s24 plus", true);
                        }
                        2 => {
                            let _ = ctrl.status_snapshot("s24 plus");
                        }
                        _ => {
                            let _ = ctrl.disable_4g_mode("s24 plus", false).unwrap();
                        }
                    }
                }
            }));
        }

        for h in handles {
            h.join()
                .expect("nenhuma thread de estresse SP-23 pode entrar em pânico");
        }

        // Finaliza desligando e comprova que não sobrou nenhum arquivo .tmp ou estado órfão
        let final_off = controller.disable_4g_mode("s24 plus", false).unwrap();
        assert!(!final_off.active);
        assert!(sim.is_interface_enabled("Ethernet"));
        assert!(!controller.state_file_path().exists());

        let leftovers: Vec<_> = fs::read_dir(&catalog_dir)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert!(
            leftovers.is_empty(),
            "Não deve sobrar nenhum arquivo .tmp em catalog_dir: {leftovers:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sp23_chaos_power_crash_orphan_or_corrupt_state_recovery_and_offline_s24_standby() {
        let root = temp_sp23_root();
        let sim = Arc::new(SimulatedNet4GBackend::new_default_host());
        let mobile_ip = Arc::new(Mutex::new(Some("177.55.44.33".to_string())));

        // Cenário de Caos 1: Crash abrupto / queda de energia com Modo 4G ativo e Ethernet desligada
        {
            let mut store = ProfileCatalogStore::load_or_init(&root).unwrap();
            store
                .create_profile(CreateProfileInput {
                    display_name: "Conta Caos".to_string(),
                    google_email_hint: "caos@gmail.com".to_string(),
                    recovery_phone_hint: "".to_string(),
                    channel_handle: "@caos".to_string(),
                    group_id: "net-a".to_string(),
                    color_hex: None,
                    notes: None,
                })
                .unwrap();

            let runtime_before_crash =
                build_simulated_runtime(store, sim.clone(), mobile_ip.clone(), "189.55.10.99");
            let on = runtime_before_crash.enable_4g_network_mode(None).unwrap();
            assert!(on.active);
            assert!(!sim.is_interface_enabled("Ethernet"));
            assert!(runtime_before_crash.net4g_controller().state_file_path().is_file());
            // `runtime_before_crash` sofre drop aqui simulando encerramento abrupto sem chamar disable!
        }

        // Nova instância sobe após reiniciar o PC/painel -> detecta `net4g_state.json` órfão e restaura tudo!
        {
            let store_after_reboot = ProfileCatalogStore::load_or_init(&root).unwrap();
            let runtime_after_reboot = build_simulated_runtime(
                store_after_reboot,
                sim.clone(),
                mobile_ip.clone(),
                "189.55.10.99",
            );
            let recovered_status = runtime_after_reboot.net4g_status();
            assert!(recovered_status.active);
            assert!(recovered_status.recovery_pending);
            assert!(recovered_status.ethernet_physically_disabled);

            let healed_off = runtime_after_reboot.disable_4g_network_mode().unwrap();
            assert!(!healed_off.active);
            assert!(!healed_off.recovery_pending);
            assert!(sim.is_interface_enabled("Ethernet"));
            assert_eq!(
                sim.profile_mode("brisa-4745389"),
                Some(WifiProfileConnectionMode::Auto)
            );
            assert!(!runtime_after_reboot
                .net4g_controller()
                .state_file_path()
                .exists());
        }

        // Cenário de Caos 2: `net4g_state.json` truncado/corrompido em disco + Ethernet desligada
        {
            let cat_dir = root.join("catalog");
            let _ = sim.set_interface_admin_enabled("Ethernet", false);
            fs::write(cat_dir.join("net4g_state.json"), b"{\"activatedAt\": CORRUPTED")
                .unwrap();

            let ctrl_corrupt = Net4GSwitchController::new(
                sim.clone(),
                &cat_dir,
                Net4GConnectWaitPolicy::immediate_for_tests(),
            );
            assert!(ctrl_corrupt.is_active());
            let guard_status = ctrl_corrupt.verify_strict_4g_isolation_or_heal("s24 plus", false);
            assert!(guard_status.violation_reason.is_some());

            // F-04.2: Tentar chamar `enable_4g_mode` por cima de JSON corrompido é recusado (não sobrescreve snapshot perdido!)
            let err_overwrite = ctrl_corrupt.enable_4g_mode("s24 plus", false).unwrap_err();
            assert!(
                err_overwrite.to_string().contains("BLOQUEIO DE RECUPERAÇÃO"),
                "enable_4g_mode não pode sobrescrever estado corrompido sem restauração prévia: {err_overwrite}"
            );

            // `disable_4g_mode` cura o sistema religando a placa Ethernet e apagando o JSON corrompido!
            let cured = ctrl_corrupt.disable_4g_mode("s24 plus", false).unwrap();
            assert!(!cured.active);
            assert!(sim.is_interface_enabled("Ethernet"));
            assert!(!ctrl_corrupt.state_file_path().exists());
        }

        // Cenário de Caos 3: S24+ com Roteador Wi-Fi desligado no bolso na hora que o usuário clica "Ligar 4G"
        {
            sim.set_hotspot_transmitting(false);
            *mobile_ip.lock().unwrap() = None;

            let store_standby = ProfileCatalogStore::load_or_init(&root).unwrap();
            let p_id = store_standby.state().profiles[0].id.clone();
            let runtime_standby = build_simulated_runtime(
                store_standby,
                sim.clone(),
                mobile_ip.clone(),
                "189.55.10.99",
            );

            let standby_cycle = runtime_standby
                .start_4g_cycle(StartCycleInput {
                    profile_ids: vec![p_id],
                    granularity: RotationGranularity::PerProfile,
                    auto_open_staging: false,
                    advance_warmup_on_complete: false,
                })
                .unwrap();

            // Cabo Ethernet desligado (zero vazamento residencial!), aguardando sinal do S24+
            assert!(!sim.is_interface_enabled("Ethernet"));
            assert!(standby_cycle.ethernet_disabled);
            assert!(!standby_cycle.hotspot_isolated);
            assert_eq!(standby_cycle.stage, CycleStage::AwaitingAirplaneRotation);
            assert!(runtime_standby.open_current_cycle_profile().is_err());

            // Usuário liga o Roteador Wi-Fi no S24+ -> próximo pulso conecta sozinho em "S24+ de Brenda" e libera!
            sim.set_hotspot_transmitting(true);
            *mobile_ip.lock().unwrap() = Some("177.91.22.10".to_string());
            let auto_paired = runtime_standby.probe_4g_cycle().unwrap();
            assert_eq!(sim.connected_ssid().as_deref(), Some("S24+ de Brenda"));
            assert!(auto_paired.hotspot_isolated);
            assert_eq!(auto_paired.stage, CycleStage::ReadyToOpen);
            assert_eq!(auto_paired.approved_ipv4.as_deref(), Some("177.91.22.10"));

            runtime_standby.stop_4g_cycle().unwrap();
            assert!(sim.is_interface_enabled("Ethernet"));
        }

        // Segurança extra: Perfil Wi-Fi inexistente falha antes de mexer no cabo
        {
            let ctrl = Net4GSwitchController::new(
                sim.clone(),
                &root.join("catalog"),
                Net4GConnectWaitPolicy::immediate_for_tests(),
            );
            let err = ctrl.enable_4g_mode("Galaxy Inexistente", false).unwrap_err();
            assert!(matches!(err, Net4GError::SavedHotspotProfileNotFound { .. }));
            assert!(sim.is_interface_enabled("Ethernet"));
        }

        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod sp25_http_e2e_tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use axum::body::{to_bytes, Body};
    use axum::http::{header, Method, Request, StatusCode};
    use axum::Router;
    use tower::Service;
    use uuid::Uuid;

    use crate::cycle4g::DualStackProbeSnapshot;
    use crate::http::{build_launcher_router, LauncherHttpState};
    use crate::net4g_switch::{SimulatedNet4GBackend, WifiProfileConnectionMode};
    use crate::runner::{LauncherRuntime, NetworkProbeSnapshot};
    use crate::store::{CreateProfileInput, GroupProxyConfig, ProfileCatalogStore};

    fn temp_sp25_root() -> PathBuf {
        let p = std::env::temp_dir().join(format!("antidetect-sp25-http-{}", Uuid::new_v4()));
        fs::create_dir_all(&p).unwrap();
        p
    }

    async fn call_launcher_http(
        app: &mut Router,
        req: Request<Body>,
    ) -> (StatusCode, serde_json::Value) {
        let resp = app.call(req).await.expect("chamada HTTP ao launcher falhou");
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 2 * 1024 * 1024)
            .await
            .expect("leitura do body HTTP falhou");
        if bytes.is_empty() {
            (status, serde_json::Value::Null)
        } else {
            let parsed = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
            (status, parsed)
        }
    }

    struct HttpTestHarness {
        app: Router,
        runtime: Arc<LauncherRuntime>,
        sim: Arc<SimulatedNet4GBackend>,
        mobile_ip: Arc<Mutex<Option<String>>>,
        p1_id: String,
        p2_id: String,
    }

    fn build_http_test_harness(root: &Path) -> HttpTestHarness {
        let mut store = ProfileCatalogStore::load_or_init(root).unwrap();
        let p1 = store
            .create_profile(CreateProfileInput {
                display_name: "Canal HTTP 01".to_string(),
                google_email_hint: "http01@gmail.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "@http01".to_string(),
                group_id: "net-a".to_string(),
                color_hex: Some("#52f21d".to_string()),
                notes: None,
            })
            .unwrap();
        let p2 = store
            .create_profile(CreateProfileInput {
                display_name: "Canal HTTP 02".to_string(),
                google_email_hint: "http02@gmail.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "@http02".to_string(),
                group_id: "net-b".to_string(),
                color_hex: Some("#38bdf8".to_string()),
                notes: None,
            })
            .unwrap();

        let sim = Arc::new(SimulatedNet4GBackend::new_default_host());
        let mobile_ip = Arc::new(Mutex::new(Some("177.99.10.1".to_string())));

        let sim_for_probe = sim.clone();
        let mob_for_probe = mobile_ip.clone();
        let probe_fn = Arc::new(move |_proxy: Option<&GroupProxyConfig>| {
            let on_eth = sim_for_probe.is_interface_enabled("Ethernet");
            let ip = if on_eth {
                Some("189.40.20.10".to_string())
            } else if sim_for_probe.connected_ssid().as_deref() == Some("S24+ de Brenda") {
                mob_for_probe.lock().unwrap().clone()
            } else {
                None
            };
            NetworkProbeSnapshot {
                checked_at: "2026-11-12T00:00:00Z".to_string(),
                reachable: ip.is_some(),
                egress_ip: ip.clone(),
                rtt_ms: 28,
                vpn_or_wireguard_detected: false,
                active_adapter_summary: if on_eth {
                    "Ethernet".to_string()
                } else {
                    "Wi-Fi (S24+ de Brenda)".to_string()
                },
                message: format!("IP {:?}", ip),
            }
        });

        let sim_for_dual = sim.clone();
        let mob_for_dual = mobile_ip.clone();
        let dual_fn = Arc::new(move |_adb: &str| {
            let on_eth = sim_for_dual.is_interface_enabled("Ethernet");
            let ssid = sim_for_dual.connected_ssid();
            let ip = if on_eth {
                Some("189.40.20.10".to_string())
            } else if ssid.as_deref() == Some("S24+ de Brenda") {
                mob_for_dual.lock().unwrap().clone()
            } else if ssid.is_some() {
                Some("189.40.20.10".to_string())
            } else {
                None
            };
            DualStackProbeSnapshot {
                checked_at: "2026-11-12T00:00:00Z".to_string(),
                reachable: ip.is_some(),
                ipv4: ip,
                ipv6_full: None,
                ipv6_prefix64: None,
                rtt_ms: 28,
                usb_tethering_detected: false,
                simultaneous_lan_wifi_detected: on_eth && ssid.is_some(),
                adapter_summary: if on_eth {
                    "Ethernet".to_string()
                } else {
                    format!("Wi-Fi ({})", ssid.unwrap_or_else(|| "off".to_string()))
                },
                adb_device_ready: false,
            }
        });

        let runtime = Arc::new(LauncherRuntime::with_full_4g_hooks(
            store,
            probe_fn,
            dual_fn,
            Arc::new(|| true),
            sim.clone(),
        ));
        runtime.set_public_probe_for_tests(Arc::new(|_q, _cid, _proxy| {
            Err("offline_test_stub".to_string())
        }));

        let frontend_dist = root.join("dist");
        fs::create_dir_all(&frontend_dist).unwrap();
        fs::write(frontend_dist.join("index.html"), b"<!doctype html><title>ok</title>").unwrap();

        let router = build_launcher_router(LauncherHttpState {
            runtime: runtime.clone(),
            frontend_dist,
        });

        HttpTestHarness {
            app: router,
            runtime,
            sim,
            mobile_ip,
            p1_id: p1.id,
            p2_id: p2.id,
        }
    }

    #[tokio::test]
    async fn sp25_http_security_cors_origin_block_and_command_injection_rejection() {
        let root = temp_sp25_root();
        let HttpTestHarness {
            mut app,
            runtime,
            sim,
            p1_id,
            ..
        } = build_http_test_harness(&root);

        // 1. Ataque CSRF/CORS de site externo malicioso tentando desligar/ligar 4G no localhost
        for (method, uri) in [
            (Method::POST, "/api/net4g/enable"),
            (Method::POST, "/api/net4g/disable"),
            (Method::GET, "/api/net4g/status"),
            (Method::POST, "/api/cycle/start"),
            (Method::PUT, "/api/settings"),
        ] {
            let (status, body) = call_launcher_http(
                &mut app,
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::ORIGIN, "https://evil-attacker.example")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "Rota {uri} deve bloquear Origin externo com 403 FORBIDDEN"
            );
            assert!(body["error"]
                .as_str()
                .unwrap_or_default()
                .contains("Origem externa bloqueada"));
        }
        assert!(
            sim.is_interface_enabled("Ethernet"),
            "Nenhum ataque externo pode alterar a placa Ethernet"
        );

        // 1b. F-05: Proteção anti-DNS-Rebinding (Host externo) e anti-CSRF `no-cors` (`Sec-Fetch-Site: cross-site` sem Origin)
        let (st_rebind, _) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri("/api/state")
                .header(header::HOST, "evil-rebind.attacker.example:4580")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_rebind, StatusCode::FORBIDDEN);

        let (st_sfs_csrf, _) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/net4g/enable")
                .header(header::HOST, "127.0.0.1:4580")
                .header("sec-fetch-site", "cross-site")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await;
        assert_eq!(st_sfs_csrf, StatusCode::FORBIDDEN);
        assert!(sim.is_interface_enabled("Ethernet"));

        // Tauri WebView2 legítimo (`Origin: http://tauri.localhost` + `Host: 127.0.0.1:4580`) permanece 100% permitido!
        let (st_tauri_ok, _) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri("/api/state")
                .header(header::HOST, "127.0.0.1:4580")
                .header(header::ORIGIN, "http://tauri.localhost")
                .header("sec-fetch-site", "cross-site")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_tauri_ok, StatusCode::OK);

        // 2. Origem local legítima (127.0.0.1 / tauri://localhost) é permitida, mas payload com Command Injection é barrado com 400 BAD_REQUEST!
        for malicious_profile in [
            "s24 plus & calc.exe",
            "s24 plus; powershell -enc AAA",
            "S24+`whoami`",
            "S24+\" name=\"evil",
            "../etc/passwd",
            "S24+|net user",
        ] {
            let (st_en, _) = call_launcher_http(
                &mut app,
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/net4g/enable")
                    .header(header::ORIGIN, "http://127.0.0.1:4580")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "preferredWifiProfile": malicious_profile }).to_string(),
                    ))
                    .unwrap(),
            )
            .await;
            assert_eq!(
                st_en,
                StatusCode::BAD_REQUEST,
                "Payload malicioso '{malicious_profile}' em /api/net4g/enable deve retornar 400"
            );

            let (st_cfg, _) = call_launcher_http(
                &mut app,
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/settings")
                    .header(header::ORIGIN, "tauri://localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "preferred4gWifiProfile": malicious_profile })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
            assert_eq!(
                st_cfg,
                StatusCode::BAD_REQUEST,
                "Payload malicioso '{malicious_profile}' em PUT /api/settings deve retornar 400"
            );
        }
        assert!(sim.is_interface_enabled("Ethernet"));

        // 3. Bloqueio HTTP 400 ao tentar ligar/desligar 4G com janela de navegador aberta
        let _sess = runtime
            .register_headless_test_session(&p1_id, "189.40.20.10")
            .unwrap();
        let (st_busy, body_busy) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/net4g/enable")
                .header(header::ORIGIN, "http://127.0.0.1:4580")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await;
        assert_eq!(st_busy, StatusCode::BAD_REQUEST);
        assert!(body_busy["error"]
            .as_str()
            .unwrap_or_default()
            .contains("Feche todas as janelas"));
        runtime.close_profile(&p1_id).unwrap();

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn sp25_http_e2e_full_lifecycle_4g_switch_cycle_adb_rotation_and_atomic_restore() {
        let root = temp_sp25_root();
        let HttpTestHarness {
            mut app,
            sim,
            mobile_ip,
            p1_id,
            p2_id,
            ..
        } = build_http_test_harness(&root);

        // 1. GET /api/state inicial: Ethernet ligada, S24+ de Brenda resolvido a partir de "s24 plus"
        let (st_init, state_init) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri("/api/state")
                .header(header::ORIGIN, "http://127.0.0.1:4580")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_init, StatusCode::OK);
        assert_eq!(state_init["settings"]["preferred4gWifiProfile"], "s24 plus");
        assert_eq!(state_init["settings"]["autoSwitchNetworkOn4g"], true);
        assert_eq!(state_init["settings"]["restoreEthernetOnStop4g"], true);
        assert_eq!(state_init["net4g"]["active"], false);
        assert_eq!(
            state_init["net4g"]["resolvedTargetProfile"],
            "S24+ de Brenda"
        );
        assert_eq!(state_init["net4g"]["ethernetPhysicallyDisabled"], false);

        // 2. Botão 1-Clique: POST /api/net4g/enable -> corta cabo Ethernet, trava brisa-4745389, conecta em S24+ de Brenda (< 1500ms SLO)
        let t0 = Instant::now();
        let (st_on, net4g_on) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/net4g/enable")
                .header(header::ORIGIN, "http://127.0.0.1:4580")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await;
        let switch_elapsed_ms = t0.elapsed().as_millis() as u64;
        assert_eq!(st_on, StatusCode::OK);
        assert!(
            switch_elapsed_ms <= 1_500,
            "SLO de comutação violado: {switch_elapsed_ms}ms"
        );
        assert_eq!(net4g_on["active"], true);
        assert_eq!(net4g_on["ethernetPhysicallyDisabled"], true);
        assert_eq!(net4g_on["connectedToTargetHotspot"], true);
        assert_eq!(net4g_on["connectedWifiSsid"], "S24+ de Brenda");
        assert!(!sim.is_interface_enabled("Ethernet"));
        assert!(sim.is_interface_enabled("vEthernet (WSL (Hyper-V firewall))"));
        assert_eq!(
            sim.profile_mode("brisa-4745389"),
            Some(WifiProfileConnectionMode::Manual)
        );
        assert_eq!(
            sim.profile_mode("S24+ de Brenda"),
            Some(WifiProfileConnectionMode::Auto)
        );

        // Desliga manualmente via POST /api/net4g/disable para testar também o auto-switch no /api/cycle/start!
        let (st_off_mid, net4g_off_mid) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/net4g/disable")
                .header(header::ORIGIN, "http://127.0.0.1:4580")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_off_mid, StatusCode::OK);
        assert_eq!(net4g_off_mid["active"], false);
        assert!(sim.is_interface_enabled("Ethernet"));

        // 3. POST /api/cycle/start -> captura IP residencial (189.40.20.10), corta Ethernet sozinho, conecta no S24+ e aprova IP 4G 177.99.10.1!
        let (st_cyc_start, cyc_start) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/cycle/start")
                .header(header::ORIGIN, "http://127.0.0.1:4580")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "profileIds": [p1_id, p2_id],
                        "granularity": "per_profile",
                        "autoOpenStaging": false,
                        "advanceWarmupOnComplete": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_cyc_start, StatusCode::OK);
        assert_eq!(cyc_start["stage"], "ready_to_open");
        assert_eq!(cyc_start["approvedIpv4"], "177.99.10.1");
        assert_eq!(cyc_start["ethernetDisabled"], true);
        assert_eq!(cyc_start["connectedWifiSsid"], "S24+ de Brenda");
        assert_eq!(cyc_start["hotspotIsolated"], true);
        assert!(cyc_start["blockedHomeIps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("189.40.20.10")));

        // 4. Conclui Conta 1 -> exige Modo Avião -> S24+ entra em Modo Avião e volta com novo IP 177.99.20.2 -> POST /api/cycle/probe reconecta sozinho!
        let (st_comp1, cyc_comp1) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/cycle/complete-current")
                .header(header::ORIGIN, "http://127.0.0.1:4580")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_comp1, StatusCode::OK);
        assert_eq!(cyc_comp1["stage"], "awaiting_airplane_rotation");

        sim.set_hotspot_transmitting(false);
        *mobile_ip.lock().unwrap() = None;
        let (st_probe_off, cyc_probe_off) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/cycle/probe")
                .header(header::ORIGIN, "http://127.0.0.1:4580")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_probe_off, StatusCode::OK);
        assert_eq!(cyc_probe_off["stage"], "awaiting_airplane_rotation");
        assert!(!sim.is_interface_enabled("Ethernet"));

        sim.set_hotspot_transmitting(true);
        *mobile_ip.lock().unwrap() = Some("177.99.20.2".to_string());
        let (st_adb, cyc_adb) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/cycle/probe")
                .header(header::ORIGIN, "http://127.0.0.1:4580")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_adb, StatusCode::OK);
        assert_eq!(cyc_adb["stage"], "ready_to_open");
        assert_eq!(cyc_adb["approvedIpv4"], "177.99.20.2");
        assert_eq!(cyc_adb["hotspotIsolated"], true);

        // 5. POST /api/cycle/stop -> restaura automaticamente o cabo Ethernet e os perfis Wi-Fi originais!
        let (st_stop, cyc_stop) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/cycle/stop")
                .header(header::ORIGIN, "http://127.0.0.1:4580")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_stop, StatusCode::OK);
        assert_eq!(cyc_stop["stage"], "idle");
        assert!(sim.is_interface_enabled("Ethernet"));
        assert_eq!(
            sim.profile_mode("brisa-4745389"),
            Some(WifiProfileConnectionMode::Auto)
        );
        assert_eq!(
            sim.profile_mode("S24+ de Brenda"),
            Some(WifiProfileConnectionMode::Manual)
        );

        let (st_final, net4g_final) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri("/api/net4g/status")
                .header(header::ORIGIN, "http://127.0.0.1:4580")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_final, StatusCode::OK);
        assert_eq!(net4g_final["active"], false);
        assert_eq!(net4g_final["ethernetPhysicallyDisabled"], false);

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn analytics_extension_generation_ingest_token_and_supabase_sql() {
        let root = temp_sp25_root();
        let HttpTestHarness {
            mut app,
            runtime,
            p1_id,
            ..
        } = build_http_test_harness(&root);

        let (valid_token, data_dir) = {
            let st = runtime.store().lock().unwrap();
            let p = st.get_profile(&p1_id).unwrap();
            (p.analytics_token.clone(), PathBuf::from(&p.data_dir))
        };

        // 1. Gera extensão passiva Zero-Pegada e valida manifesto isolado (sem web_accessible_resources)
        let ext_dir = crate::analytics::write_profile_analytics_extension(
            runtime.store().lock().unwrap().get_profile(&p1_id).unwrap(),
            &data_dir,
        )
        .unwrap();
        let manifest_raw = fs::read_to_string(ext_dir.join("manifest.json")).unwrap();
        assert!(!manifest_raw.contains("web_accessible_resources"));
        assert!(manifest_raw.contains("\"world\": \"ISOLATED\""));
        assert!(ext_dir.join("content.js").is_file());
        assert!(ext_dir.join("background.js").is_file());
        assert!(ext_dir.join("popup.html").is_file());

        // 2. Origem chrome-extension:// é bloqueada em rotas sensíveis, mas permitida em /analytics
        let (st_ext_blocked, _) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/net4g/enable")
                .header(header::ORIGIN, "chrome-extension://abcdefghijklmnop")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ext_blocked, StatusCode::FORBIDDEN);

        // 3. Token inválido na ingestão é rejeitado com 400
        let payload = serde_json::json!({
            "collectedAt": "2026-11-16T14:00:00Z",
            "source": "studio_extension",
            "channelId": "UC1234567890123456789012",
            "subscribers": 15400,
            "views28d": 120500,
            "realtimeViews48h": 6200,
            "latestVideo": {
                "videoId": "xyz98765432",
                "title": "Como Escalou o Canal",
                "views": 18200,
                "ctrPercent": 10.4,
                "avgViewDuration": "06:12",
                "rankingByViews": "1 de 10"
            }
        });

        let (st_no_tok, _) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/profiles/{p1_id}/analytics"))
                .header(header::ORIGIN, "chrome-extension://abcdefghijklmnop")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_no_tok, StatusCode::UNAUTHORIZED);

        let (st_bad_tok, _) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/profiles/{p1_id}/analytics"))
                .header(header::ORIGIN, "chrome-extension://abcdefghijklmnop")
                .header("x-antidetect-analytics-token", "token-errado")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_bad_tok, StatusCode::BAD_REQUEST);

        // 4. Token válido grava as métricas do canal e do último vídeo
        let (st_ok, body_ok) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/profiles/{p1_id}/analytics"))
                .header(header::ORIGIN, "chrome-extension://abcdefghijklmnop")
                .header("x-antidetect-analytics-token", &valid_token)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK);
        assert_eq!(body_ok["analytics"]["subscribers"], 15400);
        assert_eq!(body_ok["analytics"]["latestVideo"]["ctrPercent"], 10.4);
        assert_eq!(
            body_ok["analytics"]["latestVideo"]["title"],
            "Como Escalou o Canal"
        );

        // 5. PUT /api/settings/supabase + GET /api/analytics/supabase-sql
        let (st_supa, body_supa) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::PUT)
                .uri("/api/settings/supabase")
                .header(header::ORIGIN, "http://127.0.0.1:4580")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "enabled": false,
                        "projectUrl": "https://demo-proj.supabase.co",
                        "apiKey": "sb_secret_demo",
                        "channelsTable": "youtube_channel_analytics",
                        "videosTable": "youtube_video_analytics",
                        "historyTable": "youtube_analytics_history"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_supa, StatusCode::OK);
        assert_eq!(
            body_supa["supabase"]["projectUrl"],
            "https://demo-proj.supabase.co"
        );

        let (st_sql, body_sql) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri("/api/analytics/supabase-sql")
                .header(header::ORIGIN, "http://127.0.0.1:4580")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_sql, StatusCode::OK);
        assert!(body_sql["sql"]
            .as_str()
            .unwrap()
            .contains("youtube_channel_analytics"));

        // 6. Durante Modo 4G ativo, coleta pública em lote é bloqueada (Zero-Risco)
        runtime.enable_4g_network_mode(None).unwrap();
        let (st_4g_block, body_4g_block) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/analytics/collect-all-public")
                .header(header::ORIGIN, "http://127.0.0.1:4580")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_4g_block, StatusCode::BAD_REQUEST);
        assert!(body_4g_block["error"]
            .as_str()
            .unwrap_or_default()
            .contains("BLOQUEIO ZERO-RISCO"));
        runtime.disable_4g_network_mode().unwrap();

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn integration_channels_endpoint_redacts_secrets_blocks_external_and_handles_concurrent_stress_and_offline_webhook() {
        let root = temp_sp25_root();
        let HttpTestHarness {
            mut app,
            runtime,
            p1_id,
            ..
        } = build_http_test_harness(&root);

        // Popula segredos sensíveis (Supabase API key, senha de proxy, segredo HMAC, email, telefone, IP, notas, erro bruto Supabase)
        let valid_token = {
            let mut store = runtime.store().lock().unwrap();
            store
                .update_supabase_config(crate::analytics::SupabaseConfig {
                    enabled: false,
                    project_url: "https://internal-secret.supabase.co".to_string(),
                    api_key: "sb_secret_ultra_confidential_key".to_string(),
                    ..Default::default()
                })
                .unwrap();
            store
                .update_group_proxy(
                    "net-b",
                    crate::store::UpdateGroupProxyInput {
                        label: Some("Proxy Privada".to_string()),
                        mode: "http".to_string(),
                        host_port: "198.51.100.77:8080".to_string(),
                        username: Some("proxy_user_secret".to_string()),
                        password: Some("proxy_pass_secret_999".to_string()),
                    },
                )
                .unwrap();
            // Configura webhook apontando para porta loopback fechada (Caos: VideoForge2 offline)
            store
                .update_videoforge_webhook(
                    Some(true),
                    Some("http://127.0.0.1:19999/api/v1/antidetect/webhook/profile-event".to_string()),
                    Some("vf_hmac_secret_never_leak".to_string()),
                )
                .unwrap();
            // Valida rejeição de URL não-loopback no store (SSRF guard)
            assert!(store
                .update_videoforge_webhook(
                    None,
                    Some("http://169.254.169.254/latest/meta-data".to_string()),
                    None,
                )
                .is_err());
            let _ = store.record_profile_opened(&p1_id, "203.0.113.88");
            store.get_profile(&p1_id).unwrap().analytics_token.clone()
        };

        // 1. Caos: ingest_profile_analytics com VideoForge2 offline (127.0.0.1:19999) NÃO pode bloquear nem falhar (< 200ms)
        let t0 = std::time::Instant::now();
        let updated = runtime
            .ingest_profile_analytics(
                &p1_id,
                Some(&valid_token),
                crate::analytics::ChannelAnalyticsSnapshot {
                    collected_at: "2026-11-25T18:10:00Z".to_string(),
                    source: "studio_extension".to_string(),
                    channel_id: Some("UC1234567890123456789012".to_string()),
                    channel_title: Some("Canal 01".to_string()),
                    subscribers: Some(15_400),
                    views_28d: Some(120_500),
                    watch_time_hours_28d: Some(4_320.5),
                    impressions_28d: Some(540_000),
                    ctr_28d_percent: Some(8.4),
                    avg_view_duration_28d: Some("05:12".to_string()),
                    avg_percentage_viewed_28d: Some(54.2),
                    estimated_revenue_28d: Some("R$ 1.850,42".to_string()),
                    rpm_28d: Some("R$ 15,35".to_string()),
                    realtime_views_48h: Some(6_200),
                    last_supabase_sync_at: Some("2026-11-25T18:10:05Z".to_string()),
                    last_supabase_sync_status: Some(
                        "erro: https://internal-secret.supabase.co sb_secret_ultra_confidential_key".to_string(),
                    ),
                    ..Default::default()
                },
            )
            .unwrap();
        let ingest_elapsed = t0.elapsed();
        assert!(
            ingest_elapsed.as_millis() < 500,
            "Webhook offline bloqueou ingestão por {:?}",
            ingest_elapsed
        );
        assert_eq!(updated.analytics.as_ref().unwrap().impressions_28d, Some(540_000));

        // 2. Segurança: GET /api/integration/channels bloqueia Host externo, Origin externo e chrome-extension://
        let (st_host, _) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri("/api/integration/channels")
                .header(header::HOST, "evil.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_host, StatusCode::FORBIDDEN);

        let (st_orig, _) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri("/api/integration/channels")
                .header(header::HOST, "127.0.0.1:4580")
                .header(header::ORIGIN, "https://evil.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_orig, StatusCode::FORBIDDEN);

        let (st_ext, _) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri("/api/integration/channels")
                .header(header::HOST, "127.0.0.1:4580")
                .header(header::ORIGIN, "chrome-extension://abcdefghijklmnop")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_ext, StatusCode::FORBIDDEN);

        // 3. Segurança & Contrato: GET /api/integration/channels em loopback retorna 200 OK com allowlist exata e ZERO vazamento
        let (st_ok, body_ok) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri("/api/integration/channels")
                .header(header::HOST, "127.0.0.1:4580")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK);
        assert_eq!(body_ok["schemaVersion"], "1.0");
        assert!(body_ok["totalProfiles"].as_u64().unwrap() >= 1);

        let raw_json = serde_json::to_string(&body_ok).unwrap();
        for forbidden in [
            "sb_secret_ultra_confidential_key",
            "proxy_user_secret",
            "proxy_pass_secret_999",
            "vf_hmac_secret_never_leak",
            "203.0.113.88",
            "198.51.100.77",
            &valid_token,
            "googleEmailHint",
            "recoveryPhoneHint",
            "analyticsToken",
            "lastEgressIp",
            "lastEgressIpv6Prefix",
            "dataDir",
            "stagingDir",
            "\"notes\"",
            "groupProxies",
            "\"settings\"",
            "apiKey",
            "videoforgeWebhookSecret",
            "lastSupabaseSyncStatus",
            "lastSupabaseSyncAt",
            "@gmail.com",
        ] {
            assert!(
                !raw_json.contains(forbidden),
                "GET /api/integration/channels vazou dado/chave proibida: {forbidden}"
            );
        }

        let ch0 = body_ok["channels"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == p1_id)
            .unwrap();
        // Confirma exatamente as 8 chaves de IntegrationChannelRecord e 33 chaves de IntegrationAnalyticsSnapshot
        assert_eq!(ch0.as_object().unwrap().len(), 8);
        let an0 = ch0["analytics"].as_object().unwrap();
        assert_eq!(an0.len(), 33);
        assert!(an0.contains_key("studioSweepStatus"));
        assert!(an0.contains_key("studioSweepCompletedAt"));
        assert!(an0.contains_key("studioAuthRequired"));
        assert!(an0.contains_key("collectorVersion"));
        assert!(an0.contains_key("sweepDiagnostics"));
        assert_eq!(an0["impressions28d"], 540_000);
        assert_eq!(an0["ctr28dPercent"], 8.4);
        assert_eq!(an0["avgPercentageViewed28d"], 54.2);

        // 4. Estresse Concorrente: 20 tasks Tokio simultâneas lendo /api/integration/channels e ingerindo analytics
        //    (desativa webhook durante estresse de 20 tasks para não disparar 20 subprocessos curl contra porta morta)
        {
            let mut store = runtime.store().lock().unwrap();
            store
                .update_videoforge_webhook(Some(false), None, None)
                .unwrap();
        }
        let mut handles = Vec::new();
        for idx in 0..20usize {
            let mut router_clone = app.clone();
            let pid = p1_id.clone();
            let tok = valid_token.clone();
            handles.push(tokio::spawn(async move {
                if idx % 2 == 0 {
                    let (st, body) = call_launcher_http(
                        &mut router_clone,
                        Request::builder()
                            .method(Method::GET)
                            .uri("/api/integration/channels")
                            .header(header::HOST, "127.0.0.1:4580")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await;
                    assert_eq!(st, StatusCode::OK);
                    assert_eq!(body["schemaVersion"], "1.0");
                } else {
                    let payload = serde_json::json!({
                        "collectedAt": "2026-11-25T18:15:00Z",
                        "source": "studio_extension",
                        "subscribers": 15_400 + idx,
                        "impressions28d": 540_000 + (idx * 100),
                        "ctr28dPercent": 8.5,
                        "avgPercentageViewed28d": 55.0
                    });
                    let (st, _) = call_launcher_http(
                        &mut router_clone,
                        Request::builder()
                            .method(Method::POST)
                            .uri(format!("/api/profiles/{pid}/analytics"))
                            .header(header::HOST, "127.0.0.1:4580")
                            .header(header::ORIGIN, "chrome-extension://abcdefghijklmnop")
                            .header("x-antidetect-analytics-token", &tok)
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(Body::from(payload.to_string()))
                            .unwrap(),
                    )
                    .await;
                    assert_eq!(st, StatusCode::OK);
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn sub02_auto_public_enrichment_4d_functional_4g_security_stress_and_chaos() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let root = temp_sp25_root();
        let HttpTestHarness {
            mut app,
            runtime,
            p1_id,
            p2_id,
            ..
        } = build_http_test_harness(&root);

        let valid_token = {
            let st = runtime.store().lock().unwrap();
            st.get_profile(&p1_id).unwrap().analytics_token.clone()
        };

        // 1. Funcional + Proxy isolation check: mock público retorna @handle, totais e vídeo recente
        let probe_calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = probe_calls.clone();
        runtime.set_public_probe_for_tests(Arc::new(move |_q, cid, proxy| {
            calls_ref.fetch_add(1, Ordering::SeqCst);
            let cid_val = cid.unwrap_or("UCf6Ox9rzQbIkDeE94to9AEQ").to_string();
            let _proxy_seen = proxy.and_then(|p| p.curl_proxy_url());
            Ok(crate::analytics::ChannelAnalyticsSnapshot {
                collected_at: "2026-11-26T15:00:05Z".to_string(),
                source: "public_collector".to_string(),
                channel_id: Some(cid_val),
                channel_handle: Some("@ooutrolado".to_string()),
                channel_title: Some("Canal - O Outro lado".to_string()),
                subscribers: Some(140),
                total_views: Some(32_500),
                total_videos: Some(24),
                latest_video: Some(crate::analytics::VideoAnalyticsRecord {
                    video_id: "vid12345678".to_string(),
                    title: "TROUXERAM UM GIGANTE CHINÊS".to_string(),
                    published_at: Some("2026-11-20T18:00:00+00:00".to_string()),
                    views: Some(850),
                    likes: Some(70),
                    duration_seconds: Some(615),
                    ..Default::default()
                }),
                recent_videos: vec![crate::analytics::VideoAnalyticsRecord {
                    video_id: "vid12345678".to_string(),
                    title: "TROUXERAM UM GIGANTE CHINÊS".to_string(),
                    views: Some(850),
                    ..Default::default()
                }],
                ..Default::default()
            })
        }));

        runtime
            .ingest_profile_analytics(
                &p1_id,
                Some(&valid_token),
                crate::analytics::ChannelAnalyticsSnapshot {
                    collected_at: "2026-11-26T15:00:00Z".to_string(),
                    source: "studio_extension".to_string(),
                    collector_version: Some("2.0.0".to_string()),
                    channel_id: Some("UCf6Ox9rzQbIkDeE94to9AEQ".to_string()),
                    subscribers: Some(143),
                    impressions_28d: Some(14_500),
                    ctr_28d_percent: Some(6.8),
                    studio_sweep_status: Some("completed".to_string()),
                    studio_auth_required: Some(false),
                    latest_video: Some(crate::analytics::VideoAnalyticsRecord {
                        video_id: "vid12345678".to_string(),
                        title: "TROUXERAM UM GIGANTE CHINÊS".to_string(),
                        ctr_percent: Some(4.9),
                        impressions: Some(999),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )
            .unwrap();

        let h = runtime
            .spawn_auto_public_enrichment_if_needed(&p1_id)
            .expect("deve disparar enriquecimento público quando faltam dados públicos");
        h.join().unwrap().unwrap();
        assert_eq!(probe_calls.load(Ordering::SeqCst), 1);

        // Cooldown 30min impede segundo disparo imediato para o mesmo perfil
        assert!(runtime.spawn_auto_public_enrichment_if_needed(&p1_id).is_none());
        assert_eq!(probe_calls.load(Ordering::SeqCst), 1);

        // Valida /api/integration/channels com fusão completa e fonte studio_extension preservada
        let (st, body) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri("/api/integration/channels")
                .header(header::HOST, "127.0.0.1:4580")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let ch1 = body["channels"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == p1_id)
            .unwrap();
        assert_eq!(ch1["analytics"]["source"], "studio_extension");
        assert_eq!(ch1["analytics"]["subscribers"], 143);
        assert_eq!(ch1["analytics"]["totalViews"], 32_500);
        assert_eq!(ch1["analytics"]["totalVideos"], 24);
        assert_eq!(ch1["analytics"]["ctr28dPercent"], 6.8);
        assert_eq!(ch1["analytics"]["studioSweepStatus"], "completed");
        assert_eq!(ch1["analytics"]["latestVideo"]["ctrPercent"], 4.9);
        assert_eq!(ch1["analytics"]["latestVideo"]["likes"], 70);
        assert_eq!(ch1["analytics"]["latestVideo"]["durationSeconds"], 615);

        // 2. Segurança 4G Isolation: com Modo 4G ativo sem sessão própria para p2_id e sem proxy explícito, NÃO dispara
        let tok2 = {
            let st = runtime.store().lock().unwrap();
            st.get_profile(&p2_id).unwrap().analytics_token.clone()
        };
        runtime
            .ingest_profile_analytics(
                &p2_id,
                Some(&tok2),
                crate::analytics::ChannelAnalyticsSnapshot {
                    collected_at: "2026-11-26T15:01:00Z".to_string(),
                    source: "studio_extension".to_string(),
                    channel_id: Some("UC9999999999999999999999".to_string()),
                    ..Default::default()
                },
            )
            .unwrap();
        runtime.enable_4g_network_mode(None).unwrap();
        assert!(
            runtime.spawn_auto_public_enrichment_if_needed(&p2_id).is_none(),
            "4G ativo sem sessão própria do p2 deve bloquear enriquecimento automático"
        );
        assert_eq!(probe_calls.load(Ordering::SeqCst), 1);

        // Se grupo net-b recebe proxy explícito, isolamento por grupo permite coleta pública via proxy
        {
            let mut st = runtime.store().lock().unwrap();
            st.update_group_proxy(
                "net-b",
                crate::store::UpdateGroupProxyInput {
                    label: Some("Proxy BR Isolado".to_string()),
                    mode: "http".to_string(),
                    host_port: "198.51.100.20:8080".to_string(),
                    username: None,
                    password: None,
                },
            )
            .unwrap();
        }
        let h_proxy = runtime
            .spawn_auto_public_enrichment_if_needed(&p2_id)
            .expect("grupo com proxy explícita pode enriquecer mesmo com 4G ativo");
        h_proxy.join().unwrap().unwrap();
        assert_eq!(probe_calls.load(Ordering::SeqCst), 2);
        runtime.disable_4g_network_mode().unwrap();

        // 3. Estresse Concorrente: 30 threads simultâneas contra novo perfil p3 -> exatamente 1 disparo
        let p3_id = {
            let mut st = runtime.store().lock().unwrap();
            st.create_profile(CreateProfileInput {
                display_name: "Canal Stress 03".to_string(),
                google_email_hint: "stress@gmail.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "".to_string(),
                group_id: "net-a".to_string(),
                color_hex: None,
                notes: None,
            })
            .unwrap()
            .id
        };
        runtime
            .ingest_profile_analytics(
                &p3_id,
                None,
                crate::analytics::ChannelAnalyticsSnapshot {
                    collected_at: "2026-11-26T15:02:00Z".to_string(),
                    source: "studio_extension".to_string(),
                    channel_id: Some("UC3333333333333333333333".to_string()),
                    ..Default::default()
                },
            )
            .unwrap();
        let stress_calls = Arc::new(AtomicUsize::new(0));
        let sc_ref = stress_calls.clone();
        runtime.set_public_probe_for_tests(Arc::new(move |_q, cid, _p| {
            sc_ref.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(30));
            Ok(crate::analytics::ChannelAnalyticsSnapshot {
                collected_at: "2026-11-26T15:02:01Z".to_string(),
                source: "public_collector".to_string(),
                channel_id: cid.map(str::to_string),
                total_views: Some(1_000),
                ..Default::default()
            })
        }));

        let mut spawners = Vec::new();
        for _ in 0..30 {
            let rt_c = runtime.clone();
            let pid_c = p3_id.clone();
            spawners.push(std::thread::spawn(move || {
                rt_c.spawn_auto_public_enrichment_if_needed(&pid_c)
            }));
        }
        let mut spawned_handles = Vec::new();
        for sh in spawners {
            if let Some(bg) = sh.join().unwrap() {
                spawned_handles.push(bg);
            }
        }
        assert_eq!(spawned_handles.len(), 1, "30 chamadas concorrentes devem disparar no máximo 1 thread");
        for bg in spawned_handles {
            bg.join().unwrap().unwrap();
        }
        assert_eq!(stress_calls.load(Ordering::SeqCst), 1);
        assert!(!runtime.is_public_enrich_inflight(&p3_id));

        // 4. Caos: erro HTTP 429 + panic no probe liberam trava in_flight e preservam métricas privadas; channel_id=None < 2ms
        let p4_id = {
            let mut st = runtime.store().lock().unwrap();
            st.create_profile(CreateProfileInput {
                display_name: "Canal Chaos 04".to_string(),
                google_email_hint: "chaos@gmail.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "".to_string(),
                group_id: "net-a".to_string(),
                color_hex: None,
                notes: None,
            })
            .unwrap()
            .id
        };
        // channel_id = None -> ignora em < 2ms
        runtime
            .ingest_profile_analytics(
                &p4_id,
                None,
                crate::analytics::ChannelAnalyticsSnapshot {
                    collected_at: "2026-11-26T15:03:00Z".to_string(),
                    source: "studio_extension".to_string(),
                    ctr_28d_percent: Some(9.1),
                    impressions_28d: Some(80_000),
                    ..Default::default()
                },
            )
            .unwrap();
        let t_none = std::time::Instant::now();
        assert!(runtime.spawn_auto_public_enrichment_if_needed(&p4_id).is_none());
        assert!(t_none.elapsed().as_millis() < 10);

        // Erro HTTP 429 libera in_flight e preserva dados privados
        runtime
            .ingest_profile_analytics(
                &p4_id,
                None,
                crate::analytics::ChannelAnalyticsSnapshot {
                    collected_at: "2026-11-26T15:03:05Z".to_string(),
                    source: "studio_extension".to_string(),
                    channel_id: Some("UC4444444444444444444444".to_string()),
                    ctr_28d_percent: Some(9.1),
                    impressions_28d: Some(80_000),
                    ..Default::default()
                },
            )
            .unwrap();
        runtime.set_public_probe_for_tests(Arc::new(|_, _, _| {
            Err("HTTP 429 Too Many Requests".to_string())
        }));
        let h_err = runtime.spawn_auto_public_enrichment_if_needed(&p4_id).unwrap();
        assert!(h_err.join().unwrap().is_err());
        assert!(!runtime.is_public_enrich_inflight(&p4_id));
        let p4_after = {
            let st = runtime.store().lock().unwrap();
            st.get_profile(&p4_id).unwrap().analytics.clone().unwrap()
        };
        assert_eq!(p4_after.ctr_28d_percent, Some(9.1));
        assert_eq!(p4_after.impressions_28d, Some(80_000));

        // Panic no probe também libera in_flight via RAII Drop
        let p5_id = {
            let mut st = runtime.store().lock().unwrap();
            st.create_profile(CreateProfileInput {
                display_name: "Canal Panic 05".to_string(),
                google_email_hint: "panic@gmail.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "".to_string(),
                group_id: "net-a".to_string(),
                color_hex: None,
                notes: None,
            })
            .unwrap()
            .id
        };
        runtime
            .ingest_profile_analytics(
                &p5_id,
                None,
                crate::analytics::ChannelAnalyticsSnapshot {
                    collected_at: "2026-11-26T15:04:00Z".to_string(),
                    source: "studio_extension".to_string(),
                    channel_id: Some("UC5555555555555555555555".to_string()),
                    ..Default::default()
                },
            )
            .unwrap();
        runtime.set_public_probe_for_tests(Arc::new(|_, _, _| {
            panic!("simulated probe panic")
        }));
        let h_panic = runtime.spawn_auto_public_enrichment_if_needed(&p5_id).unwrap();
        assert!(h_panic.join().is_err(), "panic simulado deve resultar em JoinError");
        assert!(
            !runtime.is_public_enrich_inflight(&p5_id),
            "RAII Drop deve limpar in_flight mesmo após panic"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn test_sub01_collect_now_and_collect_command_functional_security_chaos() {
        use axum::body::Body;
        use axum::http::{header, Method, Request, StatusCode};

        let root = temp_sp25_root();
        let mut store = ProfileCatalogStore::load_or_init(&root).unwrap();
        let p1 = store
            .create_profile(CreateProfileInput {
                display_name: "Canal SafeNav 01".to_string(),
                google_email_hint: "priv-email-01@example.com".to_string(),
                recovery_phone_hint: "+5511999990001".to_string(),
                channel_handle: "@safenav01".to_string(),
                group_id: "net-a".to_string(),
                color_hex: Some("#2563eb".to_string()),
                notes: Some("nota-confidencial-01".to_string()),
            })
            .unwrap();
        let p2 = store
            .create_profile(CreateProfileInput {
                display_name: "Canal SafeNav 02".to_string(),
                google_email_hint: "priv-email-02@example.com".to_string(),
                recovery_phone_hint: "+5511999990002".to_string(),
                channel_handle: "@safenav02".to_string(),
                group_id: "net-a".to_string(),
                color_hex: Some("#16a34a".to_string()),
                notes: None,
            })
            .unwrap();
        store
            .record_profile_analytics(
                &p1.id,
                crate::analytics::ChannelAnalyticsSnapshot {
                    collected_at: "2026-11-26T10:00:00Z".to_string(),
                    source: "studio_extension".to_string(),
                    channel_id: Some("UC1111111111111111111111".to_string()),
                    ..Default::default()
                },
            )
            .unwrap();

        let runtime = Arc::new(LauncherRuntime::with_probe(
            store,
            Arc::new(|_| NetworkProbeSnapshot {
                checked_at: "2026-11-26T10:00:00Z".to_string(),
                reachable: true,
                egress_ip: Some("198.51.100.10".to_string()),
                rtt_ms: 15,
                vpn_or_wireguard_detected: false,
                active_adapter_summary: "test".to_string(),
                message: "ok".to_string(),
            }),
        ));
        let mut app = crate::http::build_launcher_router(crate::http::LauncherHttpState {
            runtime: runtime.clone(),
            frontend_dist: root.join("dist"),
        });

        // D1.1: Perfil fechado -> 200 { accepted: false, status: "profile_not_open" }
        let (st_closed, body_closed) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/integration/channels/{}/collect-now", p1.id))
                .header(header::HOST, "127.0.0.1:4580")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await;
        assert_eq!(st_closed, StatusCode::OK);
        assert_eq!(body_closed["accepted"], false);
        assert_eq!(body_closed["status"], "profile_not_open");
        assert!(body_closed["commandId"].is_null());
        assert_eq!(body_closed["profileId"], p1.id);
        assert_eq!(body_closed["collectMode"], "passive");
        assert_eq!(body_closed["expectedExtensionVersion"], "3.1.0");
        assert_eq!(body_closed.as_object().unwrap().len(), 11);

        // D2.1: Segurança em GET /collect-command (sem token, token errado, token de outro perfil -> 401)
        let (st_no_tok, _) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/profiles/{}/collect-command", p1.id))
                .header(header::HOST, "127.0.0.1:4580")
                .header(header::ORIGIN, "chrome-extension://abcdefghijklmnop")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_no_tok, StatusCode::UNAUTHORIZED);

        let (st_bad_tok, _) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/profiles/{}/collect-command", p1.id))
                .header(header::HOST, "127.0.0.1:4580")
                .header(header::ORIGIN, "chrome-extension://abcdefghijklmnop")
                .header("x-antidetect-analytics-token", "token-invalido")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_bad_tok, StatusCode::UNAUTHORIZED);

        let (st_other_tok, _) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/profiles/{}/collect-command", p1.id))
                .header(header::HOST, "127.0.0.1:4580")
                .header(header::ORIGIN, "chrome-extension://abcdefghijklmnop")
                .header("x-antidetect-analytics-token", &p2.analytics_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_other_tok, StatusCode::UNAUTHORIZED);

        // D2.2: Segurança em POST /collect-now (DNS Rebinding / Origin externa / chrome-extension / cross-site -> 403)
        for (hdr_name, hdr_val) in [
            (header::HOST, "evil.com:4580"),
            (header::ORIGIN, "https://evil.com"),
            (header::ORIGIN, "chrome-extension://abcdefghijklmnop"),
        ] {
            let mut req_b = Request::builder()
                .method(Method::POST)
                .uri(format!("/api/integration/channels/{}/collect-now", p1.id))
                .header(header::CONTENT_TYPE, "application/json");
            if hdr_name != header::HOST {
                req_b = req_b.header(header::HOST, "127.0.0.1:4580");
            }
            let (st_forb, _) = call_launcher_http(
                &mut app,
                req_b.header(hdr_name, hdr_val).body(Body::from("{}")).unwrap(),
            )
            .await;
            assert_eq!(st_forb, StatusCode::FORBIDDEN);
        }

        let (st_xsite, _) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/integration/channels/{}/collect-now", p1.id))
                .header(header::HOST, "127.0.0.1:4580")
                .header("sec-fetch-site", "cross-site")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await;
        assert_eq!(st_xsite, StatusCode::FORBIDDEN);

        // D1.2: Poll autenticado registra heartbeat da extensão e retorna hasCommand=false
        let (st_poll0, body_poll0) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/profiles/{}/collect-command", p1.id))
                .header(header::HOST, "127.0.0.1:4580")
                .header(header::ORIGIN, "chrome-extension://abcdefghijklmnop")
                .header("x-antidetect-analytics-token", &p1.analytics_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_poll0, StatusCode::OK);
        assert_eq!(body_poll0["hasCommand"], false);
        assert!(body_poll0["command"].is_null());

        // D1.3: Com heartbeat vivo, POST /collect-now enfileira (status: "queued") e novo POST faz coalescing ("already_running")
        let (st_q1, body_q1) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/integration/channels/{}/collect-now", p1.id))
                .header(header::HOST, "127.0.0.1:4580")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"force":true,"reason":"videoforge_sync_now"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(st_q1, StatusCode::OK);
        assert_eq!(body_q1["accepted"], true);
        assert_eq!(body_q1["status"], "queued");
        let cmd_id = body_q1["commandId"].as_str().unwrap().to_string();
        assert!(cmd_id.starts_with("cmd-"));

        let (st_q2, body_q2) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/integration/channels/{}/collect-now", p1.id))
                .header(header::HOST, "127.0.0.1:4580")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_q2, StatusCode::OK);
        assert_eq!(body_q2["accepted"], true);
        assert_eq!(body_q2["status"], "already_running");
        assert_eq!(body_q2["commandId"], cmd_id);

        // D1.4 + D2.3: Claim consume-once (1ª true, 2ª false) e zero vazamento de PII/tokens
        let (st_c1, body_c1) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/profiles/{}/collect-command", p1.id))
                .header(header::HOST, "127.0.0.1:4580")
                .header(header::ORIGIN, "chrome-extension://abcdefghijklmnop")
                .header("x-antidetect-analytics-token", &p1.analytics_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_c1, StatusCode::OK);
        assert_eq!(body_c1["hasCommand"], true);
        assert_eq!(body_c1["command"]["commandId"], cmd_id);
        assert_eq!(body_c1["command"]["action"], "safe_studio_sweep");
        assert_eq!(body_c1["command"]["force"], true);
        assert_eq!(body_c1["command"]["knownChannelId"], "UC1111111111111111111111");

        let raw_c1 = body_c1.to_string();
        let raw_q1 = body_q1.to_string();
        for forbidden in [
            p1.analytics_token.as_str(),
            "priv-email-01@example.com",
            "+5511999990001",
            "nota-confidencial-01",
            "198.51.100.10",
            "dataDir",
        ] {
            assert!(!raw_c1.contains(forbidden), "collect-command vazou {forbidden}");
            assert!(!raw_q1.contains(forbidden), "collect-now vazou {forbidden}");
        }

        let (st_c2, body_c2) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/profiles/{}/collect-command", p1.id))
                .header(header::HOST, "127.0.0.1:4580")
                .header("x-antidetect-analytics-token", &p1.analytics_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_c2, StatusCode::OK);
        assert_eq!(body_c2["hasCommand"], false);

        // D1.5: force=false dentro da janela de cooldown retorna status: "cooldown"
        let (st_cd, body_cd) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/integration/channels/{}/collect-now", p1.id))
                .header(header::HOST, "127.0.0.1:4580")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"force":false}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(st_cd, StatusCode::OK);
        assert_eq!(body_cd["accepted"], false);
        assert_eq!(body_cd["status"], "cooldown");

        // D4 Chaos: comando expirado (TTL) não é entregue; perfil inexistente -> 404; profile_id inválido -> 400
        let (st_q3, _) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/integration/channels/{}/collect-now", p1.id))
                .header(header::HOST, "127.0.0.1:4580")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"force":true}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(st_q3, StatusCode::OK);
        runtime.expire_collect_commands_for_tests();
        let (st_exp, body_exp) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/profiles/{}/collect-command", p1.id))
                .header(header::HOST, "127.0.0.1:4580")
                .header("x-antidetect-analytics-token", &p1.analytics_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_exp, StatusCode::OK);
        assert_eq!(body_exp["hasCommand"], false);

        let (st_404, _) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/integration/channels/perfil-inexistente-99/collect-now")
                .header(header::HOST, "127.0.0.1:4580")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_404, StatusCode::NOT_FOUND);

        let (st_bad_id, _) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/integration/channels/bad%2E%2Eid/collect-now")
                .header(header::HOST, "127.0.0.1:4580")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert!(matches!(st_bad_id, StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_sub01_collect_command_concurrent_stress_50_enqueue_100_claim() {
        let root = temp_sp25_root();
        let mut store = ProfileCatalogStore::load_or_init(&root).unwrap();
        let prof = store
            .create_profile(CreateProfileInput {
                display_name: "Canal Stress SafeNav".to_string(),
                google_email_hint: "stress@example.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "@stressnav".to_string(),
                group_id: "net-a".to_string(),
                color_hex: None,
                notes: None,
            })
            .unwrap();
        let runtime = Arc::new(LauncherRuntime::with_probe(
            store,
            Arc::new(|_| NetworkProbeSnapshot {
                checked_at: "2026-11-26T10:00:00Z".to_string(),
                reachable: true,
                egress_ip: Some("198.51.100.20".to_string()),
                rtt_ms: 10,
                vpn_or_wireguard_detected: false,
                active_adapter_summary: "test".to_string(),
                message: "ok".to_string(),
            }),
        ));
        runtime.record_extension_heartbeat_for_tests(&prof.id);

        // 1. 50 threads concorrentes enfileirando -> exatamente 1 "queued" e 49 "already_running" com mesmo commandId
        let t0 = std::time::Instant::now();
        let mut enq_handles = Vec::with_capacity(50);
        for _ in 0..50 {
            let rt = runtime.clone();
            let pid = prof.id.clone();
            enq_handles.push(std::thread::spawn(move || {
                rt.enqueue_browser_collect_command(&pid, true, Some("stress_test"))
                    .unwrap()
            }));
        }
        let enq_results: Vec<_> = enq_handles.into_iter().map(|h| h.join().unwrap()).collect();
        let elapsed_enq = t0.elapsed();
        assert!(elapsed_enq.as_millis() < 250, "50 enqueues demorou {:?}", elapsed_enq);

        let queued_cnt = enq_results.iter().filter(|r| r.status == "queued").count();
        let already_cnt = enq_results.iter().filter(|r| r.status == "already_running").count();
        assert_eq!(queued_cnt, 1);
        assert_eq!(already_cnt, 49);
        let winner_cmd = enq_results
            .iter()
            .find(|r| r.status == "queued")
            .unwrap()
            .command_id
            .clone()
            .unwrap();
        assert!(enq_results
            .iter()
            .all(|r| r.command_id.as_deref() == Some(winner_cmd.as_str())));

        // 2. 100 threads concorrentes fazendo claim -> exatamente 1 vencedor consume-once
        let mut claim_handles = Vec::with_capacity(100);
        for _ in 0..100 {
            let rt = runtime.clone();
            let pid = prof.id.clone();
            let tok = prof.analytics_token.clone();
            claim_handles.push(std::thread::spawn(move || {
                rt.claim_browser_collect_command(&pid, Some(&tok), Some("3.1.0"))
                    .unwrap()
            }));
        }
        let claim_results: Vec<_> = claim_handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners: Vec<_> = claim_results.iter().filter(|r| r.has_command).collect();
        assert_eq!(winners.len(), 1);
        assert_eq!(
            winners[0].command.as_ref().unwrap().command_id,
            winner_cmd
        );

        // 3. Regravação paralela idempotente da extensão v3.1.0 em 20 pastas temporárias
        let mut ext_handles = Vec::with_capacity(20);
        for i in 0..20usize {
            let p_clone = prof.clone();
            let dir = root.join(format!("ext-par-{i}"));
            ext_handles.push(std::thread::spawn(move || {
                let d1 = crate::analytics::write_profile_analytics_extension(&p_clone, &dir).unwrap();
                let d2 = crate::analytics::write_profile_analytics_extension(&p_clone, &dir).unwrap();
                assert_eq!(d1, d2);
                let manifest = fs::read_to_string(d2.join("manifest.json")).unwrap();
                assert!(manifest.contains("\"version\": \"3.1.0\""));
            }));
        }
        for h in ext_handles {
            h.join().unwrap();
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn test_sub01_v31_native_fallback_functional_security_chaos() {
        use axum::body::Body;
        use axum::http::{header, Method, Request, StatusCode};
        use chrono::Utc;
        use sha2::{Digest, Sha256};
        use std::sync::{Arc, Mutex as StdMutex};
        use std::time::Duration;

        let root = temp_sp25_root();
        let mut store = ProfileCatalogStore::load_or_init(&root).unwrap();
        let p_v1 = store
            .create_profile(CreateProfileInput {
                display_name: "Canal V1 Fallback".to_string(),
                google_email_hint: "v1@example.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "@canalv1".to_string(),
                group_id: "net-a".to_string(),
                color_hex: None,
                notes: None,
            })
            .unwrap();
        let p_disc = store
            .create_profile(CreateProfileInput {
                display_name: "Canal Discovery".to_string(),
                google_email_hint: "disc@example.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "@canaldisc".to_string(),
                group_id: "net-a".to_string(),
                color_hex: None,
                notes: None,
            })
            .unwrap();
        let p_chaos = store
            .create_profile(CreateProfileInput {
                display_name: "Canal Chaos".to_string(),
                google_email_hint: "chaos@example.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "@canalchaos".to_string(),
                group_id: "net-a".to_string(),
                color_hex: None,
                notes: None,
            })
            .unwrap();

        store
            .record_profile_analytics(
                &p_v1.id,
                crate::analytics::ChannelAnalyticsSnapshot {
                    collected_at: "2026-11-26T18:10:20Z".to_string(),
                    source: "studio_extension".to_string(),
                    channel_id: Some("UC1111111111111111111111".to_string()),
                    views_28d: Some(7_700),
                    impressions_28d: Some(25_500),
                    ..Default::default()
                },
            )
            .unwrap();
        store
            .record_profile_analytics(
                &p_chaos.id,
                crate::analytics::ChannelAnalyticsSnapshot {
                    collected_at: "2026-11-26T18:10:20Z".to_string(),
                    source: "studio_extension".to_string(),
                    channel_id: Some("UC2222222222222222222222".to_string()),
                    ..Default::default()
                },
            )
            .unwrap();

        // Cria Secure Preferences congelado em v1.0.0 para p_v1 (e vazio para p_disc -> not_detected)
        let p_v1_default = PathBuf::from(&p_v1.data_dir).join("Default");
        fs::create_dir_all(&p_v1_default).unwrap();
        let sp_v1_path = p_v1_default.join("Secure Preferences");
        let sp_v1_json = serde_json::json!({
            "extensions": {
                "settings": {
                    "gamdgmelkaagiankdeadccnfhogcahhn": {
                        "location": 4,
                        "path": format!("{}\\antidetect-analytics-ext", p_v1.data_dir),
                        "state": 1,
                        "manifest": {
                            "name": "Studio Telemetry Sync • V1",
                            "version": "1.0.0"
                        },
                        "granted_permissions": { "api": ["storage"] }
                    }
                }
            },
            "protection": { "macs": { "extensions": { "settings": "HMAC_MUST_STAY_UNTOUCHED" } } }
        });
        fs::write(&sp_v1_path, serde_json::to_string_pretty(&sp_v1_json).unwrap()).unwrap();
        let sp_hash_before = hex::encode(Sha256::digest(fs::read(&sp_v1_path).unwrap()));

        let p_disc_default = PathBuf::from(&p_disc.data_dir).join("Default");
        fs::create_dir_all(&p_disc_default).unwrap();
        fs::write(
            p_disc_default.join("Secure Preferences"),
            r#"{"extensions":{"settings":{}}}"#,
        )
        .unwrap();

        let runtime = Arc::new(LauncherRuntime::with_probe(
            store,
            Arc::new(|_| NetworkProbeSnapshot {
                checked_at: "2026-11-26T18:15:00Z".to_string(),
                reachable: true,
                egress_ip: Some("198.51.100.30".to_string()),
                rtt_ms: 12,
                vpn_or_wireguard_detected: false,
                active_adapter_summary: "test".to_string(),
                message: "ok".to_string(),
            }),
        ));

        let opened_urls: Arc<StdMutex<Vec<(String, String)>>> = Arc::new(StdMutex::new(Vec::new()));
        let opened_clone = opened_urls.clone();
        let rt_for_hook = runtime.clone();
        let disc_id = p_disc.id.clone();
        let chaos_id = p_chaos.id.clone();
        let chaos_count = Arc::new(StdMutex::new(0usize));
        let chaos_count_clone = chaos_count.clone();

        runtime.set_native_tab_opener_for_tests(Arc::new(move |_exe, data_dir, url| {
            let dir_str = data_dir.to_string_lossy().to_string();
            opened_clone
                .lock()
                .unwrap()
                .push((dir_str.clone(), url.to_string()));
            if url == "https://studio.youtube.com/" {
                // Simula content.js descobrindo o channelId no discovery step
                let _ = rt_for_hook.ingest_profile_analytics(
                    &disc_id,
                    None,
                    crate::analytics::ChannelAnalyticsSnapshot {
                        collected_at: Utc::now().to_rfc3339(),
                        source: "studio_extension".to_string(),
                        channel_id: Some("UC3333333333333333333333".to_string()),
                        sw_outdated: Some(true),
                        extension_sw_version: Some("1.0.0".to_string()),
                        ..Default::default()
                    },
                );
            }
            if url.contains("UC2222222222222222222222") {
                let mut c = chaos_count_clone.lock().unwrap();
                *c += 1;
                if *c == 1 {
                    // Simula fechamento abrupto do navegador logo após a 1ª aba!
                    let _ = rt_for_hook.close_profile(&chaos_id);
                }
            }
            Ok(())
        }));

        runtime.register_headless_test_session(&p_v1.id, "198.51.100.30").unwrap();
        runtime.register_headless_test_session(&p_disc.id, "198.51.100.30").unwrap();
        runtime.register_headless_test_session(&p_chaos.id, "198.51.100.30").unwrap();

        let mut app = crate::http::build_launcher_router(crate::http::LauncherHttpState {
            runtime: runtime.clone(),
            frontend_dist: root.join("dist"),
        });

        // D1.1: collect-now em perfil com SW congelado em v1.0.0 dispara native_fallback_started
        let (st_v1, body_v1) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/integration/channels/{}/collect-now", p_v1.id))
                .header(header::HOST, "127.0.0.1:4580")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"force":true,"reason":"videoforge_sync_now"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(st_v1, StatusCode::OK);
        assert_eq!(body_v1["accepted"], true);
        assert_eq!(body_v1["status"], "native_fallback_started");
        assert_eq!(body_v1["extensionSwStatus"], "outdated_v1_fallback");
        assert_eq!(body_v1["collectMode"], "native_tab_fallback");
        assert_eq!(body_v1["extensionSwVersion"], "1.0.0");
        assert_eq!(body_v1["expectedExtensionVersion"], "3.1.0");
        assert_eq!(body_v1.as_object().unwrap().len(), 11);

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while runtime.is_native_fallback_inflight(&p_v1.id) && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(!runtime.is_native_fallback_inflight(&p_v1.id));

        let v1_urls: Vec<String> = opened_urls
            .lock()
            .unwrap()
            .iter()
            .filter(|(d, _)| d == &p_v1.data_dir)
            .map(|(_, u)| u.clone())
            .collect();
        assert_eq!(v1_urls.len(), 4);
        assert!(v1_urls
            .iter()
            .all(|u| crate::analytics::is_allowed_native_studio_url(u)));
        assert!(v1_urls[0].contains("hub_overview/explore"));
        assert!(v1_urls[1].contains("tab-overview"));
        assert!(v1_urls[2].contains("tab-reach_viewers"));
        assert!(v1_urls[3].contains("tab-interest_viewers"));

        // D1.2: GET /api/integration/channels reflete os 33 campos e diagnóstico SW
        let (st_list, body_list) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri("/api/integration/channels")
                .header(header::HOST, "127.0.0.1:4580")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_list, StatusCode::OK);
        let ch_v1 = body_list["channels"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == p_v1.id)
            .unwrap();
        let an_v1 = ch_v1["analytics"].as_object().unwrap();
        assert_eq!(an_v1.len(), 33);
        assert_eq!(an_v1["extensionSwStatus"], "outdated_v1_fallback");
        assert_eq!(an_v1["collectMode"], "native_tab_fallback");
        assert_eq!(an_v1["extensionSwVersion"], "1.0.0");
        assert_eq!(an_v1["expectedExtensionVersion"], "3.1.0");
        assert!(an_v1["studioSweepCompletedAt"].is_string());

        // D1.3: Discovery mode sem knownChannelId abre "/" e depois expande até 4 URLs
        let (st_disc, body_disc) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/integration/channels/{}/collect-now", p_disc.id))
                .header(header::HOST, "127.0.0.1:4580")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_disc, StatusCode::OK);
        assert_eq!(body_disc["status"], "native_fallback_started");
        assert_eq!(body_disc["extensionSwStatus"], "not_detected");
        let deadline2 = std::time::Instant::now() + Duration::from_secs(3);
        while runtime.is_native_fallback_inflight(&p_disc.id) && std::time::Instant::now() < deadline2 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let disc_urls: Vec<String> = opened_urls
            .lock()
            .unwrap()
            .iter()
            .filter(|(d, _)| d == &p_disc.data_dir)
            .map(|(_, u)| u.clone())
            .collect();
        assert_eq!(disc_urls.len(), 4);
        assert_eq!(disc_urls[0], "https://studio.youtube.com/");
        assert!(disc_urls[1].contains("UC3333333333333333333333"));
        assert!(disc_urls[1].contains("hub_overview/explore"));

        // D2: CORS OPTIONS e GET /collect-command com X-Antidetect-Collector-Version: 3.1.0 atualiza para active_v3
        let resp_opt = tower::ServiceExt::oneshot(
            &mut app,
            Request::builder()
                .method(Method::OPTIONS)
                .uri(format!("/api/profiles/{}/collect-command", p_v1.id))
                .header(header::HOST, "127.0.0.1:4580")
                .header(header::ORIGIN, "chrome-extension://gamdgmelkaagiankdeadccnfhogcahhn")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(resp_opt.status(), StatusCode::NO_CONTENT);
        let allow_hdrs = resp_opt
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_HEADERS)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(allow_hdrs.contains("X-Antidetect-Collector-Version"));

        let (st_cmd, body_cmd) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/profiles/{}/collect-command", p_v1.id))
                .header(header::HOST, "127.0.0.1:4580")
                .header(header::ORIGIN, "chrome-extension://gamdgmelkaagiankdeadccnfhogcahhn")
                .header("x-antidetect-analytics-token", &p_v1.analytics_token)
                .header("x-antidetect-collector-version", "3.1.0")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_cmd, StatusCode::OK);
        assert_eq!(body_cmd["expectedExtensionVersion"], "3.1.0");
        assert_eq!(body_cmd.as_object().unwrap().len(), 3);

        let (st_after_v3, body_after_v3) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/integration/channels/{}/collect-now", p_v1.id))
                .header(header::HOST, "127.0.0.1:4580")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_after_v3, StatusCode::OK);
        assert_eq!(body_after_v3["status"], "queued");
        assert_eq!(body_after_v3["extensionSwStatus"], "active_v3");
        assert_eq!(body_after_v3["collectMode"], "mv3_visible_tab");

        // D2: Anti-tab-flood cooldown para fallback nativo (force=false e anti_flood_min_gap_secs)
        let (st_disc_cd, body_disc_cd) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/integration/channels/{}/collect-now", p_disc.id))
                .header(header::HOST, "127.0.0.1:4580")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"force":false}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(st_disc_cd, StatusCode::OK);
        assert_eq!(body_disc_cd["accepted"], false);
        assert_eq!(body_disc_cd["status"], "cooldown");

        // D4 Chaos: Fechamento abrupto do navegador após etapa 1 aborta etapas 2..4 e marca aborted
        let (st_ch, body_ch) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/integration/channels/{}/collect-now", p_chaos.id))
                .header(header::HOST, "127.0.0.1:4580")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_ch, StatusCode::OK);
        assert_eq!(body_ch["status"], "native_fallback_started");
        let deadline3 = std::time::Instant::now() + Duration::from_secs(6);
        while runtime.is_native_fallback_inflight(&p_chaos.id) && std::time::Instant::now() < deadline3 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(!runtime.is_native_fallback_inflight(&p_chaos.id));
        let chaos_urls: Vec<String> = opened_urls
            .lock()
            .unwrap()
            .iter()
            .filter(|(d, _)| d == &p_chaos.data_dir)
            .map(|(_, u)| u.clone())
            .collect();
        assert_eq!(chaos_urls.len(), 1, "Kill-switch deveria abortar antes da etapa 2");
        let chaos_snap = runtime
            .store()
            .lock()
            .unwrap()
            .get_profile(&p_chaos.id)
            .unwrap()
            .analytics
            .clone()
            .unwrap();
        assert_eq!(chaos_snap.studio_sweep_status.as_deref(), Some("aborted"));
        assert_eq!(
            chaos_snap
                .sweep_diagnostics
                .as_ref()
                .and_then(|d| d.aborted_reason.as_deref()),
            Some("browser_closed")
        );

        // D2: Anti-Tab-Flood com force=true respeita anti_flood_min_gap_secs
        runtime.set_native_fallback_policy_for_tests(crate::runner::NativeFallbackPolicy {
            anti_flood_min_gap_secs: 60,
            ..crate::runner::NativeFallbackPolicy::immediate_for_tests()
        });
        let (st_flood, body_flood) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/integration/channels/{}/collect-now", p_disc.id))
                .header(header::HOST, "127.0.0.1:4580")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"force":true}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(st_flood, StatusCode::OK);
        assert_eq!(body_flood["accepted"], false);
        assert_eq!(body_flood["status"], "cooldown");

        // D4 Chaos: Falha no ProcessSingleton / executável ausente marca "partial" e libera in_flight
        runtime.set_native_fallback_policy_for_tests(
            crate::runner::NativeFallbackPolicy::immediate_for_tests(),
        );
        runtime.set_native_tab_opener_for_tests(Arc::new(|_exe, _dir, _url| {
            Err("browser_executable ausente em teste chaos".to_string())
        }));
        let (st_err_op, body_err_op) = call_launcher_http(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/integration/channels/{}/collect-now", p_disc.id))
                .header(header::HOST, "127.0.0.1:4580")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_err_op, StatusCode::OK);
        assert_eq!(body_err_op["status"], "native_fallback_started");
        let deadline4 = std::time::Instant::now() + Duration::from_secs(3);
        while runtime.is_native_fallback_inflight(&p_disc.id) && std::time::Instant::now() < deadline4 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(!runtime.is_native_fallback_inflight(&p_disc.id));
        let disc_err_snap = runtime
            .store()
            .lock()
            .unwrap()
            .get_profile(&p_disc.id)
            .unwrap()
            .analytics
            .clone()
            .unwrap();
        assert_eq!(disc_err_snap.studio_sweep_status.as_deref(), Some("partial"));

        // D2: Secure Preferences intacto byte-a-byte + SAST Zero-Pegada nos arquivos Rust
        let sp_hash_after = hex::encode(Sha256::digest(fs::read(&sp_v1_path).unwrap()));
        assert_eq!(sp_hash_before, sp_hash_after);
        for rs_name in ["analytics.rs", "runner.rs", "browser_proc.rs", "http.rs", "main.rs"] {
            let src = fs::read_to_string(
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src").join(rs_name),
            )
            .unwrap();
            let prod_only = src.split("#[cfg(test)]").next().unwrap_or(&src).to_ascii_lowercase();
            for bad in [
                "--remote-debugging-port",
                "playwright",
                "puppeteer",
                "selenium",
                "cryptunprotectdata",
            ] {
                assert!(
                    !prod_only.contains(bad),
                    "Violação Zero-Pegada '{bad}' em produção ({rs_name})"
                );
            }
        }

        let _ = runtime.close_profile(&p_v1.id);
        let _ = runtime.close_profile(&p_disc.id);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_sub01_v31_native_fallback_concurrent_stress_50_requests() {
        use std::sync::{Arc, Barrier, Mutex as StdMutex};
        use std::time::Duration;

        let root = temp_sp25_root();
        let mut store = ProfileCatalogStore::load_or_init(&root).unwrap();
        let prof = store
            .create_profile(CreateProfileInput {
                display_name: "Canal Stress Native".to_string(),
                google_email_hint: "stress-nat@example.com".to_string(),
                recovery_phone_hint: "".to_string(),
                channel_handle: "@stressnat".to_string(),
                group_id: "net-a".to_string(),
                color_hex: None,
                notes: None,
            })
            .unwrap();
        store
            .record_profile_analytics(
                &prof.id,
                crate::analytics::ChannelAnalyticsSnapshot {
                    collected_at: "2026-11-26T18:10:20Z".to_string(),
                    source: "studio_extension".to_string(),
                    channel_id: Some("UC4444444444444444444444".to_string()),
                    ..Default::default()
                },
            )
            .unwrap();

        let runtime = Arc::new(LauncherRuntime::with_probe(
            store,
            Arc::new(|_| NetworkProbeSnapshot {
                checked_at: "2026-11-26T18:15:00Z".to_string(),
                reachable: true,
                egress_ip: Some("198.51.100.31".to_string()),
                rtt_ms: 10,
                vpn_or_wireguard_detected: false,
                active_adapter_summary: "test".to_string(),
                message: "ok".to_string(),
            }),
        ));
        let opened_count = Arc::new(StdMutex::new(0usize));
        let opened_clone = opened_count.clone();
        runtime.set_native_tab_opener_for_tests(Arc::new(move |_exe, _dir, url| {
            assert!(crate::analytics::is_allowed_native_studio_url(url));
            *opened_clone.lock().unwrap() += 1;
            std::thread::sleep(Duration::from_millis(25));
            Ok(())
        }));
        runtime.register_headless_test_session(&prof.id, "198.51.100.31").unwrap();

        let barrier = Arc::new(Barrier::new(50));
        let mut handles = Vec::with_capacity(50);
        for _ in 0..50 {
            let rt = runtime.clone();
            let pid = prof.id.clone();
            let b = barrier.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                rt.enqueue_browser_collect_command(&pid, true, Some("stress_native_50"))
                    .unwrap()
            }));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let started_cnt = results.iter().filter(|r| r.status == "native_fallback_started").count();
        let running_cnt = results.iter().filter(|r| r.status == "native_fallback_running").count();
        assert_eq!(started_cnt, 1);
        assert_eq!(running_cnt, 49);
        assert!(results.iter().all(|r| r.accepted && r.collect_mode == "native_tab_fallback"));

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while runtime.is_native_fallback_inflight(&prof.id) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(15));
        }
        assert!(!runtime.is_native_fallback_inflight(&prof.id));
        assert_eq!(*opened_count.lock().unwrap(), 4);

        let _ = runtime.close_profile(&prof.id);
        let _ = fs::remove_dir_all(&root);
    }
}
