//! Camada de domínio central: modo de operação, lock por heartbeat, alocação de perfil, banco e telemetria.

#[doc(hidden)]
pub use ::core::*;

pub mod cohort;
pub mod db;
pub mod episode;
pub mod lock;
pub mod media;
pub mod mode;
pub mod parity;
pub mod profile;
pub mod session;
pub mod snapshot;
pub mod telemetry;
pub mod timeline;
pub mod warmup;

/// Retorna o identificador do crate.
pub fn crate_id() -> &'static str {
    "core"
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    use crate::episode::{
        generate_cohort_personas, persona_distance, update_persona_with_event, EpisodePersonaError,
        PersonaDeviationMonitor, SessionEpisode, MIN_INTRA_COHORT_PERSONA_DISTANCE,
    };
    use crate::session::{ProfileSessionMachine, SessionError, SessionState};
    use crate::timeline::{MonotonicClock, SessionTimeline, TimelineError};
    use crate::warmup::{ChannelLifecyclePhase, ChannelWarmupState, WarmupStep};

    struct MockClock {
        seq: Vec<u128>,
        idx: usize,
    }

    impl MonotonicClock for MockClock {
        fn elapsed_nanos(&mut self) -> u128 {
            let val = self.seq.get(self.idx).copied().unwrap_or(0);
            self.idx += 1;
            val
        }
    }

    #[test]
    fn test_bootstrap_core() {
        assert_eq!(crate_id(), "core");
    }

    #[test]
    fn test_sp10_session_state_machine_rejects_invalid_transitions_and_monotonic_timeline() {
        let profile_id = Uuid::new_v4();
        let run_id = Uuid::new_v4();
        let mut sm = ProfileSessionMachine::new(profile_id, run_id, false);
        assert_eq!(sm.state, SessionState::Idle);

        // R-BEH-01: Transição inválida (Idle -> ActiveEpisode pulando PreFlight/Warmup) é rejeitada com erro explícito
        assert_eq!(
            sm.transition_to(SessionState::ActiveEpisode),
            Err(SessionError::InvalidTransition {
                profile_id,
                from: SessionState::Idle,
                to: SessionState::ActiveEpisode,
            })
        );

        assert_eq!(
            sm.transition_to(SessionState::PreFlight).unwrap(),
            SessionState::PreFlight
        );

        // R-PAR-07: Perfil real com paridade não-verde é abortado no PreFlight
        let mut sm_blocked = sm.clone();
        assert_eq!(
            sm_blocked.complete_preflight(false),
            Err(SessionError::ParityGateClosed(profile_id))
        );
        assert_eq!(sm_blocked.state, SessionState::Aborted);

        // Com paridade verde (ou perfil synthetic), avança para Warmup -> ActiveEpisode -> Cooldown -> Terminated
        assert_eq!(sm.complete_preflight(true).unwrap(), SessionState::Warmup);
        assert_eq!(
            sm.transition_to(SessionState::ActiveEpisode).unwrap(),
            SessionState::ActiveEpisode
        );
        assert_eq!(
            sm.transition_to(SessionState::Cooldown).unwrap(),
            SessionState::Cooldown
        );
        assert_eq!(
            sm.transition_to(SessionState::Terminated).unwrap(),
            SessionState::Terminated
        );

        // R-BEH-02: Timeline com clock mockado — garante run_id e rejeita retrocesso de timestamp
        let clock = MockClock {
            seq: vec![1_000, 2_500, 2_500, 1_900],
            idx: 0,
        };
        let mut timeline = SessionTimeline::new(run_id, profile_id, clock);
        let ev1 = timeline.record_event("session.start", "preflight ok").unwrap();
        let ev2 = timeline.record_event("warmup.step", "feed browse").unwrap();
        let ev3 = timeline.record_event("warmup.step", "watch video").unwrap();
        assert_eq!(ev1.run_id, run_id);
        assert!(ev2.monotonic_nanos >= ev1.monotonic_nanos);
        assert!(ev3.monotonic_nanos >= ev2.monotonic_nanos);

        // 4º tick (1_900 < 2_500) DEVE falhar por violação monotônica
        assert_eq!(
            timeline.record_event("episode.bad", "clock went backwards"),
            Err(TimelineError::NonMonotonicTimestamp {
                previous_nanos: 2_500,
                candidate_nanos: 1_900,
            })
        );
    }

    #[test]
    fn test_sp10_and_sp10_r2_60_day_lifecycle_simulation_personas_and_deviation_monitor() {
        // 1. R-EPI-01 e R-EPI-02: duração mínima (180s) e intervalo mínimo (900s) entre episódios
        let profile_id = Uuid::new_v4();
        assert_eq!(
            SessionEpisode::schedule_checked(profile_id, None, 0, 120),
            Err(EpisodePersonaError::EpisodeTooShort(120))
        );
        let ep1 = SessionEpisode::schedule_checked(profile_id, None, 0, 600).unwrap();
        assert_eq!(
            SessionEpisode::schedule_checked(profile_id, Some(ep1.end_offset_secs()), 1000, 300),
            Err(EpisodePersonaError::InterEpisodeGapTooShort(400))
        );
        let ep2 =
            SessionEpisode::schedule_checked(profile_id, Some(ep1.end_offset_secs()), 1600, 300)
                .unwrap();
        assert_eq!(ep2.start_offset_secs, 1600);

        // 2. R-PER-01..06: Gerar 5 personas no mesmo cohort respeita a distância mínima e perfis de exportação distintos
        let ids: Vec<Uuid> = (0..5).map(|_| Uuid::new_v4()).collect();
        let personas = generate_cohort_personas("coh-a", "America/Sao_Paulo", &ids);
        assert_eq!(personas.len(), 5);
        for i in 0..personas.len() {
            assert_eq!(personas[i].timezone, "America/Sao_Paulo");
            for j in (i + 1)..personas.len() {
                let dist = persona_distance(&personas[i], &personas[j]);
                assert!(
                    dist >= MIN_INTRA_COHORT_PERSONA_DISTANCE,
                    "R-PER-03: distância entre personas {i} e {j} ({dist:.2}) menor que o mínimo ({MIN_INTRA_COHORT_PERSONA_DISTANCE})"
                );
                assert_ne!(
                    personas[i].export_profile, personas[j].export_profile,
                    "R-MED-04: dois canais do mesmo cohort devem receber perfis de exportação diferentes"
                );
            }
        }

        // 3. Simulação de 60 dias do ciclo de vida (SP-10-R2 / ALT-002 §3.3):
        // Dias 1..14 em 'novo': zero uploads permitidos, tentativa de pular ou avançar cedo falha
        let mut warmup = ChannelWarmupState::new(false);
        assert_eq!(warmup.phase, ChannelLifecyclePhase::Novo);

        // Sequência de warm-up na sessão (R-BEH-03)
        assert!(warmup
            .execute_warmup_step(WarmupStep::WatchOrganicVideo)
            .is_err());
        warmup
            .execute_warmup_step(WarmupStep::FeedHomeBrowse)
            .unwrap();
        warmup
            .execute_warmup_step(WarmupStep::WatchOrganicVideo)
            .unwrap();
        warmup
            .execute_warmup_step(WarmupStep::ScrollCommentsOrRelated)
            .unwrap();
        // Em 'novo', abrir Studio é proibido (só consumo)
        assert!(warmup
            .execute_warmup_step(WarmupStep::OpenCreatorStudio)
            .is_err());

        for day in 1..=60 {
            match day {
                1..=14 => {
                    // Nenhum upload permitido em 'novo'
                    assert!(warmup.register_upload(personas[0].weekly_upload_cap).is_err());
                    if day < 14 {
                        assert!(warmup
                            .advance_phase(ChannelLifecyclePhase::Aquecendo)
                            .is_err());
                    }
                    warmup.tick_day();
                    if day == 14 {
                        // Pular para 'ativo' é proibido
                        assert!(warmup.advance_phase(ChannelLifecyclePhase::Ativo).is_err());
                        // Avança para 'aquecendo' após 14 dias sem incidentes
                        assert_eq!(
                            warmup
                                .advance_phase(ChannelLifecyclePhase::Aquecendo)
                                .unwrap(),
                            ChannelLifecyclePhase::Aquecendo
                        );
                    }
                }
                15..=35 => {
                    // 21 dias em 'aquecendo': até 1 upload por semana permitido
                    if warmup.uploads_this_week == 0 {
                        warmup
                            .register_upload(personas[0].weekly_upload_cap)
                            .expect("1 upload por semana permitido em aquecendo");
                        assert!(
                            warmup
                                .register_upload(personas[0].weekly_upload_cap)
                                .is_err(),
                            "2º upload na mesma semana em aquecendo deve ser bloqueado"
                        );
                    }
                    warmup.tick_day();
                    if day == 35 {
                        assert_eq!(
                            warmup.advance_phase(ChannelLifecyclePhase::Ativo).unwrap(),
                            ChannelLifecyclePhase::Ativo
                        );
                    }
                }
                36..=45 => {
                    // Em 'ativo': no dia 40 ocorre incidente egress_changed -> vai para 'resfriando' (R-LIF-04)
                    if day == 40 {
                        warmup.trigger_incident("egress_changed");
                        assert_eq!(warmup.phase, ChannelLifecyclePhase::Resfriando);
                        assert_eq!(warmup.previous_phase, Some(ChannelLifecyclePhase::Ativo));
                    } else if warmup.phase == ChannelLifecyclePhase::Resfriando {
                        assert!(
                            warmup
                                .register_upload(personas[0].weekly_upload_cap)
                                .is_err(),
                            "upload bloqueado em resfriando"
                        );
                        warmup.tick_day();
                    } else {
                        warmup.tick_day();
                    }
                }
                46..=60 => {
                    if warmup.phase == ChannelLifecyclePhase::Resfriando {
                        warmup.tick_day();
                        if warmup.days_in_current_phase >= 7 {
                            // R-LIF-06: Ao sair de 'resfriando', volta para 'ativo' (fase onde estava)
                            assert_eq!(
                                warmup.advance_phase(ChannelLifecyclePhase::Ativo).unwrap(),
                                ChannelLifecyclePhase::Ativo
                            );
                        }
                    } else {
                        warmup.tick_day();
                    }
                }
                _ => unreachable!(),
            }
        }
        assert_eq!(warmup.phase, ChannelLifecyclePhase::Ativo);

        // 4. R-PER-02: Mudar persona sem evento é bloqueado; com 'persona_changed' move para 'resfriando'
        let mut p0 = personas[0].clone();
        let p1 = personas[1].clone();
        assert_eq!(
            update_persona_with_event(&mut p0, p1.clone(), &mut warmup, "invalid_evt", "motivo"),
            Err(EpisodePersonaError::PersonaMutationRequiresEventAndReason)
        );
        update_persona_with_event(
            &mut p0,
            p1,
            &mut warmup,
            "persona_changed",
            "ajuste editorial documentado",
        )
        .expect("deve atualizar persona com evento e motivo");
        assert_eq!(warmup.phase, ChannelLifecyclePhase::Resfriando);

        // 5. R-PER-05: Monitor de desvio alerta após > N dias consecutivos fora da janela da persona
        let mut monitor = PersonaDeviationMonitor::new(profile_id, 3);
        let off_hour = (p0.activity_window_hours.1 + 2) % 24;
        assert!(monitor.observe_day_activity(&p0, off_hour).is_none());
        assert!(monitor.observe_day_activity(&p0, off_hour).is_none());
        assert!(monitor.observe_day_activity(&p0, off_hour).is_none());
        let dev_alert = monitor
            .observe_day_activity(&p0, off_hour)
            .expect("R-PER-05: 4º dia consecutivo fora da janela (limite=3) deve gerar alerta");
        assert_eq!(dev_alert.consecutive_deviant_days, 4);
    }
}
