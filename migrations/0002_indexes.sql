-- Migration 0002: Índices declarados na §10 e restrição de run único ativo por perfil.

CREATE INDEX idx_runs_profile_started ON runs (profile_id, started_at DESC);
CREATE UNIQUE INDEX idx_runs_single_active_per_profile ON runs (profile_id) WHERE ended_at IS NULL;
CREATE INDEX idx_audit_events_profile_at ON audit_events (profile_id, at DESC);
CREATE INDEX idx_proxies_status_fail_streak ON proxies (status, fail_streak);
CREATE INDEX idx_fingerprint_drift_plan_profile_scheduled ON fingerprint_drift_plan (profile_id, scheduled_at);
CREATE INDEX idx_network_events_profile_at ON network_events (profile_id, at DESC);
CREATE INDEX idx_network_events_run_at ON network_events (run_id, at DESC);
CREATE INDEX idx_network_events_decision_not_allowed ON network_events (decision, at DESC) WHERE decision <> 'allowed';
CREATE INDEX idx_traffic_daily_day ON traffic_daily (day DESC);
CREATE INDEX idx_rtt_samples_host_target_at ON rtt_samples (host_id, target, at DESC);
CREATE INDEX idx_allowlist_entries_cohort_mode ON allowlist_entries (cohort_id, mode);
