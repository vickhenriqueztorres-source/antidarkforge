-- Migration 0001: Tabelas da §10 na ordem de dependência de FK, com ON DELETE explícito e CHECK constraints.

CREATE TABLE hosts (
  id             UUID PRIMARY KEY,
  label          TEXT NOT NULL,
  os_template    TEXT NOT NULL,
  gpu_renderer   TEXT NOT NULL,
  driver_version TEXT NOT NULL,
  fonts_profile  TEXT NOT NULL,
  timezone       TEXT NOT NULL,
  locale         TEXT NOT NULL,
  display_scale  NUMERIC NOT NULL,
  status         TEXT NOT NULL DEFAULT 'active',
  provisioned_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE host_interfaces (
  id           UUID PRIMARY KEY,
  host_id      UUID NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  name         TEXT NOT NULL,
  kind         TEXT NOT NULL,
  line_label   TEXT,
  public_ip    INET,
  asn          TEXT,
  country      TEXT,
  status       TEXT NOT NULL DEFAULT 'unknown',
  last_seen_at TIMESTAMPTZ,
  UNIQUE (host_id, name)
);

CREATE TABLE cohorts (
  id            UUID PRIMARY KEY,
  host_id       UUID NOT NULL REFERENCES hosts(id) ON DELETE RESTRICT,
  build_channel TEXT NOT NULL,
  max_profiles  INT  NOT NULL DEFAULT 15,
  status        TEXT NOT NULL DEFAULT 'active',
  validated_at  TIMESTAMPTZ,
  validation    JSONB
);

CREATE TABLE builds (
  id               UUID PRIMARY KEY,
  channel          TEXT NOT NULL,
  chromium_version TEXT NOT NULL,
  patch_set        TEXT NOT NULL,
  integrity_budget TEXT NOT NULL,
  binary_sha256    TEXT NOT NULL,
  status           TEXT NOT NULL,
  released_at      TIMESTAMPTZ,
  UNIQUE (channel, chromium_version, patch_set)
);

CREATE TABLE proxies (
  id            UUID PRIMARY KEY,
  label         TEXT NOT NULL,
  protocol      TEXT NOT NULL,
  host          TEXT NOT NULL,
  port          INT  NOT NULL,
  secret_ref    TEXT NOT NULL,
  country       TEXT,
  asn           TEXT,
  kind          TEXT,
  billing       TEXT,
  ja3_baseline  TEXT,
  ja3_observed  TEXT,
  reputation    TEXT,
  exclusive     BOOLEAN NOT NULL DEFAULT false,
  status        TEXT NOT NULL DEFAULT 'unknown',
  fail_streak   INT  NOT NULL DEFAULT 0,
  last_check_at TIMESTAMPTZ
);

-- R-SEC-01 / R-RN-01: profiles.interface_id é obrigatório quando o host tem mais de uma interface ativa.
CREATE OR REPLACE FUNCTION fn_profile_interface_valid(p_cohort_id UUID, p_interface_id UUID)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
AS $$
  SELECT CASE
    WHEN (
      SELECT COUNT(*)
      FROM host_interfaces hi
      JOIN cohorts c ON c.host_id = hi.host_id
      WHERE c.id = p_cohort_id AND hi.status IN ('up', 'active')
    ) > 1 THEN
      p_interface_id IS NOT NULL AND EXISTS (
        SELECT 1
        FROM host_interfaces hi
        JOIN cohorts c ON c.host_id = hi.host_id
        WHERE c.id = p_cohort_id AND hi.id = p_interface_id
      )
    ELSE TRUE
  END;
$$;

CREATE TABLE profiles (
  id             UUID PRIMARY KEY,
  name           TEXT NOT NULL,
  cohort_id      UUID NOT NULL REFERENCES cohorts(id) ON DELETE RESTRICT,
  build_id       UUID NOT NULL REFERENCES builds(id) ON DELETE RESTRICT,
  seed_enc       BYTEA NOT NULL,
  fingerprint_id UUID NOT NULL,
  proxy_id       UUID REFERENCES proxies(id) ON DELETE SET NULL,
  interface_id   UUID REFERENCES host_interfaces(id) ON DELETE RESTRICT,
  network_mode   TEXT NOT NULL DEFAULT 'direct',
  data_dir       TEXT NOT NULL UNIQUE,
  status         TEXT NOT NULL,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT chk_profiles_network_mode CHECK (network_mode IN ('direct', 'proxied')),
  CONSTRAINT chk_profiles_interface_when_multi_active CHECK (fn_profile_interface_valid(cohort_id, interface_id))
);

CREATE TABLE fingerprints (
  id           UUID PRIMARY KEY,
  profile_id   UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  version      INT  NOT NULL,
  payload_enc  BYTEA NOT NULL,
  checksum     TEXT NOT NULL,
  validated_at TIMESTAMPTZ,
  validation   JSONB,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (profile_id, version)
);

CREATE TABLE fingerprint_drift_plan (
  id           UUID PRIMARY KEY,
  profile_id   UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  event_type   TEXT NOT NULL,
  scheduled_at TIMESTAMPTZ NOT NULL,
  applied_at   TIMESTAMPTZ,
  from_version INT,
  to_version   INT,
  reason       TEXT NOT NULL,
  actor        TEXT NOT NULL,
  CONSTRAINT chk_drift_event_type CHECK (event_type IN ('build', 'driver', 'scale', 'resolution', 'reimage'))
);

CREATE TABLE runs (
  id                   UUID PRIMARY KEY,
  profile_id           UUID NOT NULL REFERENCES profiles(id) ON DELETE RESTRICT,
  build_id             UUID NOT NULL REFERENCES builds(id) ON DELETE RESTRICT,
  agent_id             TEXT NOT NULL,
  pid                  INT,
  cdp_port             INT,
  started_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  ended_at             TIMESTAMPTZ,
  exit_code            INT,
  exit_reason          TEXT,
  fingerprint_checksum TEXT NOT NULL,
  containment_ms       INT
);

CREATE TABLE bandwidth_usage (
  profile_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  month      DATE NOT NULL,
  bytes_up   BIGINT NOT NULL DEFAULT 0,
  bytes_down BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (profile_id, month)
);

CREATE TABLE network_events (
  id          BIGINT GENERATED ALWAYS AS IDENTITY,
  at          TIMESTAMPTZ NOT NULL,
  run_id      UUID REFERENCES runs(id) ON DELETE SET NULL,
  profile_id  UUID REFERENCES profiles(id) ON DELETE SET NULL,
  pid         INT,
  domain      TEXT,
  remote_ip   INET,
  port        INT,
  protocol    TEXT,
  bytes_up    BIGINT NOT NULL DEFAULT 0,
  bytes_down  BIGINT NOT NULL DEFAULT 0,
  duration_ms INT,
  decision    TEXT NOT NULL,
  rule_id     TEXT,
  PRIMARY KEY (id, at),
  CONSTRAINT chk_network_events_decision CHECK (decision IN ('allowed', 'blocked', 'observed'))
) PARTITION BY RANGE (at);

CREATE TABLE traffic_daily (
  profile_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  day        DATE NOT NULL,
  bytes_up   BIGINT NOT NULL DEFAULT 0,
  bytes_down BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (profile_id, day)
);

CREATE TABLE rtt_samples (
  id       BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  host_id  UUID NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  target   TEXT NOT NULL,
  at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  rtt_ms   NUMERIC NOT NULL,
  loss_pct NUMERIC
);

-- R-SEC-02 / R-RN-19: allowlist_entries.mode = 'enforce' exige approved_by não nulo.
CREATE TABLE allowlist_entries (
  id          UUID PRIMARY KEY,
  cohort_id   UUID NOT NULL REFERENCES cohorts(id) ON DELETE CASCADE,
  domain      TEXT NOT NULL,
  mode        TEXT NOT NULL DEFAULT 'observe',
  first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
  approved_by TEXT,
  approved_at TIMESTAMPTZ,
  UNIQUE (cohort_id, domain),
  CONSTRAINT chk_allowlist_mode_and_approval CHECK (
    mode IN ('observe', 'enforce')
    AND (mode <> 'enforce' OR (approved_by IS NOT NULL AND length(trim(approved_by)) > 0))
  )
);

CREATE TABLE audit_events (
  id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  actor       TEXT NOT NULL,
  action      TEXT NOT NULL,
  profile_id  UUID REFERENCES profiles(id) ON DELETE SET NULL,
  detail      JSONB NOT NULL,
  prev_hash   TEXT,
  hash        TEXT NOT NULL,
  anchored_at TIMESTAMPTZ
);

-- R-SEC-04: audit_events.hash encadeia o hash anterior.
CREATE OR REPLACE FUNCTION fn_audit_event_prev_hash_valid(p_id BIGINT, p_prev_hash TEXT, p_hash TEXT)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
AS $$
  SELECT length(trim(p_hash)) > 0 AND CASE
    WHEN EXISTS (SELECT 1 FROM audit_events a WHERE a.id < p_id) THEN
      p_prev_hash IS NOT NULL
      AND p_prev_hash <> p_hash
      AND p_prev_hash = (
        SELECT a.hash FROM audit_events a WHERE a.id < p_id ORDER BY a.id DESC LIMIT 1
      )
    ELSE
      p_prev_hash IS NULL
  END;
$$;

ALTER TABLE audit_events
  ADD CONSTRAINT chk_audit_hash_chain CHECK (fn_audit_event_prev_hash_valid(id, prev_hash, hash));

-- R-SEC-03: network_events com run_id IS NULL é bypass por definição.
CREATE VIEW v_network_bypass AS
SELECT
  id,
  at,
  run_id,
  profile_id,
  pid,
  domain,
  remote_ip,
  port,
  protocol,
  bytes_up,
  bytes_down,
  duration_ms,
  decision,
  rule_id
FROM network_events
WHERE run_id IS NULL;
