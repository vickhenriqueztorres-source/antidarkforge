-- Migration 0004: ALT-002 (SP-03-R2) — persona, profile_phase, phase_event, media_asset, egress_probe, rtt_samples.group_id, profiles.channel_id UNIQUE, profiles.automation_enabled, e trigger de imutabilidade de host_id.

ALTER TABLE profiles
  ADD COLUMN channel_id TEXT UNIQUE,
  ADD COLUMN host_id UUID REFERENCES hosts(id) ON DELETE RESTRICT,
  ADD COLUMN automation_enabled BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN is_synthetic BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN operator_checklist_confirmed_by TEXT,
  ADD COLUMN operator_checklist_confirmed_at TIMESTAMPTZ,
  ADD CONSTRAINT chk_profiles_channel_id_format CHECK (channel_id IS NULL OR channel_id LIKE 'UC%');

-- Preenche host_id nos perfis existentes a partir de cohorts (e interface_id caso o host tenha >1 interface ativa)
UPDATE profiles p
SET
  host_id = c.host_id,
  interface_id = COALESCE(
    p.interface_id,
    (SELECT hi.id FROM host_interfaces hi WHERE hi.host_id = c.host_id AND hi.status IN ('up', 'active') LIMIT 1)
  )
FROM cohorts c
WHERE p.cohort_id = c.id AND p.host_id IS NULL;

-- Trigger de preenchimento default de host_id no INSERT e imutabilidade após abertura (R-HW-01)
CREATE OR REPLACE FUNCTION fn_profiles_enforce_host_id_immutability()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.host_id IS NULL THEN
      SELECT c.host_id INTO NEW.host_id
      FROM cohorts c
      WHERE c.id = NEW.cohort_id;
    END IF;
    RETURN NEW;
  END IF;

  IF TG_OP = 'UPDATE' THEN
    IF OLD.host_id IS DISTINCT FROM NEW.host_id THEN
      IF OLD.status IN ('opened', 'running', 'active')
         OR EXISTS (SELECT 1 FROM runs r WHERE r.profile_id = OLD.id) THEN
        RAISE EXCEPTION 'R-HW-01: host_id de perfil já aberto é imutável (profile_id=%)', OLD.id;
      END IF;
    END IF;
    RETURN NEW;
  END IF;

  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_profiles_host_id_immutable
BEFORE INSERT OR UPDATE ON profiles
FOR EACH ROW
EXECUTE FUNCTION fn_profiles_enforce_host_id_immutability();

-- Tabela persona (R-PER-01, R-PER-02, D-16)
CREATE TABLE persona (
  id                    UUID PRIMARY KEY,
  profile_id            UUID NOT NULL UNIQUE REFERENCES profiles(id) ON DELETE CASCADE,
  cohort_id             UUID NOT NULL REFERENCES cohorts(id) ON DELETE RESTRICT,
  timezone              TEXT NOT NULL,
  activity_windows      JSONB NOT NULL,
  active_days           JSONB NOT NULL,
  session_duration_dist JSONB NOT NULL,
  interest_categories   JSONB NOT NULL,
  upload_cadence        JSONB NOT NULL,
  filename_pattern      TEXT NOT NULL,
  export_profile        JSONB NOT NULL,
  created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Tabela profile_phase (R-LIF-01..06)
CREATE TABLE profile_phase (
  profile_id               UUID PRIMARY KEY REFERENCES profiles(id) ON DELETE CASCADE,
  current_phase            TEXT NOT NULL DEFAULT 'novo',
  previous_phase           TEXT,
  phase_started_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  incidents_in_phase       INT NOT NULL DEFAULT 0,
  uploads_this_week        INT NOT NULL DEFAULT 0,
  metadata_edits_this_week INT NOT NULL DEFAULT 0,
  channel_config_changes   INT NOT NULL DEFAULT 0,
  updated_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT chk_profile_phase_valid CHECK (current_phase IN ('novo', 'aquecendo', 'ativo', 'resfriando')),
  CONSTRAINT chk_profile_previous_phase_valid CHECK (previous_phase IS NULL OR previous_phase IN ('novo', 'aquecendo', 'ativo', 'resfriando'))
);

-- Tabela phase_event (R-LIF-01..06)
CREATE TABLE phase_event (
  id         UUID PRIMARY KEY,
  profile_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  from_phase TEXT,
  to_phase   TEXT NOT NULL,
  reason     TEXT NOT NULL,
  actor      TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT chk_phase_event_to_valid CHECK (to_phase IN ('novo', 'aquecendo', 'ativo', 'resfriando'))
);

-- Tabela media_asset (R-MED-01..08, D-13)
CREATE TABLE media_asset (
  id                    UUID PRIMARY KEY,
  profile_id            UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  channel_id            TEXT NOT NULL,
  asset_kind            TEXT NOT NULL,
  sanitized_filename    TEXT NOT NULL,
  staging_path          TEXT NOT NULL,
  sha256_hash           TEXT NOT NULL,
  perceptual_frame_hash TEXT,
  audio_fingerprint     TEXT,
  export_profile        JSONB NOT NULL,
  sanitized_verified    BOOLEAN NOT NULL DEFAULT false,
  reuse_override_by     TEXT,
  reuse_override_reason TEXT,
  exported_at           TIMESTAMPTZ NOT NULL,
  created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT chk_media_asset_kind CHECK (asset_kind IN ('video', 'thumbnail')),
  CONSTRAINT chk_media_asset_verified CHECK (sanitized_verified = true),
  CONSTRAINT chk_media_reuse_override CHECK (
    reuse_override_by IS NULL
    OR (
      length(trim(reuse_override_by)) > 0
      AND reuse_override_reason IS NOT NULL
      AND length(trim(reuse_override_reason)) > 0
    )
  )
);

-- Tabela egress_probe (R-NX-03, R-NX-07)
CREATE TABLE egress_probe (
  id             UUID PRIMARY KEY,
  group_id       TEXT NOT NULL,
  proxy_id       UUID REFERENCES proxies(id) ON DELETE SET NULL,
  observed_ip    INET NOT NULL,
  asn            TEXT NOT NULL,
  country        TEXT NOT NULL,
  city           TEXT,
  exit_os_class  TEXT NOT NULL,
  mss            INT NOT NULL,
  ttl            INT NOT NULL,
  os_mismatch    BOOLEAN NOT NULL DEFAULT false,
  egress_changed BOOLEAN NOT NULL DEFAULT false,
  score          NUMERIC NOT NULL DEFAULT 100.0,
  probed_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Coluna group_id em rtt_samples (R-NX-04)
ALTER TABLE rtt_samples
  ADD COLUMN group_id TEXT;

CREATE INDEX idx_persona_cohort_id ON persona(cohort_id);
CREATE INDEX idx_phase_event_profile_id ON phase_event(profile_id, created_at DESC);
CREATE INDEX idx_media_asset_channel_id ON media_asset(channel_id);
CREATE INDEX idx_media_asset_perceptual_hash ON media_asset(perceptual_frame_hash) WHERE perceptual_frame_hash IS NOT NULL;
CREATE INDEX idx_media_asset_audio_fp ON media_asset(audio_fingerprint) WHERE audio_fingerprint IS NOT NULL;
CREATE INDEX idx_egress_probe_group_probed_at ON egress_probe(group_id, probed_at DESC);
CREATE INDEX idx_rtt_samples_group_id ON rtt_samples(group_id, at DESC) WHERE group_id IS NOT NULL;
