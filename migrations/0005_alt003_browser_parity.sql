-- Migration 0005: ALT-003 (SP-03-R3) — build_parity_reports, colunas parity_status/parity_report_id/identity_path em builds e trigger trg_runs_enforce_build_parity_gate (R-PAR-07, R-PAR-06, D-19, D-20).

CREATE TABLE build_parity_reports (
  id                   UUID PRIMARY KEY,
  build_id             UUID NOT NULL REFERENCES builds(id) ON DELETE CASCADE,
  reference_version    TEXT NOT NULL,
  identity_path        TEXT NOT NULL DEFAULT 'fork_a',
  x_client_data_status TEXT NOT NULL,
  diffs                JSONB NOT NULL,
  blocking_diff_count  INT NOT NULL,
  verdict              TEXT NOT NULL,
  evaluated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT chk_parity_report_identity_path CHECK (identity_path IN ('fork_a', 'third_party_b')),
  CONSTRAINT chk_parity_report_x_client_data CHECK (x_client_data_status IN ('variations_native', 'absent_reported')),
  CONSTRAINT chk_parity_report_verdict CHECK (verdict IN ('green', 'red')),
  CONSTRAINT chk_parity_report_green_requires_zero_blocking CHECK (verdict <> 'green' OR blocking_diff_count = 0)
);

ALTER TABLE builds
  ADD COLUMN parity_status TEXT NOT NULL DEFAULT 'pending',
  ADD COLUMN parity_report_id UUID REFERENCES build_parity_reports(id) ON DELETE SET NULL,
  ADD COLUMN identity_path TEXT NOT NULL DEFAULT 'fork_a',
  ADD CONSTRAINT chk_builds_parity_status CHECK (parity_status IN ('pending', 'green', 'red')),
  ADD CONSTRAINT chk_builds_identity_path CHECK (identity_path IN ('fork_a', 'third_party_b'));

-- Trigger fail-closed de trava de paridade da build (R-PAR-07 e R-PAR-06):
-- Nenhum perfil real (is_synthetic = false) pode abrir run se builds.parity_status <> 'green'.
-- Perfis sintéticos (is_synthetic = true) podem abrir para diagnóstico e E2E (R-PAR-06).
CREATE OR REPLACE FUNCTION fn_runs_enforce_build_parity_gate()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
  v_is_synthetic BOOLEAN;
  v_parity_status TEXT;
BEGIN
  SELECT p.is_synthetic INTO v_is_synthetic
  FROM profiles p
  WHERE p.id = NEW.profile_id;

  SELECT b.parity_status INTO v_parity_status
  FROM builds b
  WHERE b.id = NEW.build_id;

  IF NOT COALESCE(v_is_synthetic, false) AND COALESCE(v_parity_status, 'pending') <> 'green' THEN
    RAISE EXCEPTION 'R-PAR-07: perfil real (%) bloqueado pela trava de paridade — build (%) com parity_status=%',
      NEW.profile_id, NEW.build_id, COALESCE(v_parity_status, 'pending');
  END IF;

  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_runs_enforce_build_parity_gate
BEFORE INSERT ON runs
FOR EACH ROW
EXECUTE FUNCTION fn_runs_enforce_build_parity_gate();

CREATE INDEX idx_build_parity_reports_build_id ON build_parity_reports(build_id, evaluated_at DESC);
