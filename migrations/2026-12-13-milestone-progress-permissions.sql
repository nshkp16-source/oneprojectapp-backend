-- Consultant decisions for contractor-entered milestone progress.
-- Apply after 2026-11-06-activity-milestone-workflow.sql.
-- Safe to run more than once.

BEGIN;

ALTER TABLE milestone_progress_requests
  ADD COLUMN IF NOT EXISTS decision TEXT
    CHECK (decision IN ('grant_milestone', 'grant_project', 'rejected')),
  ADD COLUMN IF NOT EXISTS decided_by_id INTEGER,
  ADD COLUMN IF NOT EXISTS decided_by_role TEXT,
  ADD COLUMN IF NOT EXISTS decided_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS decision_note TEXT;

CREATE TABLE IF NOT EXISTS milestone_progress_permissions (
  id                      BIGSERIAL PRIMARY KEY,
  project_id              INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  request_id              BIGINT NOT NULL REFERENCES milestone_progress_requests(id) ON DELETE CASCADE,
  baseline_milestone_id   INTEGER REFERENCES milestones(id) ON DELETE CASCADE,
  additional_milestone_id INTEGER REFERENCES additional_milestones(id) ON DELETE CASCADE,
  granted_by_id           INTEGER NOT NULL,
  granted_by_role         TEXT NOT NULL,
  granted_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  revoked_by_id           INTEGER,
  revoked_by_role         TEXT,
  revoked_at              TIMESTAMPTZ,
  CHECK (num_nonnulls(baseline_milestone_id, additional_milestone_id) = 1)
);
CREATE INDEX IF NOT EXISTS idx_mpp_active_baseline
  ON milestone_progress_permissions (project_id, baseline_milestone_id)
  WHERE revoked_at IS NULL AND baseline_milestone_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_mpp_active_additional
  ON milestone_progress_permissions (project_id, additional_milestone_id)
  WHERE revoked_at IS NULL AND additional_milestone_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_mpp_request
  ON milestone_progress_permissions (request_id, revoked_at);

CREATE TABLE IF NOT EXISTS milestone_progress_request_decisions (
  id                BIGSERIAL PRIMARY KEY,
  project_id        INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  request_id        BIGINT NOT NULL REFERENCES milestone_progress_requests(id) ON DELETE CASCADE,
  previous_decision TEXT CHECK (previous_decision IN ('grant_milestone', 'grant_project', 'rejected')),
  decision          TEXT NOT NULL CHECK (decision IN ('grant_milestone', 'grant_project', 'rejected')),
  decision_note     TEXT,
  changed_by_id     INTEGER NOT NULL,
  changed_by_role   TEXT NOT NULL,
  changed_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_mprd_request_history
  ON milestone_progress_request_decisions (request_id, changed_at DESC);

DO $$
BEGIN
  DROP TRIGGER IF EXISTS guard_pending_project_mutation ON public.milestone_progress_permissions;
  CREATE TRIGGER guard_pending_project_mutation
    BEFORE INSERT OR UPDATE OR DELETE ON public.milestone_progress_permissions
    FOR EACH ROW EXECUTE FUNCTION guard_pending_project_mutation();
  DROP TRIGGER IF EXISTS guard_pending_project_mutation ON public.milestone_progress_request_decisions;
  CREATE TRIGGER guard_pending_project_mutation
    BEFORE INSERT OR UPDATE OR DELETE ON public.milestone_progress_request_decisions
    FOR EACH ROW EXECUTE FUNCTION guard_pending_project_mutation();
END;
$$;

COMMIT;

-- End of 2026-12-13-milestone-progress-permissions.sql
