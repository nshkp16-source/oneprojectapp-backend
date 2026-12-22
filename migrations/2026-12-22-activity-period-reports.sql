-- Apply after 2026-12-15-activity-custom-reports.sql.
-- Period narrative fields are returned only to members of the activity-owning side.
BEGIN;

CREATE TABLE IF NOT EXISTS activity_period_reports (
  id                            BIGSERIAL PRIMARY KEY,
  project_id                    INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  activity_id                   INTEGER NOT NULL REFERENCES planning_execution(id) ON DELETE CASCADE,
  period_from                   DATE NOT NULL,
  period_to                     DATE NOT NULL CHECK (period_to >= period_from),
  summary                       TEXT NOT NULL DEFAULT '' CHECK (char_length(summary) <= 4000),
  delivered                     TEXT NOT NULL DEFAULT '' CHECK (char_length(delivered) <= 4000),
  incidents                     TEXT NOT NULL DEFAULT '' CHECK (char_length(incidents) <= 4000),
  recovery                      TEXT NOT NULL DEFAULT '' CHECK (char_length(recovery) <= 4000),
  changes                       TEXT NOT NULL DEFAULT '' CHECK (char_length(changes) <= 4000),
  next_plan                     TEXT NOT NULL DEFAULT '' CHECK (char_length(next_plan) <= 4000),
  updated_by                    INTEGER NOT NULL,
  updated_by_role               TEXT NOT NULL CHECK (updated_by_role IN ('Contractor','ContractorPM','Consultant','ConsultantPM')),
  updated_by_contractor_id      INTEGER REFERENCES contractors(id),
  updated_by_contractor_pm_id  INTEGER REFERENCES contractor_project_managers(id),
  updated_by_consultant_id     INTEGER REFERENCES consultants(id),
  updated_by_consultant_pm_id  INTEGER REFERENCES consultant_project_managers(id),
  updated_at                    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT activity_period_reports_actor_check CHECK (
    (updated_by_role = 'Contractor' AND updated_by_contractor_id = updated_by
      AND updated_by_contractor_pm_id IS NULL AND updated_by_consultant_id IS NULL
      AND updated_by_consultant_pm_id IS NULL)
    OR (updated_by_role = 'ContractorPM' AND updated_by_contractor_pm_id = updated_by
      AND updated_by_contractor_id IS NULL AND updated_by_consultant_id IS NULL
      AND updated_by_consultant_pm_id IS NULL)
    OR (updated_by_role = 'Consultant' AND updated_by_consultant_id = updated_by
      AND updated_by_contractor_id IS NULL AND updated_by_contractor_pm_id IS NULL
      AND updated_by_consultant_pm_id IS NULL)
    OR (updated_by_role = 'ConsultantPM' AND updated_by_consultant_pm_id = updated_by
      AND updated_by_contractor_id IS NULL AND updated_by_contractor_pm_id IS NULL
      AND updated_by_consultant_id IS NULL)
  ),
  UNIQUE (activity_id, period_from, period_to)
);

CREATE INDEX IF NOT EXISTS idx_activity_period_reports_project
  ON activity_period_reports (project_id, activity_id, period_from, period_to);

COMMIT;
