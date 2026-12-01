-- Activity report: certification note and number, frozen report copy, site conditions on the daily
-- task report, structured planned resources, and photos tied to a certification.
-- Idempotent: safe to run more than once. Apply after 2026-11-11 migrations.

-- 1. Certification note, certificate number, frozen report
ALTER TABLE activity_verifications
  ADD COLUMN IF NOT EXISTS certification_note TEXT,
  ADD COLUMN IF NOT EXISTS certificate_no     INTEGER,
  ADD COLUMN IF NOT EXISTS report_snapshot    JSONB;
CREATE UNIQUE INDEX IF NOT EXISTS ux_av_certificate
  ON activity_verifications (activity_id, certificate_no) WHERE certificate_no IS NOT NULL;

-- Number the certificates already issued, oldest first, per activity.
UPDATE activity_verifications av
   SET certificate_no = n.rn
  FROM (
    SELECT id, ROW_NUMBER() OVER (PARTITION BY activity_id ORDER BY decided_at, id)::int AS rn
      FROM activity_verifications
     WHERE status IN ('verified', 'verified_with_changes')
  ) n
 WHERE av.id = n.id AND av.certificate_no IS NULL;

-- 2. Site conditions on the daily task report (all optional).
--    Delay cause, note and days already exist (2026-11-07-work-center-task-card.sql) and are reused as they are.
ALTER TABLE workspace_work_center_progress
  ADD COLUMN IF NOT EXISTS weather     TEXT,
  ADD COLUMN IF NOT EXISTS safety_note TEXT,
  ADD COLUMN IF NOT EXISTS next_plan   TEXT;

-- 3. Planned resources (structured), per activity and optionally per task
CREATE TABLE IF NOT EXISTS planned_resources (
  id               BIGSERIAL PRIMARY KEY,
  project_id       INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  activity_id      INTEGER NOT NULL REFERENCES planning_execution(id) ON DELETE CASCADE,
  task_id          INTEGER REFERENCES workspace_work_center(id) ON DELETE CASCADE,
  resource_type    TEXT NOT NULL CHECK (resource_type IN ('manpower','equipment','material')),
  name             TEXT NOT NULL,
  planned_quantity NUMERIC(14,3),
  unit             TEXT,
  planned_hours    NUMERIC(10,2),
  created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_planned_resources_activity ON planned_resources (activity_id);

-- Link what was used to what was planned
ALTER TABLE work_center_report_resources
  ADD COLUMN IF NOT EXISTS planned_resource_id BIGINT REFERENCES planned_resources(id) ON DELETE SET NULL;

-- 4. Certification photos (optional) are kept with the milestone Site photos
ALTER TABLE milestone_photos
  ADD COLUMN IF NOT EXISTS verification_id BIGINT REFERENCES activity_verifications(id) ON DELETE SET NULL;
