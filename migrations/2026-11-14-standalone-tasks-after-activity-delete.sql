-- Preserve task-owned planned resources when their activity is removed.
-- Apply after 2026-11-05-standalone-work-center-tasks.sql and 2026-11-12-activity-report.sql.

BEGIN;

ALTER TABLE planned_resources
  ALTER COLUMN activity_id DROP NOT NULL;

ALTER TABLE planned_resources
  DROP CONSTRAINT IF EXISTS planned_resources_activity_id_fkey;

ALTER TABLE planned_resources
  ADD CONSTRAINT planned_resources_activity_id_fkey
  FOREIGN KEY (activity_id) REFERENCES planning_execution(id) ON DELETE SET NULL;

COMMIT;
