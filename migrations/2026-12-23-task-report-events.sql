-- Structured event details collected with system and custom task reports.
BEGIN;

ALTER TABLE workspace_work_center_progress
  ADD COLUMN IF NOT EXISTS site_events JSONB;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'wc_progress_site_events_array_check'
      AND conrelid = 'workspace_work_center_progress'::regclass
  ) THEN
    ALTER TABLE workspace_work_center_progress
      ADD CONSTRAINT wc_progress_site_events_array_check
      CHECK (site_events IS NULL OR jsonb_typeof(site_events) = 'array') NOT VALID;
  END IF;
END;
$$;

COMMIT;
