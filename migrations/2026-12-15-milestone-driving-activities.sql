BEGIN;

-- A contractor activity counts toward a milestone only while it is linked to one.
DROP INDEX IF EXISTS idx_pe_driving_milestone;
ALTER TABLE planning_execution DROP COLUMN IF EXISTS drives_milestone;
ALTER TABLE planning_execution
  ADD COLUMN drives_milestone BOOLEAN GENERATED ALWAYS AS (
    side = 'Contractor'
    AND (baseline_milestone_id IS NOT NULL OR additional_milestone_id IS NOT NULL)
  ) STORED;

CREATE INDEX IF NOT EXISTS idx_pe_driving_milestone
  ON planning_execution (baseline_milestone_id, additional_milestone_id)
  WHERE drives_milestone;

COMMIT;
