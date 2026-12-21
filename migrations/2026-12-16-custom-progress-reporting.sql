ALTER TABLE planning_execution
  ADD COLUMN IF NOT EXISTS report_mode text NOT NULL DEFAULT 'system',
  ADD COLUMN IF NOT EXISTS report_template_name text,
  ADD COLUMN IF NOT EXISTS report_template_id text,
  ADD COLUMN IF NOT EXISTS report_template_url text;

ALTER TABLE workspace_work_center
  ADD COLUMN IF NOT EXISTS report_mode text NOT NULL DEFAULT 'inherit',
  ADD COLUMN IF NOT EXISTS report_template_name text,
  ADD COLUMN IF NOT EXISTS report_template_id text,
  ADD COLUMN IF NOT EXISTS report_template_url text;

UPDATE workspace_work_center
SET report_mode = 'system'
WHERE activity_id IS NULL AND report_mode = 'inherit';

ALTER TABLE planning_execution
  ADD CONSTRAINT planning_execution_report_mode_check
  CHECK (report_mode IN ('system', 'pdf'));

ALTER TABLE workspace_work_center
  ADD CONSTRAINT workspace_work_center_report_mode_check
  CHECK (report_mode IN ('inherit', 'system', 'pdf'));
