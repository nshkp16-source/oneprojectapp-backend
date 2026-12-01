BEGIN;

ALTER TABLE work_center_report_attachments
  ALTER COLUMN attachment_type SET DEFAULT 'general';

ALTER TABLE work_center_report_attachments
  DROP CONSTRAINT IF EXISTS work_center_report_attachments_type_check;

ALTER TABLE work_center_report_attachments
  ADD CONSTRAINT work_center_report_attachments_type_check
  CHECK (attachment_type IN (
    'general', 'site_photos', 'daily_progress', 'materials_delivery', 'equipment',
    'manpower', 'quality_test', 'inspection_hold_point', 'issue_delay', 'other'
  ));

COMMIT;
