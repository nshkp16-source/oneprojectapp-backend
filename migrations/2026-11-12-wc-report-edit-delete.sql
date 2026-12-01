-- Allow a reporter to replace or delete only pending and rejected reports.
-- Approved and voided reports remain immutable project records.
-- Safe to run more than once.

BEGIN;

ALTER TABLE workspace_work_center_progress
  ADD COLUMN IF NOT EXISTS attachment_resource_type TEXT NOT NULL DEFAULT 'raw';
ALTER TABLE work_center_report_photos
  ADD COLUMN IF NOT EXISTS resource_type TEXT NOT NULL DEFAULT 'image';
ALTER TABLE work_center_report_attachments
  ADD COLUMN IF NOT EXISTS resource_type TEXT NOT NULL DEFAULT 'raw';
ALTER TABLE work_center_report_photos
  ALTER COLUMN resource_type SET DEFAULT 'image';

UPDATE workspace_work_center_progress
SET attachment_resource_type = CASE
  WHEN lower(COALESCE(attachment_url, '')) ~ '\.(jpg|jpeg|png|gif|webp|bmp|tif|tiff)([?#].*)?$' THEN 'image'
  ELSE 'raw'
END
WHERE attachment_id IS NOT NULL AND attachment_resource_type = 'raw';
UPDATE work_center_report_photos SET resource_type = 'image' WHERE resource_type = 'raw';
UPDATE work_center_report_attachments
SET resource_type = CASE WHEN mime_type LIKE 'image/%' THEN 'image' ELSE 'raw' END
WHERE resource_type = 'raw';

CREATE OR REPLACE FUNCTION lock_approved_progress()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF current_setting('app.project_deletion_purge', true) = 'on' THEN
    IF TG_OP = 'DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
  END IF;

  IF OLD.validation_status = 'voided' THEN
    RAISE EXCEPTION 'A voided progress report is part of the project record and cannot be changed or deleted.'
      USING ERRCODE = '55000';
  END IF;

  IF OLD.validation_status = 'approved' THEN
    IF TG_OP = 'DELETE' THEN
      RAISE EXCEPTION 'Approved progress reports are part of the project record and cannot be deleted. Void the report with a reason instead.'
        USING ERRCODE = '55000';
    END IF;
    IF NEW.validation_status NOT IN ('approved', 'voided') THEN
      RAISE EXCEPTION 'An approved progress report cannot be rejected. Void it with a reason instead.'
        USING ERRCODE = '55000';
    END IF;
    IF NEW.task_id IS DISTINCT FROM OLD.task_id
       OR NEW.member_id IS DISTINCT FROM OLD.member_id
       OR NEW.report_date IS DISTINCT FROM OLD.report_date
       OR NEW.work_done IS DISTINCT FROM OLD.work_done
       OR NEW.progress_pct IS DISTINCT FROM OLD.progress_pct
       OR NEW.quantity_done IS DISTINCT FROM OLD.quantity_done
       OR NEW.quantity_failed IS DISTINCT FROM OLD.quantity_failed
       OR NEW.stage_id IS DISTINCT FROM OLD.stage_id THEN
      RAISE EXCEPTION 'Approved progress reports cannot be edited.'
        USING ERRCODE = '55000';
    END IF;
  ELSIF OLD.validation_status IN ('pending', 'rejected') THEN
    IF TG_OP = 'DELETE' THEN
      RETURN OLD;
    END IF;
    IF NEW.validation_status <> 'pending' THEN
      RAISE EXCEPTION 'A pending or rejected progress report can only be saved as pending.'
        USING ERRCODE = '55000';
    END IF;
    IF NEW.task_id IS DISTINCT FROM OLD.task_id
       OR NEW.member_id IS DISTINCT FROM OLD.member_id
       OR NEW.member_role IS DISTINCT FROM OLD.member_role THEN
      RAISE EXCEPTION 'A progress report cannot be moved to another task or reporter.'
        USING ERRCODE = '55000';
    END IF;
  ELSE
    RAISE EXCEPTION 'This progress report cannot be changed or deleted.'
      USING ERRCODE = '55000';
  END IF;

  IF TG_OP = 'DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
END;
$$;

COMMIT;
