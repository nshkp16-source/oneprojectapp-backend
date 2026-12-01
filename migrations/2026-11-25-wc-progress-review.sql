-- Allow the leader review route to approve or reject pending reports while keeping
-- ordinary report edits limited to pending status.
-- Apply after 2026-11-12-wc-report-edit-delete.sql.
-- Safe to run more than once.

BEGIN;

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
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    IF NEW.validation_status IS DISTINCT FROM 'pending'
       AND NOT (
         OLD.validation_status = 'pending'
         AND COALESCE(NEW.validation_status IN ('approved', 'rejected'), false)
         AND COALESCE(current_setting('app.work_center_progress_review', true), '') = 'on'
       ) THEN
      RAISE EXCEPTION 'A pending or rejected progress report cannot change status outside the leader review flow.'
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
