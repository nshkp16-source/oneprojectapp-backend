-- Supporting files for consultant milestone breakdown requests.
-- Apply after 2026-11-02-verification-and-milestone-link.sql.

BEGIN;

CREATE TABLE IF NOT EXISTS public.milestone_breakdown_request_attachments (
  id               BIGSERIAL PRIMARY KEY,
  project_id       INTEGER NOT NULL REFERENCES public.projects(id) ON DELETE CASCADE,
  request_id       BIGINT NOT NULL REFERENCES public.milestone_breakdown_requests(id) ON DELETE CASCADE,
  file_name        TEXT NOT NULL,
  file_id          TEXT NOT NULL,
  file_url         TEXT NOT NULL,
  mime_type        TEXT,
  resource_type    TEXT NOT NULL DEFAULT 'raw',
  uploaded_by_id   INTEGER NOT NULL,
  uploaded_by_role TEXT NOT NULL CHECK (uploaded_by_role IN ('Consultant', 'ConsultantPM')),
  created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_milestone_breakdown_request_attachments
  ON public.milestone_breakdown_request_attachments (project_id, request_id, created_at, id);

CREATE OR REPLACE FUNCTION public.guard_milestone_breakdown_request_attachment()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  request_project_id INTEGER;
  requester_id INTEGER;
  requester_role TEXT;
  request_status TEXT;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    IF pg_trigger_depth() <= 1 THEN
      RAISE EXCEPTION 'Milestone breakdown request attachments are immutable';
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
  END IF;

  SELECT project_id, requested_by_id, requested_by_role, status
    INTO request_project_id, requester_id, requester_role, request_status
    FROM public.milestone_breakdown_requests
    WHERE id = NEW.request_id;
  IF request_project_id IS DISTINCT FROM NEW.project_id
     OR requester_id IS DISTINCT FROM NEW.uploaded_by_id
     OR requester_role IS DISTINCT FROM NEW.uploaded_by_role
     OR request_status IS DISTINCT FROM 'open' THEN
    RAISE EXCEPTION 'Breakdown request attachments must be uploaded by its requester while open';
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS guard_pending_project_mutation ON public.milestone_breakdown_request_attachments;
CREATE TRIGGER guard_pending_project_mutation
  BEFORE INSERT OR UPDATE OR DELETE ON public.milestone_breakdown_request_attachments
  FOR EACH ROW EXECUTE FUNCTION public.guard_pending_project_mutation();

DROP TRIGGER IF EXISTS guard_milestone_breakdown_request_attachment ON public.milestone_breakdown_request_attachments;
CREATE TRIGGER guard_milestone_breakdown_request_attachment
  BEFORE INSERT OR UPDATE OR DELETE ON public.milestone_breakdown_request_attachments
  FOR EACH ROW EXECUTE FUNCTION public.guard_milestone_breakdown_request_attachment();

ALTER TABLE public.milestone_breakdown_request_attachments ENABLE ROW LEVEL SECURITY;
REVOKE ALL PRIVILEGES ON TABLE public.milestone_breakdown_request_attachments FROM PUBLIC;
REVOKE ALL PRIVILEGES ON SEQUENCE public.milestone_breakdown_request_attachments_id_seq FROM PUBLIC;

DO $$
DECLARE
  api_role TEXT;
BEGIN
  FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated'] LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = api_role) THEN
      EXECUTE format('REVOKE ALL PRIVILEGES ON TABLE public.milestone_breakdown_request_attachments FROM %I', api_role);
      EXECUTE format('REVOKE ALL PRIVILEGES ON SEQUENCE public.milestone_breakdown_request_attachments_id_seq FROM %I', api_role);
      EXECUTE format('REVOKE EXECUTE ON FUNCTION public.guard_milestone_breakdown_request_attachment() FROM %I', api_role);
    END IF;
  END LOOP;
END;
$$;

REVOKE EXECUTE ON FUNCTION public.guard_milestone_breakdown_request_attachment() FROM PUBLIC;

COMMIT;
