-- Activity reopening, certified-progress deletion approval, and edit history.
-- Apply after 2026-12-23-task-report-events.sql.

BEGIN;

CREATE TABLE IF NOT EXISTS activity_lifecycle_requests (
  id                    BIGSERIAL PRIMARY KEY,
  project_id            INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  activity_id           INTEGER REFERENCES planning_execution(id) ON DELETE SET NULL,
  request_type          TEXT NOT NULL CHECK (request_type IN ('delete', 'reopen')),
  status                TEXT NOT NULL DEFAULT 'pending'
                          CHECK (status IN ('pending', 'approved', 'approved_notice', 'rejected', 'cancelled', 'completed')),
  requested_by_id       INTEGER NOT NULL,
  requested_by_role     TEXT NOT NULL
                          CHECK (requested_by_role IN ('Contractor', 'ContractorPM', 'Consultant', 'ConsultantPM', 'Client', 'ClientPM')),
  request_note          TEXT NOT NULL CHECK (BTRIM(request_note) <> ''),
  consultant_note_html  TEXT,
  decided_by_id         INTEGER,
  decided_by_role       TEXT CHECK (decided_by_role IS NULL OR decided_by_role IN ('Consultant', 'ConsultantPM')),
  decision_note         TEXT,
  requested_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  decided_at            TIMESTAMPTZ,
  scheduled_at          TIMESTAMPTZ,
  completed_at          TIMESTAMPTZ,
  CHECK (
    (status = 'pending' AND decided_by_id IS NULL AND decided_by_role IS NULL AND decided_at IS NULL)
    OR (status <> 'pending' AND decided_by_id IS NOT NULL AND decided_by_role IS NOT NULL AND decided_at IS NOT NULL)
  ),
  CHECK (status <> 'approved_notice' OR (request_type = 'delete' AND scheduled_at IS NOT NULL)),
  CHECK (
    (status IN ('cancelled', 'completed') AND completed_at IS NOT NULL)
    OR (status NOT IN ('cancelled', 'completed') AND completed_at IS NULL)
  )
);

CREATE TABLE IF NOT EXISTS activity_lifecycle_request_attachments (
  id              BIGSERIAL PRIMARY KEY,
  project_id      INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  request_id      BIGINT NOT NULL REFERENCES activity_lifecycle_requests(id) ON DELETE CASCADE,
  file_name       TEXT NOT NULL,
  file_id         TEXT NOT NULL,
  file_url        TEXT NOT NULL,
  mime_type       TEXT,
  resource_type   TEXT NOT NULL DEFAULT 'raw',
  uploaded_by_id  INTEGER NOT NULL,
  uploaded_by_role TEXT NOT NULL
                    CHECK (uploaded_by_role IN ('Contractor', 'ContractorPM')),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_activity_lifecycle_request_attachments
  ON activity_lifecycle_request_attachments (project_id, request_id, created_at, id);

CREATE UNIQUE INDEX IF NOT EXISTS ux_activity_lifecycle_active_request
  ON activity_lifecycle_requests (activity_id, request_type)
  WHERE status IN ('pending', 'approved_notice');
CREATE INDEX IF NOT EXISTS idx_activity_lifecycle_project_status
  ON activity_lifecycle_requests (project_id, status, requested_at DESC);
CREATE INDEX IF NOT EXISTS idx_activity_lifecycle_due_delete
  ON activity_lifecycle_requests (scheduled_at)
  WHERE request_type = 'delete' AND status = 'approved_notice';

CREATE TABLE IF NOT EXISTS activity_change_history (
  id              BIGSERIAL PRIMARY KEY,
  project_id      INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  activity_id     INTEGER REFERENCES planning_execution(id) ON DELETE SET NULL,
  request_id      BIGINT REFERENCES activity_lifecycle_requests(id) ON DELETE SET NULL,
  action          TEXT NOT NULL CHECK (action IN ('edited', 'reopened')),
  actor_id        INTEGER NOT NULL,
  actor_role      TEXT NOT NULL
                    CHECK (actor_role IN ('Contractor', 'ContractorPM', 'Consultant', 'ConsultantPM', 'Client', 'ClientPM')),
  before_state    JSONB,
  after_state     JSONB,
  note_html       TEXT,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_activity_change_history_activity
  ON activity_change_history (activity_id, created_at DESC);

CREATE OR REPLACE FUNCTION public.activity_lifecycle_identity_exists(p_role TEXT, p_id INTEGER)
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT CASE p_role
    WHEN 'Contractor' THEN EXISTS (SELECT 1 FROM public.contractors WHERE id = p_id)
    WHEN 'ContractorPM' THEN EXISTS (SELECT 1 FROM public.contractor_project_managers WHERE id = p_id)
    WHEN 'Consultant' THEN EXISTS (SELECT 1 FROM public.consultants WHERE id = p_id)
    WHEN 'ConsultantPM' THEN EXISTS (SELECT 1 FROM public.consultant_project_managers WHERE id = p_id)
    WHEN 'Client' THEN EXISTS (SELECT 1 FROM public.clients WHERE id = p_id)
    WHEN 'ClientPM' THEN EXISTS (SELECT 1 FROM public.client_project_managers WHERE id = p_id)
    ELSE FALSE
  END
$$;

CREATE OR REPLACE FUNCTION public.guard_activity_lifecycle_request()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  activity_project_id INTEGER;
  activity_side TEXT;
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF pg_trigger_depth() <= 1 THEN
      RAISE EXCEPTION 'Activity lifecycle requests may only be removed with their parent activity or project';
    END IF;
    RETURN OLD;
  END IF;

  IF TG_OP = 'UPDATE' AND OLD.activity_id IS NOT NULL AND NEW.activity_id IS NULL
     AND pg_trigger_depth() > 1 THEN
    RETURN NEW;
  END IF;
  IF NEW.activity_id IS NULL THEN
    RAISE EXCEPTION 'A lifecycle request must reference an activity';
  END IF;

  SELECT project_id, side INTO activity_project_id, activity_side
    FROM public.planning_execution WHERE id = NEW.activity_id;
  IF activity_project_id IS NULL OR activity_project_id <> NEW.project_id THEN
    RAISE EXCEPTION 'Lifecycle request project does not match its activity';
  END IF;
  IF activity_side NOT IN ('Contractor', 'Consultant', 'Client') THEN
    RAISE EXCEPTION 'Lifecycle activity has an invalid project side';
  END IF;
  IF NOT public.activity_lifecycle_identity_exists(NEW.requested_by_role, NEW.requested_by_id) THEN
    RAISE EXCEPTION 'Lifecycle requester does not match a valid project identity';
  END IF;
  IF activity_side = 'Contractor' AND NEW.requested_by_role NOT IN ('Contractor', 'ContractorPM')
     OR activity_side = 'Consultant' AND NEW.requested_by_role NOT IN ('Consultant', 'ConsultantPM')
     OR activity_side = 'Client' AND NEW.requested_by_role NOT IN ('Client', 'ClientPM') THEN
    RAISE EXCEPTION 'Lifecycle requester role does not match the activity side';
  END IF;
  IF NEW.request_type = 'reopen' AND NEW.requested_by_role NOT IN ('Contractor', 'ContractorPM') THEN
    RAISE EXCEPTION 'Only contractor-side identities may request reopening';
  END IF;

  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'pending' OR NEW.decided_by_id IS NOT NULL
       OR NEW.decided_by_role IS NOT NULL OR NEW.decided_at IS NOT NULL THEN
      RAISE EXCEPTION 'Lifecycle requests must be created pending and undecided';
    END IF;
    RETURN NEW;
  END IF;

  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.project_id IS DISTINCT FROM OLD.project_id
     OR NEW.activity_id IS DISTINCT FROM OLD.activity_id
     OR NEW.request_type IS DISTINCT FROM OLD.request_type
     OR NEW.requested_by_id IS DISTINCT FROM OLD.requested_by_id
     OR NEW.requested_by_role IS DISTINCT FROM OLD.requested_by_role
     OR NEW.request_note IS DISTINCT FROM OLD.request_note
     OR NEW.requested_at IS DISTINCT FROM OLD.requested_at THEN
    RAISE EXCEPTION 'Lifecycle request identity and original request are immutable';
  END IF;
  IF OLD.status = 'pending' THEN
    IF NEW.status NOT IN ('approved', 'approved_notice', 'rejected') THEN
      RAISE EXCEPTION 'Invalid lifecycle request decision transition';
    END IF;
    IF NEW.request_type = 'delete' AND NEW.status NOT IN ('approved_notice', 'rejected')
       OR NEW.request_type = 'reopen' AND NEW.status NOT IN ('approved', 'rejected') THEN
      RAISE EXCEPTION 'Lifecycle decision status does not match the request type';
    END IF;
    IF NEW.decided_by_role NOT IN ('Consultant', 'ConsultantPM')
       OR NOT public.activity_lifecycle_identity_exists(NEW.decided_by_role, NEW.decided_by_id)
       OR NEW.decided_at IS NULL THEN
      RAISE EXCEPTION 'Lifecycle decisions require a valid consultant identity and timestamp';
    END IF;
    IF NEW.request_type = 'delete' AND NEW.status = 'approved_notice' THEN
      NEW.scheduled_at := NEW.decided_at + INTERVAL '3 days';
    ELSIF NEW.scheduled_at IS NOT NULL THEN
      RAISE EXCEPTION 'Only approved deletion requests may have a notice deadline';
    END IF;
    IF NEW.completed_at IS NOT NULL THEN
      RAISE EXCEPTION 'Newly decided lifecycle requests cannot be marked completed';
    END IF;
    IF NEW.request_type = 'reopen' AND NEW.status = 'approved'
       AND NULLIF(BTRIM(COALESCE(NEW.consultant_note_html, '')), '') IS NULL THEN
      RAISE EXCEPTION 'Approved reopening requests require consultant instructions';
    END IF;
  ELSIF OLD.status = 'approved_notice' THEN
    IF NEW.status NOT IN ('cancelled', 'completed')
       OR NEW.completed_at IS NULL
       OR NEW.decided_by_id IS DISTINCT FROM OLD.decided_by_id
       OR NEW.decided_by_role IS DISTINCT FROM OLD.decided_by_role
       OR NEW.decided_at IS DISTINCT FROM OLD.decided_at
       OR NEW.scheduled_at IS DISTINCT FROM OLD.scheduled_at
       OR NEW.decision_note IS DISTINCT FROM OLD.decision_note
       OR NEW.consultant_note_html IS DISTINCT FROM OLD.consultant_note_html THEN
      RAISE EXCEPTION 'Invalid approved deletion notice transition';
    END IF;
  ELSE
    RAISE EXCEPTION 'Decided lifecycle requests cannot be changed';
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.guard_activity_change_history()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  activity_project_id INTEGER;
  request_project_id INTEGER;
  request_activity_id INTEGER;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    IF pg_trigger_depth() <= 1 THEN
      RAISE EXCEPTION 'Activity change history is immutable';
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
  END IF;

  IF NEW.activity_id IS NULL THEN
    RAISE EXCEPTION 'New activity history entries must reference an activity';
  END IF;
  SELECT project_id INTO activity_project_id
    FROM public.planning_execution WHERE id = NEW.activity_id;
  IF activity_project_id IS NULL OR activity_project_id <> NEW.project_id THEN
    RAISE EXCEPTION 'Activity history project does not match its activity';
  END IF;
  IF NOT public.activity_lifecycle_identity_exists(NEW.actor_role, NEW.actor_id) THEN
    RAISE EXCEPTION 'Activity history actor does not match a valid project identity';
  END IF;
  IF NEW.request_id IS NOT NULL THEN
    SELECT project_id, activity_id INTO request_project_id, request_activity_id
      FROM public.activity_lifecycle_requests WHERE id = NEW.request_id;
    IF request_project_id IS DISTINCT FROM NEW.project_id
       OR request_activity_id IS DISTINCT FROM NEW.activity_id THEN
      RAISE EXCEPTION 'Activity history request does not match its activity and project';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.guard_activity_lifecycle_request_attachment()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  request_project_id INTEGER;
  requester_id INTEGER;
  requester_role TEXT;
  request_type TEXT;
  request_status TEXT;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    IF pg_trigger_depth() <= 1 THEN
      RAISE EXCEPTION 'Reopening request evidence is immutable';
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
  END IF;

  SELECT r.project_id, r.requested_by_id, r.requested_by_role, r.request_type, r.status
    INTO request_project_id, requester_id, requester_role, request_type, request_status
    FROM public.activity_lifecycle_requests AS r WHERE r.id = NEW.request_id;
  IF request_project_id IS DISTINCT FROM NEW.project_id
     OR requester_id IS DISTINCT FROM NEW.uploaded_by_id
     OR requester_role IS DISTINCT FROM NEW.uploaded_by_role
     OR request_type <> 'reopen'
     OR request_status <> 'pending'
     OR NOT public.activity_lifecycle_identity_exists(NEW.uploaded_by_role, NEW.uploaded_by_id) THEN
    RAISE EXCEPTION 'Reopening request evidence must be uploaded by its requester while pending';
  END IF;
  RETURN NEW;
END;
$$;

DO $$
BEGIN
  DROP TRIGGER IF EXISTS guard_pending_project_mutation ON public.activity_lifecycle_requests;
  CREATE TRIGGER guard_pending_project_mutation
    BEFORE INSERT OR UPDATE OR DELETE ON public.activity_lifecycle_requests
    FOR EACH ROW EXECUTE FUNCTION guard_pending_project_mutation();
  DROP TRIGGER IF EXISTS guard_pending_project_mutation ON public.activity_change_history;
  CREATE TRIGGER guard_pending_project_mutation
    BEFORE INSERT OR UPDATE OR DELETE ON public.activity_change_history
    FOR EACH ROW EXECUTE FUNCTION guard_pending_project_mutation();
  DROP TRIGGER IF EXISTS guard_pending_project_mutation ON public.activity_lifecycle_request_attachments;
  CREATE TRIGGER guard_pending_project_mutation
    BEFORE INSERT OR UPDATE OR DELETE ON public.activity_lifecycle_request_attachments
    FOR EACH ROW EXECUTE FUNCTION guard_pending_project_mutation();
  DROP TRIGGER IF EXISTS guard_activity_lifecycle_request ON public.activity_lifecycle_requests;
  CREATE TRIGGER guard_activity_lifecycle_request
    BEFORE INSERT OR UPDATE OR DELETE ON public.activity_lifecycle_requests
    FOR EACH ROW EXECUTE FUNCTION public.guard_activity_lifecycle_request();
  DROP TRIGGER IF EXISTS guard_activity_change_history ON public.activity_change_history;
  CREATE TRIGGER guard_activity_change_history
    BEFORE INSERT OR UPDATE OR DELETE ON public.activity_change_history
    FOR EACH ROW EXECUTE FUNCTION public.guard_activity_change_history();
  DROP TRIGGER IF EXISTS guard_activity_lifecycle_request_attachment ON public.activity_lifecycle_request_attachments;
  CREATE TRIGGER guard_activity_lifecycle_request_attachment
    BEFORE INSERT OR UPDATE OR DELETE ON public.activity_lifecycle_request_attachments
    FOR EACH ROW EXECUTE FUNCTION public.guard_activity_lifecycle_request_attachment();
END;
$$;

-- The browser uses the custom Node.js authentication flow, not Supabase JWT policies.
-- Leave these tables with no API-role policies and keep the trusted backend DB role
-- responsible for access; verify that role bypasses RLS before deploying this migration.
ALTER TABLE public.activity_lifecycle_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.activity_change_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.activity_lifecycle_request_attachments ENABLE ROW LEVEL SECURITY;

REVOKE ALL PRIVILEGES ON TABLE public.activity_lifecycle_requests,
  public.activity_change_history, public.activity_lifecycle_request_attachments FROM PUBLIC;
REVOKE ALL PRIVILEGES ON SEQUENCE public.activity_lifecycle_requests_id_seq,
  public.activity_change_history_id_seq, public.activity_lifecycle_request_attachments_id_seq FROM PUBLIC;

DO $$
DECLARE
  api_role TEXT;
BEGIN
  FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated'] LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = api_role) THEN
      EXECUTE format(
        'REVOKE ALL PRIVILEGES ON TABLE public.activity_lifecycle_requests, public.activity_change_history, public.activity_lifecycle_request_attachments FROM %I',
        api_role);
      EXECUTE format(
        'REVOKE ALL PRIVILEGES ON SEQUENCE public.activity_lifecycle_requests_id_seq, public.activity_change_history_id_seq, public.activity_lifecycle_request_attachments_id_seq FROM %I',
        api_role);
      EXECUTE format('REVOKE EXECUTE ON FUNCTION public.activity_lifecycle_identity_exists(TEXT, INTEGER) FROM %I', api_role);
      EXECUTE format('REVOKE EXECUTE ON FUNCTION public.guard_activity_lifecycle_request() FROM %I', api_role);
      EXECUTE format('REVOKE EXECUTE ON FUNCTION public.guard_activity_change_history() FROM %I', api_role);
      EXECUTE format('REVOKE EXECUTE ON FUNCTION public.guard_activity_lifecycle_request_attachment() FROM %I', api_role);
    END IF;
  END LOOP;
END;
$$;

REVOKE EXECUTE ON FUNCTION public.activity_lifecycle_identity_exists(TEXT, INTEGER) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.guard_activity_lifecycle_request() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.guard_activity_change_history() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.guard_activity_lifecycle_request_attachment() FROM PUBLIC;

COMMIT;
