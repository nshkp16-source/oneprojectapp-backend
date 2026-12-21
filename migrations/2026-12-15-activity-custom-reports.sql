BEGIN;

CREATE TABLE IF NOT EXISTS activity_custom_reports (
  id BIGSERIAL PRIMARY KEY,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  activity_id INTEGER NOT NULL REFERENCES planning_execution(id) ON DELETE CASCADE,
  report_date DATE NOT NULL,
  progress_pct NUMERIC(5,2) CHECK (progress_pct IS NULL OR (progress_pct >= 0 AND progress_pct <= 100)),
  quantity_done NUMERIC(14,3),
  summary TEXT NOT NULL CHECK (char_length(btrim(summary)) BETWEEN 1 AND 2000),
  issues TEXT,
  share_with_consultant BOOLEAN NOT NULL DEFAULT TRUE,
  share_with_client BOOLEAN NOT NULL DEFAULT FALSE,
  file_name TEXT NOT NULL,
  file_id TEXT NOT NULL,
  file_url TEXT NOT NULL,
  mime_type TEXT NOT NULL DEFAULT 'application/pdf',
  resource_type TEXT NOT NULL DEFAULT 'raw',
  uploaded_by_id INTEGER NOT NULL,
  uploaded_by_role TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_activity_custom_reports_activity
  ON activity_custom_reports (activity_id, report_date DESC, id DESC);

COMMIT;
