-- Arrets upgrade: status history, who closed it, and soft delete.
-- server.js runs these statements itself at start-up (ensureArretSchema); this file is only for running them by hand.
-- Safe to re-run.
BEGIN;

ALTER TABLE arrets
  ADD COLUMN IF NOT EXISTS closed_at        TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS closed_by_id     INTEGER,
  ADD COLUMN IF NOT EXISTS closed_by_role   TEXT,
  ADD COLUMN IF NOT EXISTS closed_by_name   TEXT,
  ADD COLUMN IF NOT EXISTS resolution_note  TEXT,
  ADD COLUMN IF NOT EXISTS deleted_at       TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS deleted_by_id    INTEGER,
  ADD COLUMN IF NOT EXISTS deleted_by_role  TEXT,
  ADD COLUMN IF NOT EXISTS category          TEXT,
  ADD COLUMN IF NOT EXISTS work_affected     TEXT,
  ADD COLUMN IF NOT EXISTS effective_at      TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS resume_conditions TEXT;

CREATE TABLE IF NOT EXISTS arret_events (
  id          SERIAL PRIMARY KEY,
  arret_id    INTEGER NOT NULL REFERENCES arrets(id) ON DELETE CASCADE,
  project_id  INTEGER,
  actor_id    INTEGER,
  actor_role  TEXT,
  actor_name  TEXT,
  action      TEXT NOT NULL,
  detail      TEXT,
  created_at  TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_arret_events_arret ON arret_events (arret_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_arrets_project_active ON arrets (project_id) WHERE deleted_at IS NULL;

COMMIT;
