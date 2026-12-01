-- Speeds up project-scoped record pages and notice lookups.
-- Run each statement outside a transaction; CONCURRENTLY avoids blocking writes.
CREATE INDEX CONCURRENTLY IF NOT EXISTS contractual_records_project_issued_id_idx
  ON contractual_records (project_id, issued_date DESC, id DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS administrative_records_project_issued_id_idx
  ON administrative_records (project_id, issued_date DESC, id DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS safety_records_project_issued_id_idx
  ON safety_records (project_id, issued_date DESC, id DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS operational_records_project_issued_id_idx
  ON operational_records (project_id, issued_date DESC, id DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS financial_records_project_issued_id_idx
  ON financial_records (project_id, issued_date DESC, id DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS contractual_records_project_notice_idx
  ON contractual_records (project_id, notice_tied_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS administrative_records_project_notice_idx
  ON administrative_records (project_id, notice_tied_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS safety_records_project_notice_idx
  ON safety_records (project_id, notice_tied_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS operational_records_project_notice_idx
  ON operational_records (project_id, notice_tied_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS financial_records_project_notice_idx
  ON financial_records (project_id, notice_tied_id);
