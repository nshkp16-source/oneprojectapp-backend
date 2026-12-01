-- Control & Reports keeps its own folder name for a shared document.
-- A leader can file a document under a different folder in Control & Reports when sharing it;
-- the folder in Document & Approval (documents.category) is not changed.
-- Apply after 2026-10-30-document-folders.sql.
-- Safe to run more than once. server.js also does this on startup;
-- run this file yourself if the app's database user cannot alter tables.

BEGIN;

-- NULL means "same folder as Document & Approval" (older documents and documents added directly to Control & Reports).
ALTER TABLE documents ADD COLUMN IF NOT EXISTS cr_folder TEXT;

COMMIT;

-- OPTIONAL, run once if you want documents that were shared before this change to keep their
-- Control & Reports folder when someone renames the folder in Document & Approval:
--   UPDATE documents SET cr_folder = category WHERE is_shared = true AND cr_folder IS NULL;

-- End of 2026-11-22-control-reports-folder.sql
