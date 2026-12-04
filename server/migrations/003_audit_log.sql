-- Up Migration

-- Tamper-evident append-only audit log:
-- Defense in depth across 3 layers:
-- 1. Application layer: no UPDATE or DELETE code paths exist for audit_log anywhere in the app.
-- 2. Database trigger layer: audit_log_block_changes() stops raw SQL UPDATE, DELETE, or TRUNCATE
--    even if attempted directly through the app's DB user.
-- 3. Cryptographic layer: each row stores a SHA-256 hash chained to prev_hash, so tampering,
--    reordering, or deletion by a privileged user who bypasses/disables the trigger is detectable.

CREATE TABLE audit_log (
  id BIGSERIAL PRIMARY KEY,
  -- Set explicitly by application code and included in the SHA-256 hash payload.
  occurred_at TIMESTAMPTZ NOT NULL,
  -- Nullable only for `login_failed` when the attempted username does not exist.
  actor_id UUID NULL REFERENCES users(id) ON DELETE RESTRICT,
  -- Copied at write time so historical readability survives username changes.
  actor_username TEXT NULL,
  action TEXT NOT NULL CHECK (
    action IN (
      'upload',
      'share',
      'revoke',
      'view',
      'download',
      'delete',
      'login',
      'login_failed',
      'logout',
      'access_denied'
    )
  ),
  -- Soft deletes on `documents` preserve the parent row so ON DELETE RESTRICT never blocks app deletes.
  document_id UUID NULL REFERENCES documents(id) ON DELETE RESTRICT,
  target_user_id UUID NULL REFERENCES users(id),
  ip INET NULL,
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  prev_hash CHAR(64) NOT NULL,
  hash CHAR(64) NOT NULL UNIQUE
);

CREATE INDEX idx_audit_log_document_id_id ON audit_log (document_id, id);

CREATE OR REPLACE FUNCTION audit_log_block_changes()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_log_no_update_delete
BEFORE UPDATE OR DELETE ON audit_log
FOR EACH ROW
EXECUTE FUNCTION audit_log_block_changes();

CREATE TRIGGER audit_log_no_truncate
BEFORE TRUNCATE ON audit_log
FOR EACH STATEMENT
EXECUTE FUNCTION audit_log_block_changes();

-- Down Migration

DROP TRIGGER IF EXISTS audit_log_no_truncate ON audit_log;
DROP TRIGGER IF EXISTS audit_log_no_update_delete ON audit_log;
DROP FUNCTION IF EXISTS audit_log_block_changes();
DROP INDEX IF EXISTS idx_audit_log_document_id_id;
DROP TABLE IF EXISTS audit_log;
