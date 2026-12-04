-- Up Migration

-- Documents metadata table (separated from raw bytes in document_contents):
-- - UUID PK prevents sequential ID enumeration attacks.
-- - ON DELETE RESTRICT prevents hard-deleting a user while documents still reference them.
-- - deleted_at enables soft deletion so document identity/history remains intact for audits.
CREATE TABLE documents (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  title TEXT NOT NULL,
  original_filename TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  size_bytes INTEGER NOT NULL CHECK (size_bytes > 0),
  sha256 CHAR(64) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deleted_at TIMESTAMPTZ NULL
);

CREATE INDEX idx_documents_owner_id ON documents (owner_id);

-- Separate binary storage table so metadata listings and permission checks never read BYTEA blobs.
-- ON DELETE RESTRICT ensures file bytes cannot be wiped out out-of-band without handling the document record.
CREATE TABLE document_contents (
  document_id UUID PRIMARY KEY REFERENCES documents(id) ON DELETE RESTRICT,
  data BYTEA NOT NULL
);

-- Document sharing grants with soft revocation (revoked_at):
-- - Partial unique index enforces at most one active share per (document_id, user_id) while keeping revoked history.
-- - Partial index on (user_id) WHERE revoked_at IS NULL accelerates Shared With Me and authorize() lookups.
CREATE TABLE shares (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  document_id UUID NOT NULL REFERENCES documents(id),
  user_id UUID NOT NULL REFERENCES users(id),
  permission TEXT NOT NULL CHECK (permission IN ('view', 'download')),
  granted_by UUID NOT NULL REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  revoked_at TIMESTAMPTZ NULL
);

CREATE UNIQUE INDEX idx_shares_active_document_user
  ON shares (document_id, user_id)
  WHERE revoked_at IS NULL;

CREATE INDEX idx_shares_active_user_id
  ON shares (user_id)
  WHERE revoked_at IS NULL;

-- Down Migration

DROP INDEX IF EXISTS idx_shares_active_user_id;
DROP INDEX IF EXISTS idx_shares_active_document_user;
DROP TABLE IF EXISTS shares;

DROP TABLE IF EXISTS document_contents;

DROP INDEX IF EXISTS idx_documents_owner_id;
DROP TABLE IF EXISTS documents;
