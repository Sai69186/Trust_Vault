-- Up Migration

-- Users table:
-- - UUID primary key prevents sequential ID enumeration attacks.
-- - Case-insensitive unique index on LOWER(email) prevents duplicate accounts like Alice@x.com vs alice@x.com.
-- - CHECK constraint restricts role strictly to ('user', 'admin'); signup always defaults to 'user'
--   so admins can only be provisioned via server/scripts/create-admin.js (Rule 8).
CREATE TABLE users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  username TEXT UNIQUE NOT NULL,
  email TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX idx_users_email_lower ON users (LOWER(email));

-- Session table matching connect-pg-simple's required schema (OIDS clause omitted for PG 12+ compatibility).
-- Creating this table in migrations avoids granting runtime DDL permissions to the app DB user.
CREATE TABLE "session" (
  "sid" varchar NOT NULL COLLATE "default",
  "sess" json NOT NULL,
  "expire" timestamp(6) NOT NULL
);

ALTER TABLE "session"
  ADD CONSTRAINT "session_pkey" PRIMARY KEY ("sid") NOT DEFERRABLE INITIALLY IMMEDIATE;

CREATE INDEX "IDX_session_expire" ON "session" ("expire");

-- Login attempts table for brute-force / credential-stuffing rate limiting and forensics.
-- Stores both username and client IP (PostgreSQL INET) with composite time-range indexes.
CREATE TABLE login_attempts (
  id BIGSERIAL PRIMARY KEY,
  username TEXT,
  ip INET,
  succeeded BOOLEAN NOT NULL,
  attempted_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_login_attempts_username_attempted_at
  ON login_attempts (username, attempted_at);

CREATE INDEX idx_login_attempts_ip_attempted_at
  ON login_attempts (ip, attempted_at);

-- Down Migration

DROP INDEX IF EXISTS idx_login_attempts_ip_attempted_at;
DROP INDEX IF EXISTS idx_login_attempts_username_attempted_at;
DROP TABLE IF EXISTS login_attempts;

DROP INDEX IF EXISTS "IDX_session_expire";
DROP TABLE IF EXISTS "session";

DROP INDEX IF EXISTS idx_users_email_lower;
DROP TABLE IF EXISTS users;
