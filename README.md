# TrustVault

TrustVault is a security-focused document-sharing application built with React, Express 5, and PostgreSQL.
Users upload validated files, grant or immediately revoke per-user `view` or `download` access, and inspect an append-only audit trail.
All authentication, authorization, validation, and cryptographic audit chaining run server-side; the React UI is strictly for UX.

**Live Deployment URL:** `https://<your-trustvault-app>.onrender.com` *(replace with your deployed URL)*

---

## Features (Mapped to the 8 Core Flows)

1. **Authentication & Sessions (`/signup`, `/login`, `/logout`, `GET /api/auth/me`):** PostgreSQL-backed `httpOnly`, `sameSite=strict` session cookies (`tv.sid`), synchronizer-token CSRF protection, session ID regeneration on login, and 5-failure/15-minute brute-force rate limiting.
2. **Validated Document Upload (`/upload` → `POST /api/documents`):** Allowlisted extensions (`.pdf`, `.png`, `.jpg`, `.jpeg`, `.txt`, `.docx`), `file-type` magic-byte checks, UTF-8 / NUL-byte checks for `.txt`, filename sanitization, size limits, and PostgreSQL `BYTEA` storage (files never touch disk or static folders).
3. **Owner & Shared Listings (`My documents` → `GET /api/documents/mine`, `Shared with me` → `GET /api/documents/shared`):** SQL-filtered lists of non-deleted owned documents (with active `share_count`) and non-deleted documents actively shared with the user.
4. **Permission-Gated Viewing & Downloading (`GET /api/documents/:id`, `/view`, `/download`):** Serves inline view (`view` or `download` share, or owner/admin) and attachment download (`download` share, or owner/admin) with `Cache-Control: no-store, private`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy: sandbox; default-src 'none'`.
5. **Owner-Only Sharing (`POST /api/documents/:id/shares`):** Allows document owners (or admins) to grant `view` or `download` access by username or email, or update an existing active share's permission in a transaction.
6. **Immediate Share Revocation (`DELETE /api/documents/:id/shares/:shareId`):** Sets `revoked_at = NOW()` scoped to the document ID; subsequent requests on open sessions or bookmarked URLs immediately return `404`.
7. **Soft Delete (`DELETE /api/documents/:id`):** Marks `deleted_at = NOW()` and revokes all active shares inside a transaction while preserving `document_contents` and `audit_log` rows for auditability.
8. **Tamper-Evident Audit Log & Verification (`GET /api/documents/:id/audit`, `/api/audit/mine`, `/api/audit`, `/api/audit/verify`):** Owner-scoped document logs and admin-only global filters + hash-chain integrity verification.

---

## Architecture

- **React SPA + Express 5 on One Origin:** In development, Vite (`:5173`) proxies `/api` requests to Express (`:3000`). In production, Express serves the built Vite bundle from `client/dist` alongside `/api/*` on the same origin so session cookies remain `SameSite=Strict` with no CORS exposure.
- **Central `authorize()` Gate:** Every document and document-audit endpoint runs `loadDocument(action)` → `authorize(user, docId, action, db)` (`server/src/services/permissions.js`) before reading bytes or shares. It queries PostgreSQL fresh on every request (never trusting React state, `localStorage`, or cached session permissions), mapping unknown/revoked/deleted/stranger lookups to `404` and insufficient share levels to `403`.
- **Append-Only Audit Hash Chain:** Mutations and views execute inside `withTransaction()` alongside `writeAudit()` (`server/src/services/audit.js`), serialized with `pg_advisory_xact_lock`, linking each row's canonical JSON + `prev_hash` with SHA-256. PostgreSQL triggers (`audit_log_block_changes()` in `server/migrations/003_audit_log.sql`) reject `UPDATE`, `DELETE`, and `TRUNCATE`, while `verifyChain()` detects superuser-level tampering.

---

## Local Setup (Fresh Machine)

### Prerequisites
- **Node.js 22** (`.node-version` is `22`) and npm
- **PostgreSQL** (16 recommended; running locally on port `5432`)

### Steps
1. **Create PostgreSQL database(s):**
   ```sql
   CREATE DATABASE trustvault;
   -- Optional, for PostgreSQL integration tests:
   CREATE DATABASE trustvault_test;
   ```
2. **Configure environment variables:**
   Copy `.env.example` to `server/.env` (so `node-pg-migrate`, `verify-audit`, `create-admin`, and the API server all read the same environment file), and set `DATABASE_URL` and a random `SESSION_SECRET` of at least 32 characters.
   ```powershell
   Copy-Item .env.example server/.env
   ```
3. **Install dependencies:**
   ```powershell
   npm install
   npm --prefix server install
   npm --prefix client install
   ```
4. **Run database migrations:**
   ```powershell
   npm run migrate
   ```
5. **Provision an admin user (optional for `/admin/audit`):**
   Update `ADMIN_USERNAME`, `ADMIN_EMAIL`, and `ADMIN_PASSWORD` in `server/.env` (or set them in your shell; password must be ≥ 10 chars), then run:
   ```powershell
   npm run create-admin
   ```
6. **Start development servers:**
   ```powershell
   npm run dev
   ```
   - Frontend: `http://localhost:5173`
   - Backend API: `http://localhost:3000` (health check: `GET /api/health`)

*(To test the single-origin production server locally: run `npm --prefix client run build`, set `NODE_ENV=production` and `COOKIE_SECURE=false` for local HTTP if not behind TLS, then run `npm start` on `http://localhost:3000`.)*

---

## Running Tests & Linting

```powershell
# ESLint + Prettier checks across server and client
npm run lint

# Server tests (routes, guarantees, unit) + Client UX tests
npm test

# Production client bundle check
npm --prefix client run build
```

Without `TEST_DATABASE_URL`, mock-backed Express integration suites (`guarantees.test.js`, `documents.test.js`, `shares.test.js`, `auditRoutes.test.js`, `auditCompleteness.test.js`) and all unit/client tests run, while the raw-PostgreSQL tests in `server/tests/auth.test.js` and `server/tests/audit.test.js` are skipped. To run **all** PostgreSQL integration tests against a dedicated test database:

```powershell
$env:TEST_DATABASE_URL = "postgresql://postgres:postgres@localhost:5432/trustvault_test"
npm --prefix server run migrate
npm --prefix server test
```

*(Warning: tests truncate tables on `TEST_DATABASE_URL` — never point it at your development or production database.)*

---

## Deploying to Render

This repository includes a Render Blueprint in [render.yaml](./render.yaml):

1. Push the repository to GitHub and create a new **Blueprint** (or **Web Service** + **PostgreSQL**) on Render.
2. Render configures:
   - **Build Command:** `npm --prefix server ci --omit=dev && npm --prefix client ci --include=dev && npm --prefix client run build`
   - **Start Command:** `npm --prefix server run migrate && node server/src/server.js` *(on paid Render plans, move migrations to `preDeployCommand` and set `startCommand: node server/src/server.js`)*
   - **Health Check Path:** `/api/health`
   - Auto-generated `SESSION_SECRET`, wired `DATABASE_URL`, `NODE_ENV=production`, `TRUST_PROXY=1`, `MAX_UPLOAD_MB=10`.
3. After first deploy, open the **Render Shell** for your web service to provision an admin account if needed:
   ```bash
   ADMIN_USERNAME=secadmin ADMIN_EMAIL=secadmin@example.com ADMIN_PASSWORD='ChooseAStrongPassword123!' npm run create-admin
   ```

---

## Environment Variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `DATABASE_URL` | Yes | — | PostgreSQL connection string used by `server` and `node-pg-migrate` |
| `SESSION_SECRET` | Yes | — | Random secret signing `tv.sid` session cookies (minimum 32 chars) |
| `NODE_ENV` | No | `development` | `development`, `test`, or `production` |
| `PORT` | No | `3000` | HTTP port Express listens on (`1–65535`) |
| `MAX_UPLOAD_MB` | No | `10` | Max uploaded file size in MB (`<= 100`) |
| `TRUST_PROXY` | No | `1` | Reverse-proxy hops trusted for `req.ip` and HTTPS cookies (`0–10`) |
| `COOKIE_SECURE` | No | `NODE_ENV === 'production'` | Override `tv.sid` `Secure` flag (`true` / `false`) |
| `BCRYPT_ROUNDS` | No | `12` (`4` in `test`) | bcrypt cost override (`4–15`) |
| `TEST_DATABASE_URL` | Tests only | `""` | Separate Postgres DB URL for `auth.test.js` & `audit.test.js` |
| `ADMIN_USERNAME` | CLI only | — | Username for `npm run create-admin` (3–30 `[a-zA-Z0-9_]`) |
| `ADMIN_EMAIL` | CLI only | — | Email for `npm run create-admin` |
| `ADMIN_PASSWORD` | CLI only | — | Password for `npm run create-admin` (10–72 chars) |

---

## Verifying the Audit Chain

- **CLI (local or Render Shell):**
  ```powershell
  npm run verify-audit
  ```
  Prints `OK: verified <N> audit_log rows.` and exits `0`, or prints `TAMPER DETECTED: chain broken at audit_log.id=<id>` and exits `1`.
- **Admin Web UI / API:** Sign in as an admin provisioned with `npm run create-admin`, open **Admin audit** (`/admin/audit`), and click **Verify chain** (calls `GET /api/audit/verify`).

---

## Grader Demo Walkthrough

1. **Create two standard accounts:** Sign up as `alice` and `bob` at `/signup` (two separate browsers or normal + Incognito window make switching effortless).
2. **Upload as `alice`:** Go to **Upload** (`/upload`), enter a title (e.g. `Grading Memo`), select a `.txt` or `.pdf` file, and click **Upload**. You are redirected to `/documents/<id>`.
3. **Share `view` with `bob`:** On `alice`'s Document Details page, enter `bob`, keep Permission set to `view`, and click **Share**. Note the share appears under **Active Shares**.
4. **Verify `view` vs blocked `download` as `bob`:**
   - As `bob`, open **Shared with me** (`/shared`) and click **Grading Memo**. Notice the `view` badge—only **View** is shown (**Download**, **Share**, **Revoke**, and **Delete document** are hidden).
   - Click **View** to confirm inline rendering works (`200`).
   - Open `/api/documents/<id>/download` directly in `bob`'s address bar to verify server-side enforcement: Express refuses with `403 Forbidden`.
5. **Revoke immediately as `alice`:** On `alice`'s Document Details page, click **Revoke** next to `bob` and confirm.
6. **Confirm immediate revocation for `bob`:** Without logging `bob` out, reload `bob`'s `/documents/<id>` or `/api/documents/<id>/view` tab—`bob` immediately sees **Document not found** (`404`), and `Shared with me` is empty.
7. **Inspect the audit log:** As `alice`, click **View Audit Log** on the document (`/documents/<id>/audit`) to inspect chronological entries (`upload`, `share`, `view`, `access_denied` from `bob`'s `download` attempt, and `revoke`). Run `npm run verify-audit` in a terminal to verify the full SHA-256 chain.

---

## Security & Project Docs

- Threat Model: [THREATS.md](./THREATS.md)
- Prompt History: [PROMPTS.md](./PROMPTS.md)
