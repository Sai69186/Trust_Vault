# Prompt & Engineering Journal (`PROMPTS.md`)

A phase-by-phase log of the prompts given while building **TrustVault**, paired with an engineering record of where AI-generated code or initial assumptions were wrong, how testing and adversarial review caught each issue, and what was fixed.

---

## Part 1: Prompts Given in Each Phase

### Phase 1: Project Scoping, Architecture & Repository Setup
- **Master Specification & Architecture:** Defined TrustVault as a production-oriented secure document-sharing platform built on React + Vite, Express 5, and PostgreSQL (raw SQL via `pg`, no ORM), enforcing server-side authorization (`authorize()`), `httpOnly` cookie sessions (`tv.sid`), CSRF protection, strict security comments, and readable modular code.
- **Repository Skeleton:** Created the monorepo layout with root `package.json` scripts (`dev`, `build`, `start`, `test`, `lint`, `migrate`, `create-admin`, `verify-audit`), Zod environment validation (`server/src/config.js`), `pg` pool/transaction wrapper (`withTransaction()`), centralized Express error handling, and Helmet/CSP configuration.

### Phase 2: Authentication, Sessions, CSRF & Admin Provisioning
- **Database Migration (`001_auth_and_sessions.sql`):** Created SQL `up`/`down` migrations for `users` (UUID PK, case-insensitive unique email index, `role` restricted to `'user' | 'admin'` defaulting to `'user'`), `session` (`connect-pg-simple`), and `login_attempts`.
- **Auth Routes & Brute-Force Protection:** Built `POST /api/auth/signup`, `POST /api/auth/login` (with 5-failure/15-minute rate limiting by username/IP and `req.session.regenerate()`), `POST /api/auth/logout`, `GET /api/auth/me`, `GET /api/auth/session`, and `csrf-sync` synchronizer-token protection (`GET /api/csrf-token` + `X-CSRF-Token`).
- **Frontend Auth Integration:** Built `client/src/api.js` (`apiFetch` with CSRF caching/retry and `ApiError`), `AuthContext.jsx` (React memory state only—no `localStorage`/`sessionStorage`), `Login`, `Signup`, and `ProtectedRoute`.
- **Out-of-Band Admin CLI:** Added `server/scripts/create-admin.js` (`npm run create-admin`) reading `ADMIN_USERNAME`, `ADMIN_EMAIL`, and `ADMIN_PASSWORD` from env to provision admin users without exposing an HTTP escalation path.
- **Local Env & Auth Debugging:** Resolved `DATABASE_URL` `.env` loading issues for `node-pg-migrate` and debugged initial `401`/`403` auth/CSRF responses during local browser testing.

### Phase 3: Deployment Blueprint & GitHub Setup
- **Render Deployment (`render.yaml`):** Created the single-origin Render Blueprint (Node web service + managed PostgreSQL) serving `client/dist` alongside `/api/*`, compared single-origin Render hosting vs split Vercel frontend deployment, pushed the repository to GitHub (`Sai69186/Trust_Vault`), and fixed the Render build command (`NODE_ENV=production` skipping Vite `devDependencies`, plus pinning Node 22).

### Phase 4: Document Storage, Central `authorize()`, Sharing & Immediate Revocation
- **Database Migration (`002_documents_and_shares.sql`):** Created `documents`, `document_contents` (`BYTEA` storage so files never touch disk), and `shares` with partial unique indexes for active grants (`WHERE revoked_at IS NULL`).
- **Central Authorization Gate (`permissions.js` & `loadDocument.js`):** Implemented `authorize(user, documentId, action, client)` checking fresh DB state on every request (`NotFoundError` → `404` for unknown/deleted/revoked/stranger docs; `ForbiddenError` → `403` for insufficient share level).
- **Validated File Uploads & Endpoints:** Implemented `POST /api/documents` (`multer.memoryStorage()`, allowlisted extensions, `file-type` magic-byte checks, UTF-8/NUL checks for `.txt`, filename sanitization, `413` size limits), `GET /api/documents/mine`, `GET /api/documents/shared`, `GET /api/documents/:id`, `/view`, `/download` (`Cache-Control: no-store, private`, `sandbox` CSP, `nosniff`), `POST /api/documents/:id/shares`, `DELETE /api/documents/:id/shares/:shareId`, and soft-delete `DELETE /api/documents/:id`.
- **Document UI Pages:** Built `MyDocuments`, `SharedWithMe`, `DocumentDetails` (Share form, active shares table with Revoke confirmation, Delete confirmation), and `Upload`, and fixed `AuthProvider` context and share error edge cases.

### Phase 5: Tamper-Evident Audit Log & Integrity Verification
- **Database Migration (`003_audit_log.sql`):** Created `audit_log` with `audit_log_block_changes()` PostgreSQL triggers rejecting raw `UPDATE`, `DELETE`, and `TRUNCATE`.
- **Cryptographic Hash Chain (`audit.js`):** Implemented `writeAudit()` (enforcing `client.inTransaction === true` inside `withTransaction()`, serialized with `pg_advisory_xact_lock`, deterministic JSON canonicalization + SHA-256 `prev_hash`/`hash`) and `verifyChain()`.
- **Complete Action & Refusal Logging:** Wired `writeAudit()` atomically into `upload`, `share`, `revoke`, `delete`, `view`, `download`, `login`, `login_failed`, `logout`, and `access_denied`.
- **Audit Read APIs & CLI (`verify-audit`):** Built read-only `GET /api/documents/:id/audit`, `/api/audit/mine`, `/api/audit`, `/api/audit/verify`, and `server/scripts/verify-audit.js`.

### Phase 6: Security Review, Verification Suites & Documentation
- **Route Audit & Adversarial Review:** Enumerated every Express route's auth, CSRF, `authorize()`, and audit guarantees; ran a strict review against guarantees `G1`–`G5`.
- **Security Guarantee & UX Tests:** Added `server/tests/guarantees.test.js` (`G1`–`G5` + `CSRF`), live black-box `server/scripts/attack-check.js` (which uncovered and verified the fix for empty-body `DELETE` returning `415`), and `client/src/pages/ClientUx.test.jsx`.
- **CI, Tooling & Docs:** Added `.github/workflows/tests.yml` (Postgres 16 service, lint, audit, migrations, tests, client build), ESLint + Prettier configs, `THREATS.md`, `README.md`, and a manual Render verification checklist.

### Phase 7: UI/UX Refinement & Component Integrations
- **Scope & Accessibility Review:** Verified whether org-wide admin file listing was needed vs the problem statement (kept strict owner/share privacy + admin audit oversight), improved UI polish and accessibility, and integrated scoped Uiverse.io components with MIT attributions:
  - Centered Login/Signup card (`vinodjangid07/horrible-warthog-14`, scaled up to `440px` for readability)
  - Domino loading spinner (`satyamchaudharydev/splendid-husky-54`)
  - Expanding Logout pill button (`vinodjangid07/thin-duck-22`)
  - Glossy green Upload CTA (`Creatlydev/dangerous-donkey-67`)
  - Drag-and-drop Upload file chooser (`alsaad1060/polite-otter-85`)
  - Frosted glass navbar menu (`mymiamo/yellow-rattlesnake-26`)
  - Neumorphic gradient-wipe buttons (`xueyuantan/rotten-pig-19`, replacing earlier `boxButton.css`)
  - Floating staggered-letter wave inputs (`liyaxu123/warm-eel-62`) for non-auth text and search fields
  - Briefly tested and removed `Vanta.js` dots background (`vanta` / `three` uninstalled).

### Phase 8: Production Deployment (`trustvault-tl4u.onrender.com`), CORS, Auth Flow & CI Fixes
- **CORS, Cookie & JWT Auth Flow:** Fixed missing CORS preflight/headers (`cors.js`), automated HTTPS/HTTP `Secure` and cross-site `SameSite` cookie flags (`resolveSessionCookieOptions`), added `VITE_API_BASE_URL` + `credentials: 'include'` in `client/src/api.js`, and added session-bound HS256 Bearer JWT support (`token.js` + `requireAuth.js`) invalidated immediately on logout.
- **Local Server Startup Fix:** Fixed `loadConfig()` idempotency crash (`CORS_ORIGINS: Expected string, received array`) that caused local Vite proxy `ECONNREFUSED` errors on `:3000`.
- **CI & Dependency Fixes:** Upgraded vulnerable server dependencies (`bcrypt@6.0.0`, `file-type@22.3.0`, `node-pg-migrate@9.0.1`, `zod@4.6.7`) to pass `npm audit --omit=dev` with 0 vulnerabilities, updated GitHub Actions to `actions/checkout@v7` and `actions/setup-node@v7` (Node 24), and fixed PostgreSQL `audit_log` trigger truncation cleanup in `auth.test.js` and `guarantees.test.js` so CI passed green.
- **Project Evaluation & Journal:** Compiled answers to the 6 submission evaluation questions and documented all phase prompts here in `PROMPTS.md`.

---

## Part 2: Engineering Journal — What the AI Got Wrong & What We Fixed

### 1. Empty-Body `DELETE` Rejected with `415 Unsupported Media Type`

- **Where the AI was wrong:** `enforceJsonContentType` in `server/src/middleware/csrf.js` allowed omitted `Content-Type` headers on empty-body requests (`!contentType && !hasBody`), then fell through to `req.is('application/json')` for everything else. However, Express's `type-is` (`req.is()`) returns `null` whenever a request has no body (`Content-Length: 0` or no `Transfer-Encoding`). Because both `client/src/api.js` and `server/scripts/attack-check.js` attach `Content-Type: application/json` to all mutating calls (including empty-body `DELETE` and `POST /api/auth/logout`), Supertest didn't hit it (Supertest omits `Content-Type` on `.delete()`), **breaking live revoke/delete/logout in production** with `415` (`6` failures on `attack-check.js`).
- **What we did about it:** Updated `enforceJsonContentType()` to check `!hasBody` first and allow omitted or normalized `application/json` `Content-Type` headers while still returning `415` for non-JSON headers or malformed bodies; added regression unit tests in `server/tests/unit.test.js`.

---

### 2. Dead Config Flags (`COOKIE_SECURE` & `BCRYPT_ROUNDS`)

- **Where the AI was wrong:** `server/src/config.js` parsed and validated `COOKIE_SECURE` and `BCRYPT_ROUNDS` (and `README.md` documented both), yet `server/src/app.js` and `server/src/routes/auth.js` hardcoded `secure: config.nodeEnv === 'production'` instead of `config.cookieSecure`, and `server/src/services/users.js` hardcoded `BCRYPT_COST = 12` instead of accepting `config.bcryptRounds`. Local HTTP testing with `NODE_ENV=production` and `COOKIE_SECURE=false` would therefore still fail to store `tv.sid`.
- **What we did about it:** Wired `config.cookieSecure` into `express-session` cookie options (`app.js`) and `clearCookie` (`routes/auth.js`), passed `bcryptRounds: config.bcryptRounds` (default `12`) into `createUser()`, and added config override tests in `server/tests/unit.test.js`.

---

### 3. Unlogged Non-Admin Probing on `/api/audit` & `/api/audit/verify`

- **Where the AI was wrong:** `loadDocument()` logged `access_denied` for denied document requests, so initial audit-completeness tests looked green. However, an adversarial code review spotted that `requireAdmin404` in `server/src/routes/audit.js` returned `404` immediately without recording an `access_denied` row in `audit_log` when a signed-in non-admin probed `GET /api/audit` or `GET /api/audit/verify`.
- **What we did about it:** Updated `requireAdmin404` to log one `access_denied` entry inside `withTransaction()` (`attempted: 'read_global_audit' | 'verify_audit'`) before returning `404`, and verified the logged entries in `server/tests/auditRoutes.test.js`.

---

### 4. TOCTOU Window & Missing `no-store` on API JSON Responses

- **Where the AI was wrong:** `loadDocument()` checked `authorize()` on the connection pool outside `withTransaction()`, and handlers inside `server/src/routes/documents.js` opened `withTransaction()` afterwards without re-checking authorization—leaving a small race window where a concurrent share revocation could commit before the transaction began. In addition, `Cache-Control: no-store, private` was only set in `sendDocumentBytes()`, omitting JSON responses (`/api/documents/:id`, `/mine`, `/shared`, `/audit`).
- **What we did about it:** Re-verified `authorize(req.user, req.document.id, action, client)` inside `withTransaction()` on document detail, view, download, share, revoke, and delete handlers, and added global `/api` `Cache-Control: no-store, private` headers in `server/src/app.js`.

---

### 5. CSRF Token Invalidated After Login Session Regeneration

- **Where the AI was wrong:** `POST /api/auth/login` calls `req.session.regenerate()` to stop session fixation. An early assumption that one fetched CSRF token lasts an entire script/page session broke mutations immediately after login because the new session holds a fresh CSRF secret.
- **What we did about it:** Cleared the cached CSRF token right after `login()` succeeds in both `client/src/auth/AuthContext.jsx` and `server/scripts/attack-check.js`, and added a single transparent `403` token-refresh retry in `client/src/api.js` and `attack-check.js`.

---

### 6. Vitest Parallel Worker Race on PostgreSQL Integration Suites

- **Where the AI was wrong:** Both `server/tests/auth.test.js` (`TRUNCATE ... users RESTART IDENTITY CASCADE`) and `server/tests/audit.test.js` (`ALTER TABLE audit_log DISABLE TRIGGER USER` + `verifyChain()`) target the same `TEST_DATABASE_URL`, while `server/vitest.config.js` left Vitest's default `fileParallelism: true` enabled—creating a flake risk in CI against Postgres.
- **What we did about it:** Set `fileParallelism: false` in `server/vitest.config.js` so PostgreSQL integration test files execute sequentially against `trustvault_test`.

---

### 7. Build/Tooling Mistakes Caught Locally (`README.md`, Prettier, ESLint)

- **Root vs `server/.env` for migrations:** `README.md` initially instructed copying `.env.example` to the root `.env` before running `npm run migrate`, overlooking that `node-pg-migrate` executes inside `server/` (`npm --prefix server run migrate`) and only auto-loads `server/.env` (or exported `DATABASE_URL`). Updated `README.md` to use `server/.env`.
- **Prettier ignoring `client/dist`:** When run via `npm --prefix client run lint`, Prettier ignored the root `.prettierignore` and linted compiled assets under `client/dist`. Added local `.prettierignore` files inside both `server/` and `client/`.
- **ESLint 10 peer conflict:** Installing unpinned `eslint` in `client/` pulled ESLint `10.x`, breaking `eslint-plugin-react@7.37.5`. Pinned `eslint@^9` and `@eslint/js@^9` in `client/package.json`.

---

### 8. `loadConfig()` Non-Idempotent on `CORS_ORIGINS` Array (Server Startup Crash)

- **Where the AI was wrong:** `server/src/server.js` calls `loadConfig()`, which converted `CORS_ORIGINS` into an array (`corsOrigins: string[]`), and passed that object into `createApp({ pool, config })`, which called `loadConfig(options.config)` a second time—while `envSchema` only permitted `CORS_ORIGINS` as a `string`. Because unit tests passed plain partial objects to `createApp()`, they missed the crash, whereas `node server/src/server.js` immediately exited on startup with `CORS_ORIGINS: Expected string, received array` (causing Vite proxy `ECONNREFUSED`).
- **What we did about it:** Updated `parseOriginList()` and `envSchema` in `server/src/config.js` to accept both comma-separated strings and string arrays, verified live server boot + DB query, and added an idempotency test in `server/tests/unit.test.js`.

---

### 9. PostgreSQL `audit_log` Trigger & Row-Count Mismatches Hidden by Mock Pools (`auth.test.js` & `guarantees.test.js`)

- **Where the AI was wrong:** Local mock pools reset `auditLogs = []` cleanly and ignored cascading FK `TRUNCATE`, so tests passed locally without `TEST_DATABASE_URL`. In GitHub Actions against real PostgreSQL 16, `TRUNCATE TABLE ... users RESTART IDENTITY CASCADE` in `auth.test.js` cascaded to `audit_log` and raised `error: audit_log is append-only`, while `guarantees.test.js` left prior `audit_log` rows between tests despite asserting exact counts (`5`, `12`, `checked: 6`).
- **What we did about it:** Updated `beforeEach` in both `server/tests/auth.test.js` and `server/tests/guarantees.test.js` to wrap `TRUNCATE TABLE audit_log, ... RESTART IDENTITY CASCADE` inside `ALTER TABLE audit_log DISABLE TRIGGER USER` / `ENABLE TRIGGER USER` with `try / finally`, and verified the live GitHub Actions workflow passed all steps.

---

### 10. UI Label Accessibility Duplication & Bearer-vs-CSRF Auth Precedence

- **Where the AI was wrong:** Nesting both `.sr-only` text and staggered per-character `<span>` spans inside `<label>` caused `@testing-library/dom` (`getByLabelText`) to see concatenated duplicate text (`"Search my documentsSearch my documents"`). Separately, checking `req.session?.userId` before `Authorization: Bearer <jwt>` in `createLoadUser()` marked dual-credential requests as `'cookie'` while the client skipped `X-CSRF-Token`, triggering unnecessary `403`s.
- **What we did about it:** Kept `<label className="sr-only">{label}</label>` separate from the `aria-hidden="true"` wave container in `client/src/components/WaveInput.jsx`, prioritized verified Bearer JWT checks in `server/src/middleware/requireAuth.js`, and ensured `client/src/api.js` refreshes and attaches `X-CSRF-Token` cleanly on `403` retries.
