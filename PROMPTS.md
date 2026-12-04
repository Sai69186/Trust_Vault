# Prompt & Engineering Journal (`PROMPTS.md`)

A record of where AI-generated code or initial assumptions were wrong, how adversarial review and testing caught each issue, and what was fixed.

---

## 1. Empty-Body `DELETE` Rejected with `415 Unsupported Media Type`

- **Where the AI was wrong:** `enforceJsonContentType` in `server/src/middleware/csrf.js` allowed omitted `Content-Type` headers on empty-body requests (`!contentType && !hasBody`), then fell through to `req.is('application/json')` for everything else. However, Express's `type-is` (`req.is()`) returns `null` whenever a request has no body (`Content-Length: 0` or no `Transfer-Encoding`). Because both `client/src/api.js` and `server/scripts/attack-check.js` attach `Content-Type: application/json` to all mutating calls (including empty-body `DELETE` and `POST /api/auth/logout`), Supertest didn't hit it (Supertest omits `Content-Type` on `.delete()`), **breaking live revoke/delete/logout in production** with `415` (`6` failures on `attack-check.js`).
- **What we did about it:** Updated `enforceJsonContentType()` to check `!hasBody` first and allow omitted or normalized `application/json` `Content-Type` headers while still returning `415` for non-JSON headers or malformed bodies; added regression unit tests in `server/tests/unit.test.js`.

---

## 2. Dead Config Flags (`COOKIE_SECURE` & `BCRYPT_ROUNDS`)

- **Where the AI was wrong:** `server/src/config.js` parsed and validated `COOKIE_SECURE` and `BCRYPT_ROUNDS` (and `README.md` documented both), yet `server/src/app.js` and `server/src/routes/auth.js` hardcoded `secure: config.nodeEnv === 'production'` instead of `config.cookieSecure`, and `server/src/services/users.js` hardcoded `BCRYPT_COST = 12` instead of accepting `config.bcryptRounds`. Local HTTP testing with `NODE_ENV=production` and `COOKIE_SECURE=false` would therefore still fail to store `tv.sid`.
- **What we did about it:** Wired `config.cookieSecure` into `express-session` cookie options (`app.js`) and `clearCookie` (`routes/auth.js`), passed `bcryptRounds: config.bcryptRounds` (default `12`) into `createUser()`, and added config override tests in `server/tests/unit.test.js`.

---

## 3. Unlogged Non-Admin Probing on `/api/audit` & `/api/audit/verify`

- **Where the AI was wrong:** `loadDocument()` logged `access_denied` for denied document requests, so initial audit-completeness tests looked green. However, an adversarial code review spotted that `requireAdmin404` in `server/src/routes/audit.js` returned `404` immediately without recording an `access_denied` row in `audit_log` when a signed-in non-admin probed `GET /api/audit` or `GET /api/audit/verify`.
- **What we did about it:** Updated `requireAdmin404` to log one `access_denied` entry inside `withTransaction()` (`attempted: 'read_global_audit' | 'verify_audit'`) before returning `404`, and verified the logged entries in `server/tests/auditRoutes.test.js`.

---

## 4. TOCTOU Window & Missing `no-store` on API JSON Responses

- **Where the AI was wrong:** `loadDocument()` checked `authorize()` on the connection pool outside `withTransaction()`, and handlers inside `server/src/routes/documents.js` opened `withTransaction()` afterwards without re-checking authorization—leaving a small race window where a concurrent share revocation could commit before the transaction began. In addition, `Cache-Control: no-store, private` was only set in `sendDocumentBytes()`, omitting JSON responses (`/api/documents/:id`, `/mine`, `/shared`, `/audit`).
- **What we did about it:** Re-verified `authorize(req.user, req.document.id, action, client)` inside `withTransaction()` on document detail, view, download, share, revoke, and delete handlers, and added global `/api` `Cache-Control: no-store, private` headers in `server/src/app.js`.

---

## 5. CSRF Token Invalidated After Login Session Regeneration

- **Where the AI was wrong:** `POST /api/auth/login` calls `req.session.regenerate()` to stop session fixation. An early assumption that one fetched CSRF token lasts an entire script/page session broke mutations immediately after login because the new session holds a fresh CSRF secret.
- **What we did about it:** Cleared the cached CSRF token right after `login()` succeeds in both `client/src/auth/AuthContext.jsx` and `server/scripts/attack-check.js`, and added a single transparent `403` token-refresh retry in `client/src/api.js` and `attack-check.js`.

---

## 6. Vitest Parallel Worker Race on PostgreSQL Integration Suites

- **Where the AI was wrong:** Both `server/tests/auth.test.js` (`TRUNCATE ... users RESTART IDENTITY CASCADE`) and `server/tests/audit.test.js` (`ALTER TABLE audit_log DISABLE TRIGGER USER` + `verifyChain()`) target the same `TEST_DATABASE_URL`, while `server/vitest.config.js` left Vitest's default `fileParallelism: true` enabled—creating a flake risk in CI against Postgres.
- **What we did about it:** Set `fileParallelism: false` in `server/vitest.config.js` so PostgreSQL integration test files execute sequentially against `trustvault_test`.

---

## 7. Build/Tooling Mistakes Caught Locally (`README.md`, Prettier, ESLint)

- **Root vs `server/.env` for migrations:** `README.md` initially instructed copying `.env.example` to the root `.env` before running `npm run migrate`, overlooking that `node-pg-migrate` executes inside `server/` (`npm --prefix server run migrate`) and only auto-loads `server/.env` (or exported `DATABASE_URL`). Updated `README.md` to use `server/.env`.
- **Prettier ignoring `client/dist`:** When run via `npm --prefix client run lint`, Prettier ignored the root `.prettierignore` and linted compiled assets under `client/dist`. Added local `.prettierignore` files inside both `server/` and `client/`.
- **ESLint 10 peer conflict:** Installing unpinned `eslint` in `client/` pulled ESLint `10.x`, breaking `eslint-plugin-react@7.37.5`. Pinned `eslint@^9` and `@eslint/js@^9` in `client/package.json`.
