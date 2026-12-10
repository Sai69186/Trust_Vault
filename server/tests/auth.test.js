import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import request from 'supertest';
import { runner as migrateRunner } from 'node-pg-migrate';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createPool } from '../src/db.js';
import { createApp } from '../src/app.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const migrationsDir = path.resolve(__dirname, '../migrations');

// Load separate test environment variables from server/.env.test or root .env.test.
const serverEnvTest = path.resolve(__dirname, '../.env.test');
const rootEnvTest = path.resolve(__dirname, '../../.env.test');
if (fs.existsSync(serverEnvTest)) {
  dotenv.config({ path: serverEnvTest });
} else if (fs.existsSync(rootEnvTest)) {
  dotenv.config({ path: rootEnvTest });
}

const testDatabaseUrl = process.env.TEST_DATABASE_URL || process.env.DATABASE_URL || '';
const sessionSecret =
  process.env.SESSION_SECRET || 'test-session-secret-that-is-at-least-32-chars-long';

/**
 * Helper to obtain a session-bound CSRF token for a supertest agent.
 */
async function getCsrfToken(agent) {
  const res = await agent.get('/api/csrf-token');
  expect(res.status).toBe(200);
  expect(typeof res.body.csrfToken).toBe('string');
  return res.body.csrfToken;
}

/**
 * Extracts a named cookie value from supertest `set-cookie` response headers.
 */
function extractCookieValue(setCookieHeaders, cookieName) {
  if (!Array.isArray(setCookieHeaders)) return null;
  for (const header of setCookieHeaders) {
    const match = header.match(new RegExp(`^${cookieName}=([^;]+)`));
    if (match) return match[1];
  }
  return null;
}

describe.skipIf(!testDatabaseUrl)('Authentication & CSRF integration tests', () => {
  let pool;
  let app;

  beforeAll(async () => {
    const cfg = {
      nodeEnv: 'test',
      databaseUrl: testDatabaseUrl,
      sessionSecret,
      maxUploadMb: 10,
      trustProxy: 1,
      adminInviteCode: 'ci-admin-invite-code',
    };
    pool = createPool(cfg);

    await migrateRunner({
      databaseUrl: testDatabaseUrl,
      dir: migrationsDir,
      direction: 'up',
      migrationsTable: 'pgmigrations',
      log: () => {},
    });

    app = createApp({ pool, config: cfg });
  });

  beforeEach(async () => {
    await pool.query('ALTER TABLE audit_log DISABLE TRIGGER USER');
    try {
      await pool.query(
        'TRUNCATE TABLE audit_log, shares, document_contents, documents, login_attempts, session, users RESTART IDENTITY CASCADE'
      );
    } finally {
      await pool.query('ALTER TABLE audit_log ENABLE TRIGGER USER');
    }
  });

  afterAll(async () => {
    if (pool) {
      await pool.end();
    }
  });

  it("signup defaults to role='user' and accepts explicit role='admin' when selected", async () => {
    const agent = request.agent(app);
    const csrf1 = await getCsrfToken(agent);

    const userRes = await agent.post('/api/auth/signup').set('X-CSRF-Token', csrf1).send({
      username: 'alice_01',
      email: 'Alice@example.com',
      password: 'StrongPassword123!',
    });

    expect(userRes.status).toBe(201);
    expect(userRes.body.user).toMatchObject({
      username: 'alice_01',
      role: 'user',
    });
    expect(userRes.body.user.id).toBeTruthy();
    expect(userRes.body.user.password_hash).toBeUndefined();

    const csrfWrongCode = await getCsrfToken(agent);
    const wrongCodeRes = await agent
      .post('/api/auth/signup')
      .set('X-CSRF-Token', csrfWrongCode)
      .send({
        username: 'wrong_code_admin_01',
        email: 'WrongCodeAdmin@example.com',
        password: 'StrongPassword123!',
        role: 'admin',
        adminInviteCode: 'wrong-invite-code',
      });
    expect(wrongCodeRes.status).toBe(403);

    const csrf2 = await getCsrfToken(agent);
    const adminRes = await agent.post('/api/auth/signup').set('X-CSRF-Token', csrf2).send({
      username: 'admin_01',
      email: 'Admin@example.com',
      password: 'StrongPassword123!',
      role: 'admin',
      adminInviteCode: 'ci-admin-invite-code',
    });

    expect(adminRes.status).toBe(201);
    expect(adminRes.body.user).toMatchObject({
      username: 'admin_01',
      role: 'admin',
    });
  });

  it('wrong password returns 401 with generic error', async () => {
    const agent = request.agent(app);
    const csrf1 = await getCsrfToken(agent);

    await agent.post('/api/auth/signup').set('X-CSRF-Token', csrf1).send({
      username: 'bob_sec',
      email: 'bob@example.com',
      password: 'CorrectPassword123!',
    });

    const csrf2 = await getCsrfToken(agent);
    const wrongPass = await agent.post('/api/auth/login').set('X-CSRF-Token', csrf2).send({
      username: 'bob_sec',
      password: 'WrongPassword123!',
    });

    expect(wrongPass.status).toBe(401);
    expect(wrongPass.body).toEqual({ error: 'Invalid username or password' });
  });

  it('6th failed login attempt returns 429 even with the right password', async () => {
    const agent = request.agent(app);
    const csrf1 = await getCsrfToken(agent);

    await agent.post('/api/auth/signup').set('X-CSRF-Token', csrf1).send({
      username: 'charlie_1',
      email: 'charlie@example.com',
      password: 'RightPassword123!',
    });

    for (let i = 0; i < 5; i += 1) {
      const csrf = await getCsrfToken(agent);
      const attempt = await agent.post('/api/auth/login').set('X-CSRF-Token', csrf).send({
        username: 'charlie_1',
        password: 'BadPassword999!',
      });
      expect(attempt.status).toBe(401);
    }

    const csrf6 = await getCsrfToken(agent);
    const sixthAttempt = await agent.post('/api/auth/login').set('X-CSRF-Token', csrf6).send({
      username: 'charlie_1',
      password: 'RightPassword123!',
    });

    expect(sixthAttempt.status).toBe(429);
  });

  it('POST without CSRF token returns 403 and non-JSON Content-Type returns 415', async () => {
    const agent = request.agent(app);

    const noCsrf = await agent.post('/api/auth/signup').send({
      username: 'dana_123',
      email: 'dana@example.com',
      password: 'StrongPassword123!',
    });
    expect(noCsrf.status).toBe(403);

    const csrf = await getCsrfToken(agent);
    const nonJson = await agent
      .post('/api/auth/login')
      .set('X-CSRF-Token', csrf)
      .set('Content-Type', 'application/x-www-form-urlencoded')
      .send('username=dana_123&password=StrongPassword123!');
    expect(nonJson.status).toBe(415);
  });

  it('/api/auth/me returns 200 while logged in and 401 after logout', async () => {
    const agent = request.agent(app);
    const csrf1 = await getCsrfToken(agent);

    await agent.post('/api/auth/signup').set('X-CSRF-Token', csrf1).send({
      username: 'erin_dev',
      email: 'erin@example.com',
      password: 'StrongPassword123!',
    });

    const csrf2 = await getCsrfToken(agent);
    const loginRes = await agent.post('/api/auth/login').set('X-CSRF-Token', csrf2).send({
      username: 'erin_dev',
      password: 'StrongPassword123!',
    });
    expect(loginRes.status).toBe(200);

    const meBeforeLogout = await agent.get('/api/auth/me');
    expect(meBeforeLogout.status).toBe(200);
    expect(meBeforeLogout.body.user).toMatchObject({
      username: 'erin_dev',
      role: 'user',
    });

    const csrf3 = await getCsrfToken(agent);
    const logoutRes = await agent.post('/api/auth/logout').set('X-CSRF-Token', csrf3);
    expect(logoutRes.status).toBe(200);

    const meAfterLogout = await agent.get('/api/auth/me');
    expect(meAfterLogout.status).toBe(401);

    const sessionAfterLogout = await agent.get('/api/auth/session');
    expect(sessionAfterLogout.status).toBe(200);
    expect(sessionAfterLogout.body).toEqual({ user: null });
  });

  it('session cookie value (tv.sid) changes after login (session fixation protection)', async () => {
    const agent = request.agent(app);

    const csrfRes1 = await agent.get('/api/csrf-token');
    expect(csrfRes1.status).toBe(200);
    const preAuthCookie = extractCookieValue(csrfRes1.headers['set-cookie'], 'tv.sid');
    expect(preAuthCookie).toBeTruthy();

    await agent.post('/api/auth/signup').set('X-CSRF-Token', csrfRes1.body.csrfToken).send({
      username: 'frank_sec',
      email: 'frank@example.com',
      password: 'StrongPassword123!',
    });

    const csrf2 = await getCsrfToken(agent);
    const loginRes = await agent.post('/api/auth/login').set('X-CSRF-Token', csrf2).send({
      username: 'frank_sec',
      password: 'StrongPassword123!',
    });
    expect(loginRes.status).toBe(200);

    const postLoginCookie = extractCookieValue(loginRes.headers['set-cookie'], 'tv.sid');
    expect(postLoginCookie).toBeTruthy();
    expect(postLoginCookie).not.toBe(preAuthCookie);
  });
});
