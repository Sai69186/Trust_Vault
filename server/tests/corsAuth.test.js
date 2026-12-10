import crypto from 'node:crypto';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';
import { signAuthToken, verifyAuthToken } from '../src/services/token.js';

function createAuthCorsMockPool() {
  const sessions = new Map();
  const users = [];
  const loginAttempts = [];
  const auditLogs = [];

  async function runQuery(sql, params = []) {
    if (sql === 'BEGIN' || sql === 'COMMIT' || sql === 'ROLLBACK') {
      return { rows: [] };
    }
    if (sql.includes('pg_advisory_xact_lock')) {
      return { rows: [] };
    }
    if (sql.trim() === 'SELECT $1::inet AS ip') {
      return { rows: [{ ip: params[0] }] };
    }
    if (sql.includes('SELECT s.sess, u.id, u.username, u.role')) {
      const row = sessions.get(params[0]);
      const u = users.find((x) => x.id === params[1]);
      return {
        rows: row && u ? [{ sess: row.sess, id: u.id, username: u.username, role: u.role }] : [],
      };
    }
    if (sql.includes('SELECT sess FROM')) {
      const row = sessions.get(params[0]);
      return { rows: row ? [{ sess: row.sess }] : [] };
    }
    if (sql.includes('INSERT INTO') && sql.includes('session')) {
      const [sess, expire, sid] = params;
      sessions.set(sid, { sess: typeof sess === 'string' ? JSON.parse(sess) : sess, expire });
      return { rows: [{ sid }] };
    }
    if (sql.includes('UPDATE') && sql.includes('session')) {
      const [expire, sid] = params;
      const row = sessions.get(sid);
      if (row) row.expire = expire;
      return { rows: row ? [{ sid }] : [] };
    }
    if (sql.includes('DELETE FROM') && sql.includes('session')) {
      if (params.length === 1 && typeof params[0] === 'string') {
        sessions.delete(params[0]);
      }
      return { rows: [] };
    }
    if (sql.includes('INSERT INTO users')) {
      const [username, email, passwordHash, role = 'user'] = params;
      const user = {
        id: crypto.randomUUID(),
        username,
        email,
        password_hash: passwordHash,
        role,
        created_at: new Date(),
      };
      users.push(user);
      return { rows: [{ id: user.id, username: user.username, role: user.role }] };
    }
    if (sql.includes('SELECT id, username, role FROM users WHERE id = $1')) {
      const u = users.find((x) => x.id === params[0]);
      return { rows: u ? [{ id: u.id, username: u.username, role: u.role }] : [] };
    }
    if (sql.includes('FROM users') && sql.includes('WHERE username = $1')) {
      const u = users.find((x) => x.username === params[0]);
      return { rows: u ? [u] : [] };
    }
    if (sql.includes('FROM login_attempts')) {
      return { rows: [{ failure_count: 0 }] };
    }
    if (sql.includes('INSERT INTO login_attempts')) {
      loginAttempts.push(params);
      return { rows: [] };
    }
    if (sql.includes('SELECT hash FROM audit_log')) {
      const last = auditLogs[auditLogs.length - 1];
      return { rows: last ? [{ hash: last.hash }] : [] };
    }
    if (sql.includes('INSERT INTO audit_log')) {
      const row = { id: String(auditLogs.length + 1), hash: params[9] };
      auditLogs.push(row);
      return { rows: [row] };
    }
    throw new Error(`Unexpected SQL in corsAuth mock pool: ${sql}`);
  }

  return {
    sessions,
    on() {},
    query: runQuery,
    async connect() {
      return { query: runQuery, release() {} };
    },
  };
}

describe('CORS & session-bound JWT auth flow', () => {
  const secret = 'test-session-secret-that-is-at-least-32-chars-long';

  it('signs and verifies HS256 auth tokens and rejects tampered or expired tokens', () => {
    const token = signAuthToken({ userId: 'u-1', sessionId: 's-1' }, secret, 60);
    expect(verifyAuthToken(token, secret)).toEqual({ sub: 'u-1', sid: 's-1' });
    expect(verifyAuthToken(`${token}tampered`, secret)).toBeNull();
    expect(verifyAuthToken(token, `${secret}-wrong`)).toBeNull();

    const expired = signAuthToken({ userId: 'u-1', sessionId: 's-1' }, secret, -5);
    expect(verifyAuthToken(expired, secret)).toBeNull();
  });

  it('allows configured & local origins with credentials and rejects disallowed origins on preflight', async () => {
    const pool = createAuthCorsMockPool();
    const app = createApp({
      pool,
      config: {
        nodeEnv: 'production',
        databaseUrl: 'postgresql://mock/test',
        sessionSecret: secret,
        renderExternalUrl: 'https://trustvault-tl4u.onrender.com',
        bcryptRounds: 4,
      },
    });

    const allowedPreflight = await request(app)
      .options('/api/auth/login')
      .set('Origin', 'http://localhost:5173');
    expect(allowedPreflight.status).toBe(204);
    expect(allowedPreflight.headers['access-control-allow-origin']).toBe('http://localhost:5173');
    expect(allowedPreflight.headers['access-control-allow-credentials']).toBe('true');

    const renderOrigin = await request(app)
      .get('/api/auth/session')
      .set('Origin', 'https://trustvault-tl4u.onrender.com');
    expect(renderOrigin.status).toBe(200);
    expect(renderOrigin.headers['access-control-allow-origin']).toBe(
      'https://trustvault-tl4u.onrender.com'
    );
    expect(renderOrigin.headers['cross-origin-resource-policy']).toBe('cross-origin');

    const evilPreflight = await request(app)
      .options('/api/auth/login')
      .set('Origin', 'https://evil.example.com');
    expect(evilPreflight.status).toBe(403);
    expect(evilPreflight.headers['access-control-allow-origin']).toBeUndefined();
  });

  it('supports signup, login (cookie + Bearer JWT), /me, and immediate JWT/cookie invalidation on logout', async () => {
    const pool = createAuthCorsMockPool();
    const app = createApp({
      pool,
      config: {
        nodeEnv: 'test',
        databaseUrl: 'postgresql://mock/test',
        sessionSecret: secret,
        bcryptRounds: 4,
      },
    });

    const agent = request.agent(app);
    const csrfRes = await agent.get('/api/csrf-token');
    expect(csrfRes.status).toBe(200);

    const signupRes = await agent
      .post('/api/auth/signup')
      .set('X-CSRF-Token', csrfRes.body.csrfToken)
      .send({
        username: 'deploy_user',
        email: 'deploy@example.com',
        password: 'StrongPassword123!',
      });
    expect(signupRes.status).toBe(201);

    const loginRes = await agent
      .post('/api/auth/login')
      .set('X-CSRF-Token', csrfRes.body.csrfToken)
      .send({
        username: 'deploy_user',
        password: 'StrongPassword123!',
      });
    expect(loginRes.status).toBe(200);
    expect(loginRes.body.user).toMatchObject({ username: 'deploy_user', role: 'user' });
    expect(typeof loginRes.body.token).toBe('string');

    // Separate stateless client (no cookies) authenticates via Bearer JWT.
    const bearerMe = await request(app)
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${loginRes.body.token}`);
    expect(bearerMe.status).toBe(200);
    expect(bearerMe.body.user).toMatchObject({ username: 'deploy_user', role: 'user' });

    // Logout via Bearer JWT invalidates the server-side session immediately.
    const bearerLogout = await request(app)
      .post('/api/auth/logout')
      .set('Authorization', `Bearer ${loginRes.body.token}`);
    expect(bearerLogout.status).toBe(200);

    const meAfterLogout = await request(app)
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${loginRes.body.token}`);
    expect(meAfterLogout.status).toBe(401);

    const cookieAfterLogout = await agent.get('/api/auth/me');
    expect(cookieAfterLogout.status).toBe(401);

    const csrfAfterLogout = await agent.get('/api/csrf-token');
    const idempotentLogout = await agent
      .post('/api/auth/logout')
      .set('X-CSRF-Token', csrfAfterLogout.body.csrfToken);
    expect(idempotentLogout.status).toBe(200);
    expect(idempotentLogout.body).toEqual({ ok: true });
  });

  it('creates an admin or user account matching the selected signup role option and enforces ADMIN_INVITE_CODE', async () => {
    const pool = createAuthCorsMockPool();
    const app = createApp({
      pool,
      config: {
        nodeEnv: 'test',
        databaseUrl: 'postgresql://mock/test',
        sessionSecret: secret,
        bcryptRounds: 4,
        adminInviteCode: 'test-admin-invite-code',
      },
    });

    const agent = request.agent(app);
    const csrfRes = await agent.get('/api/csrf-token');
    expect(csrfRes.status).toBe(200);

    const deniedMissingCode = await agent
      .post('/api/auth/signup')
      .set('X-CSRF-Token', csrfRes.body.csrfToken)
      .send({
        username: 'uninvited_admin',
        email: 'uninvited@example.com',
        password: 'StrongPassword123!',
        role: 'admin',
      });
    expect(deniedMissingCode.status).toBe(403);

    const deniedWrongCode = await agent
      .post('/api/auth/signup')
      .set('X-CSRF-Token', csrfRes.body.csrfToken)
      .send({
        username: 'wrong_code_admin',
        email: 'wrongcode@example.com',
        password: 'StrongPassword123!',
        role: 'admin',
        adminInviteCode: 'wrong-code',
      });
    expect(deniedWrongCode.status).toBe(403);

    const adminSignup = await agent
      .post('/api/auth/signup')
      .set('X-CSRF-Token', csrfRes.body.csrfToken)
      .send({
        username: 'selected_admin',
        email: 'selected_admin@example.com',
        password: 'StrongPassword123!',
        role: 'admin',
        adminInviteCode: 'test-admin-invite-code',
      });
    expect(adminSignup.status).toBe(201);
    expect(adminSignup.body.user).toMatchObject({ username: 'selected_admin', role: 'admin' });

    const adminLogin = await agent
      .post('/api/auth/login')
      .set('X-CSRF-Token', csrfRes.body.csrfToken)
      .send({
        username: 'selected_admin',
        password: 'StrongPassword123!',
      });
    expect(adminLogin.status).toBe(200);
    expect(adminLogin.body.user).toMatchObject({ username: 'selected_admin', role: 'admin' });

    const csrfAfterLogin = await agent.get('/api/csrf-token');
    expect(csrfAfterLogin.status).toBe(200);

    const invalidRoleSignup = await agent
      .post('/api/auth/signup')
      .set('X-CSRF-Token', csrfAfterLogin.body.csrfToken)
      .send({
        username: 'bad_role_user',
        email: 'bad_role@example.com',
        password: 'StrongPassword123!',
        role: 'superuser',
      });
    expect(invalidRoleSignup.status).toBe(400);
  });
});
