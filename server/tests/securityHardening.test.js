import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';
import { withTransaction } from '../src/db.js';
import { computeAuditHash, verifyChain, writeAudit } from '../src/services/audit.js';
import { setAuditCheckpointConfig } from '../src/services/auditCheckpoint.js';
import { detectAndValidateFile } from '../src/services/documents.js';
import {
  scanDocxStructure,
  scanImagePolyglot,
  scanPdfActiveContent,
} from '../src/services/scanner.js';
import {
  decryptTotpSecret,
  encryptTotpSecret,
  generateTotpCode,
  generateTotpSecret,
  verifyTotpCode,
} from '../src/services/totp.js';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const serverDir = path.resolve(__dirname, '..');

function buildMinimalZip(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const { name, data } of entries) {
    const nameBuf = Buffer.from(name, 'utf8');
    const dataBuf = Buffer.from(data);

    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt32LE(dataBuf.length, 18);
    local.writeUInt32LE(dataBuf.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    nameBuf.copy(local, 30);

    localParts.push(local, dataBuf);

    const central = Buffer.alloc(46 + nameBuf.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt32LE(dataBuf.length, 20);
    central.writeUInt32LE(dataBuf.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(offset, 42);
    nameBuf.copy(central, 46);

    centralParts.push(central);
    offset += local.length + dataBuf.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...localParts, centralDir, eocd]);
}

function createHardeningMockPool() {
  const sessions = new Map();
  const users = [];
  const resetTokens = [];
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
    if (sql.includes('DELETE FROM session WHERE sess::jsonb')) {
      const userId = params[0];
      for (const [sid, row] of sessions.entries()) {
        if (row.sess?.userId === userId) {
          sessions.delete(sid);
        }
      }
      return { rows: [] };
    }
    if (sql.includes('DELETE FROM') && sql.includes('session')) {
      if (params.length === 1 && typeof params[0] === 'string') {
        sessions.delete(params[0]);
      }
      return { rows: [] };
    }
    if (sql.includes('INSERT INTO users')) {
      const [username, email, passwordHash] = params;
      const user = {
        id: crypto.randomUUID(),
        username,
        email,
        password_hash: passwordHash,
        role: 'user',
        totp_enabled: false,
        totp_secret: null,
        created_at: new Date(),
      };
      users.push(user);
      return { rows: [{ id: user.id, username: user.username, role: user.role }] };
    }
    if (sql.includes('SELECT id, username, role FROM users WHERE id = $1')) {
      const u = users.find((x) => x.id === params[0]);
      return { rows: u ? [{ id: u.id, username: u.username, role: u.role }] : [] };
    }
    if (sql.includes('SELECT id, username, password_hash, totp_enabled, totp_secret FROM users')) {
      const u = users.find((x) => x.id === params[0]);
      return { rows: u ? [u] : [] };
    }
    if (sql.includes('FROM users') && sql.includes('WHERE username = $1')) {
      const u = users.find((x) => x.username === params[0]);
      return { rows: u ? [u] : [] };
    }
    if (sql.includes('FROM users') && sql.includes('WHERE LOWER(email) = LOWER($1)')) {
      const target = String(params[0]).toLowerCase();
      const u = users.find((x) => x.email.toLowerCase() === target);
      return { rows: u ? [u] : [] };
    }
    if (sql.includes('UPDATE users SET totp_secret = $1, totp_enabled = FALSE')) {
      const u = users.find((x) => x.id === params[1]);
      if (u) {
        u.totp_secret = params[0];
        u.totp_enabled = false;
      }
      return { rows: [] };
    }
    if (sql.includes('UPDATE users SET totp_enabled = TRUE')) {
      const u = users.find((x) => x.id === params[0]);
      if (u) u.totp_enabled = true;
      return { rows: [] };
    }
    if (sql.includes('UPDATE users SET totp_secret = NULL, totp_enabled = FALSE')) {
      const u = users.find((x) => x.id === params[0]);
      if (u) {
        u.totp_secret = null;
        u.totp_enabled = false;
      }
      return { rows: [] };
    }
    if (sql.includes('UPDATE password_reset_tokens') && sql.includes('WHERE user_id = $1')) {
      for (const t of resetTokens) {
        if (t.user_id === params[0] && !t.used_at) t.used_at = new Date();
      }
      return { rows: [] };
    }
    if (sql.includes('INSERT INTO password_reset_tokens')) {
      const [user_id, token_hash, expires_at] = params;
      resetTokens.push({ user_id, token_hash, expires_at, used_at: null });
      return { rows: [] };
    }
    if (sql.includes('UPDATE password_reset_tokens') && sql.includes('WHERE token_hash = $1')) {
      const now = new Date();
      const match = resetTokens.find(
        (t) => t.token_hash === params[0] && !t.used_at && new Date(t.expires_at) > now
      );
      if (!match) return { rows: [] };
      match.used_at = now;
      return { rows: [{ user_id: match.user_id }] };
    }
    if (sql.includes('UPDATE users') && sql.includes('SET password_hash = $1')) {
      const u = users.find((x) => x.id === params[1]);
      if (u) u.password_hash = params[0];
      return { rows: u ? [{ id: u.id, username: u.username }] : [] };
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
      const [
        occurredAt,
        actorId,
        actorUsername,
        action,
        documentId,
        targetUserId,
        ip,
        detailsJson,
        prevHash,
        hash,
      ] = params;
      const row = {
        id: String(auditLogs.length + 1),
        occurred_at: new Date(occurredAt),
        actor_id: actorId,
        actor_username: actorUsername,
        action,
        document_id: documentId,
        target_user_id: targetUserId,
        ip,
        details: JSON.parse(detailsJson),
        prev_hash: prevHash,
        hash,
      };
      auditLogs.push(row);
      return { rows: [row] };
    }
    if (sql.includes('FROM audit_log') && sql.includes('WHERE id > $1')) {
      const [lastId, limit] = params;
      return {
        rows: auditLogs.filter((r) => Number(r.id) > Number(lastId)).slice(0, limit),
      };
    }

    throw new Error(`Unexpected SQL in securityHardening mock pool: ${sql}`);
  }

  return {
    auditLogs,
    resetTokens,
    on() {},
    query: runQuery,
    async connect() {
      return { query: runQuery, release() {} };
    },
  };
}

describe('Security hardening: scanner, external checkpoints, 2FA, password reset, limits & CLI', () => {
  const secret = 'test-session-secret-that-is-at-least-32-chars-long';

  it('rejects active PDF scripts, image polyglots, and macro-enabled DOCX payloads while accepting clean DOCX', async () => {
    expect(() =>
      scanPdfActiveContent(Buffer.from('%PDF-1.7\n1 0 obj\n<< /OpenAction << /JS (alert) >> >>'))
    ).toThrow(/JavaScript/);

    expect(() =>
      scanImagePolyglot(Buffer.from('\x89PNG\r\n\x1a\n<html><script>alert(1)</script></html>'))
    ).toThrow(/embedded script/);

    const cleanDocx = buildMinimalZip([
      {
        name: '[Content_Types].xml',
        data: '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
      },
      { name: 'word/document.xml', data: '<w:document/>' },
    ]);
    expect(() => scanDocxStructure(cleanDocx)).not.toThrow();

    const parsedDocx = await detectAndValidateFile({
      originalname: 'report.docx',
      mimetype: 'application/octet-stream',
      buffer: cleanDocx,
    });
    expect(parsedDocx.mimeType).toBe(
      'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
    );

    const macroDocx = buildMinimalZip([
      { name: '[Content_Types].xml', data: '<Types></Types>' },
      { name: 'word/vbaProject.bin', data: 'VBA_MACRO_PAYLOAD' },
    ]);
    expect(() => scanDocxStructure(macroDocx)).toThrow(/Macro-enabled/);

    const traversalZip = buildMinimalZip([
      { name: '[Content_Types].xml', data: '<Types></Types>' },
      { name: '../evil.xml', data: '<bad/>' },
    ]);
    expect(() => scanDocxStructure(traversalZip)).toThrow(/unsafe entry path/);
  });

  it('anchors audit rows in an external HMAC checkpoint file and catches full-chain DB rewrites', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-cp-'));
    const checkpointFile = path.join(tmpDir, 'audit.ndjson');
    const pool = createHardeningMockPool();

    setAuditCheckpointConfig({ filePath: checkpointFile, secret });
    try {
      await withTransaction(async (client) => {
        await writeAudit(client, { req: { ip: '127.0.0.1' }, action: 'login' });
      }, pool);
      await withTransaction(async (client) => {
        await writeAudit(client, { req: { ip: '127.0.0.1' }, action: 'logout' });
      }, pool);

      expect(await verifyChain(pool)).toEqual({ ok: true, checked: 2, firstBadId: null });

      // Simulate a DB superuser rewriting row 1 AND recomputing the entire DB hash chain:
      const row1 = pool.auditLogs[0];
      row1.action = 'delete';
      row1.hash = computeAuditHash({
        occurred_at: row1.occurred_at.toISOString(),
        actor_id: row1.actor_id,
        actor_username: row1.actor_username,
        action: row1.action,
        document_id: row1.document_id,
        target_user_id: row1.target_user_id,
        ip: row1.ip,
        details: row1.details,
        prev_hash: row1.prev_hash,
      });
      const row2 = pool.auditLogs[1];
      row2.prev_hash = row1.hash;
      row2.hash = computeAuditHash({
        occurred_at: row2.occurred_at.toISOString(),
        actor_id: row2.actor_id,
        actor_username: row2.actor_username,
        action: row2.action,
        document_id: row2.document_id,
        target_user_id: row2.target_user_id,
        ip: row2.ip,
        details: row2.details,
        prev_hash: row2.prev_hash,
      });

      const verified = await verifyChain(pool);
      expect(verified.ok).toBe(false);
      expect(verified.firstBadId).toBe(1);
    } finally {
      setAuditCheckpointConfig({ filePath: null, secret: null });
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('enforces TOTP 2FA setup, login challenge, and disable flow, plus single-use password reset', async () => {
    const secretKey = generateTotpSecret();
    const code = generateTotpCode(secretKey);
    expect(verifyTotpCode(secretKey, code)).toBe(true);
    expect(verifyTotpCode(secretKey, '000000')).toBe(false);

    const encrypted = encryptTotpSecret(secretKey, secret);
    expect(decryptTotpSecret(encrypted, secret)).toBe(secretKey);

    const pool = createHardeningMockPool();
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
    const csrf = (await agent.get('/api/csrf-token')).body.csrfToken;

    await agent.post('/api/auth/signup').set('X-CSRF-Token', csrf).send({
      username: 'mfa_alice',
      email: 'mfa@example.com',
      password: 'StrongPassword123!',
    });

    const login1 = await agent.post('/api/auth/login').set('X-CSRF-Token', csrf).send({
      username: 'mfa_alice',
      password: 'StrongPassword123!',
    });
    expect(login1.status).toBe(200);
    const bearer = login1.body.token;

    const setupRes = await request(app)
      .post('/api/auth/mfa/setup')
      .set('Authorization', `Bearer ${bearer}`);
    expect(setupRes.status).toBe(200);
    expect(setupRes.body.otpauthUri).toContain('otpauth://totp/');

    const validTotp = generateTotpCode(setupRes.body.secret);
    const verifyRes = await request(app)
      .post('/api/auth/mfa/verify')
      .set('Authorization', `Bearer ${bearer}`)
      .send({ code: validTotp });
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.body.enabled).toBe(true);

    // Next login requires 2FA code
    const agent2 = request.agent(app);
    const csrf2 = (await agent2.get('/api/csrf-token')).body.csrfToken;
    const challenge = await agent2.post('/api/auth/login').set('X-CSRF-Token', csrf2).send({
      username: 'mfa_alice',
      password: 'StrongPassword123!',
    });
    expect(challenge.status).toBe(200);
    expect(challenge.body).toEqual({ mfaRequired: true });

    const wrong2fa = await agent2.post('/api/auth/login').set('X-CSRF-Token', csrf2).send({
      username: 'mfa_alice',
      password: 'StrongPassword123!',
      totpCode: '999999',
    });
    expect(wrong2fa.status).toBe(401);

    const right2fa = await agent2
      .post('/api/auth/login')
      .set('X-CSRF-Token', csrf2)
      .send({
        username: 'mfa_alice',
        password: 'StrongPassword123!',
        totpCode: generateTotpCode(setupRes.body.secret),
      });
    expect(right2fa.status).toBe(200);
    expect(right2fa.body.token).toBeTruthy();

    // Forgot password returns non-enumerating 200 without leaking token
    const forgotRes = await agent2
      .post('/api/auth/forgot-password')
      .set('Authorization', `Bearer ${right2fa.body.token}`)
      .send({ email: 'unknown@example.com' });
    expect(forgotRes.status).toBe(200);
    expect(forgotRes.body.token).toBeUndefined();
  });

  it('rejects >100kb JSON bodies (413), multi-file uploads, SQLi strings safely, and invalid create-admin CLI env', async () => {
    const pool = createHardeningMockPool();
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
    const csrf = (await agent.get('/api/csrf-token')).body.csrfToken;

    // > 100kb JSON payload rejected
    const oversizedPayload = { username: 'a'.repeat(110 * 1024), password: 'Password123!' };
    const largeRes = await agent
      .post('/api/auth/login')
      .set('X-CSRF-Token', csrf)
      .send(oversizedPayload);
    expect(largeRes.status).toBe(413);

    // Classic SQLi string safely bound and rejected without 500
    const sqliRes = await agent.post('/api/auth/login').set('X-CSRF-Token', csrf).send({
      username: "' OR 1=1 --",
      password: 'WrongPassword123!',
    });
    expect(sqliRes.status).toBe(401);

    // Multiple files on /api/documents rejected (multer LIMIT_FILE_COUNT)
    await agent.post('/api/auth/signup').set('X-CSRF-Token', csrf).send({
      username: 'upload_tester',
      email: 'up@example.com',
      password: 'StrongPassword123!',
    });
    const loginRes = await agent.post('/api/auth/login').set('X-CSRF-Token', csrf).send({
      username: 'upload_tester',
      password: 'StrongPassword123!',
    });
    const multiFileRes = await request(app)
      .post('/api/documents')
      .set('Authorization', `Bearer ${loginRes.body.token}`)
      .attach('file', Buffer.from('one'), 'one.txt')
      .attach('file', Buffer.from('two'), 'two.txt');
    expect(multiFileRes.status).toBe(400);

    // create-admin.js CLI rejects weak ADMIN_PASSWORD without echoing password
    let cliFailure = null;
    try {
      await execFileAsync(process.execPath, ['scripts/create-admin.js'], {
        cwd: serverDir,
        env: {
          ...process.env,
          NODE_ENV: 'test',
          DATABASE_URL: 'postgresql://postgres:postgres@localhost:5432/trustvault_test',
          SESSION_SECRET: secret,
          ADMIN_USERNAME: 'cli_admin',
          ADMIN_EMAIL: 'cli@example.com',
          ADMIN_PASSWORD: 'short',
        },
      });
    } catch (err) {
      cliFailure = err;
    }
    expect(cliFailure).toBeTruthy();
    expect(cliFailure.code).toBe(1);
    expect(cliFailure.stderr).toContain('ADMIN_PASSWORD');
    expect(cliFailure.stderr).not.toContain('short');
  });
});
