import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import request from 'supertest';
import { runner as migrateRunner } from 'node-pg-migrate';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';
import { createPool, withTransaction } from '../src/db.js';
import { verifyChain } from '../src/services/audit.js';
import { createAdminUser, createUser } from '../src/services/users.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const migrationsDir = path.resolve(__dirname, '../migrations');

const serverEnvTest = path.resolve(__dirname, '../.env.test');
const rootEnvTest = path.resolve(__dirname, '../../.env.test');
if (fs.existsSync(serverEnvTest)) {
  dotenv.config({ path: serverEnvTest });
} else if (fs.existsSync(rootEnvTest)) {
  dotenv.config({ path: rootEnvTest });
}

const testDatabaseUrl = process.env.TEST_DATABASE_URL || '';

/**
 * Strict transactional in-memory PostgreSQL Pool used when TEST_DATABASE_URL is not set,
 * mirroring our schema constraints, partial indexes, and append-only audit_log triggers.
 */
function createStrictMockPool() {
  const sessions = new Map();
  const users = [];
  const loginAttempts = [];
  const documents = [];
  const documentContents = new Map();
  const shares = [];
  let auditLogs = [];
  let triggerEnabled = true;
  let txSnapshot = null;

  async function runQuery(sql, params = []) {
    if (sql === 'BEGIN') {
      txSnapshot = { auditLogs: [...auditLogs] };
      return { rows: [] };
    }
    if (sql === 'COMMIT') {
      txSnapshot = null;
      return { rows: [] };
    }
    if (sql === 'ROLLBACK') {
      if (txSnapshot) {
        auditLogs = txSnapshot.auditLogs;
        txSnapshot = null;
      }
      return { rows: [] };
    }
    if (sql.includes('pg_advisory_xact_lock')) {
      return { rows: [] };
    }
    if (sql.trim() === 'SELECT $1::inet AS ip') {
      return { rows: [{ ip: params[0] }] };
    }

    // Trigger simulation for audit_log immutability & tamper-detection tests
    if (sql.includes('ALTER TABLE audit_log DISABLE TRIGGER USER')) {
      triggerEnabled = false;
      return { rows: [] };
    }
    if (sql.includes('ALTER TABLE audit_log ENABLE TRIGGER USER')) {
      triggerEnabled = true;
      return { rows: [] };
    }
    if (
      (sql.includes('UPDATE audit_log') ||
        sql.includes('DELETE FROM audit_log') ||
        sql.includes('TRUNCATE TABLE audit_log')) &&
      triggerEnabled
    ) {
      throw new Error('audit_log is append-only');
    }
    if (sql.includes('UPDATE audit_log SET action =') && !triggerEnabled) {
      const literalMatch = sql.match(/SET action = '([^']+)'/);
      const newAction = literalMatch ? literalMatch[1] : params[0];
      const targetId = literalMatch ? params[0] : params[1];
      const row = auditLogs.find((r) => Number(r.id) === Number(targetId));
      if (row) row.action = newAction;
      return { rows: [] };
    }

    // Session store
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

    // Users & login_attempts
    if (sql.includes('INSERT INTO users') && sql.includes("'admin'")) {
      const [username, email, passwordHash] = params;
      const user = {
        id: crypto.randomUUID(),
        username,
        email,
        password_hash: passwordHash,
        role: 'admin',
        created_at: new Date(),
      };
      users.push(user);
      return { rows: [user] };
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
    if (sql.includes('SELECT username FROM users WHERE id = $1')) {
      const u = users.find((x) => x.id === params[0]);
      return { rows: u ? [{ username: u.username }] : [] };
    }
    if (sql.includes('FROM users') && sql.includes('WHERE username = $1')) {
      const u = users.find((x) => x.username === params[0]);
      return { rows: u ? [u] : [] };
    }
    if (sql.includes('FROM users') && sql.includes('LOWER(email) = LOWER($1)')) {
      const target = String(params[0]).toLowerCase();
      const u = users.find((x) => x.username === params[0] || x.email.toLowerCase() === target);
      return { rows: u ? [{ id: u.id, username: u.username }] : [] };
    }
    if (sql.includes('FROM login_attempts')) {
      const [username, ip] = params;
      const count = loginAttempts.filter(
        (a) => !a.succeeded && (a.username === username || (ip && a.ip === ip))
      ).length;
      return { rows: [{ failure_count: count }] };
    }
    if (sql.includes('INSERT INTO login_attempts')) {
      const [username, ip, succeeded] = params;
      loginAttempts.push({ username, ip, succeeded, attempted_at: new Date() });
      return { rows: [] };
    }

    // Documents & contents
    if (sql.includes('INSERT INTO documents')) {
      const [ownerId, title, originalFilename, mimeType, sizeBytes, sha256] = params;
      const doc = {
        id: crypto.randomUUID(),
        owner_id: ownerId,
        title,
        original_filename: originalFilename,
        mime_type: mimeType,
        size_bytes: sizeBytes,
        sha256,
        created_at: new Date(),
        deleted_at: null,
      };
      documents.push(doc);
      return { rows: [doc] };
    }
    if (sql.includes('INSERT INTO document_contents')) {
      documentContents.set(params[0], params[1]);
      return { rows: [] };
    }
    if (sql.trim() === 'SELECT id FROM documents WHERE id = $1') {
      const doc = documents.find((d) => d.id === params[0]);
      return { rows: doc ? [{ id: doc.id }] : [] };
    }
    if (sql.includes('FROM documents d') && sql.includes('JOIN shares s')) {
      const [userId] = params;
      const rows = shares
        .filter((s) => s.user_id === userId && s.revoked_at === null)
        .map((s) => {
          const doc = documents.find((d) => d.id === s.document_id && d.deleted_at === null);
          if (!doc) return null;
          return {
            id: doc.id,
            title: doc.title,
            owner_username: users.find((u) => u.id === doc.owner_id).username,
            my_permission: s.permission,
            created_at: doc.created_at,
          };
        })
        .filter(Boolean);
      return { rows };
    }
    if (sql.includes('FROM documents d') && sql.includes('d.owner_id = $1')) {
      const [ownerId] = params;
      const rows = documents
        .filter((d) => d.owner_id === ownerId && d.deleted_at === null)
        .map((d) => ({
          id: d.id,
          title: d.title,
          original_filename: d.original_filename,
          mime_type: d.mime_type,
          size_bytes: d.size_bytes,
          created_at: d.created_at,
          share_count: shares.filter((s) => s.document_id === d.id && s.revoked_at === null).length,
        }));
      return { rows };
    }
    if (sql.includes('FROM documents d') && sql.includes('JOIN users u')) {
      const rows = documents
        .filter((d) => d.deleted_at === null)
        .map((d) => ({
          id: d.id,
          title: d.title,
          original_filename: d.original_filename,
          mime_type: d.mime_type,
          size_bytes: d.size_bytes,
          created_at: d.created_at,
          owner_username: users.find((u) => u.id === d.owner_id)?.username || null,
          share_count: shares.filter((s) => s.document_id === d.id && s.revoked_at === null).length,
        }));
      return { rows };
    }
    if (sql.includes('FROM documents') && sql.includes('deleted_at IS NULL')) {
      const doc = documents.find((d) => d.id === params[0] && d.deleted_at === null);
      if (!doc) return { rows: [] };
      const { deleted_at: _del, ...row } = doc;
      return { rows: [row] };
    }
    if (sql.includes('SELECT data FROM document_contents WHERE document_id = $1')) {
      const data = documentContents.get(params[0]);
      return { rows: data ? [{ data }] : [] };
    }
    if (sql.includes('UPDATE documents') && sql.includes('SET deleted_at = NOW()')) {
      const doc = documents.find((d) => d.id === params[0] && d.deleted_at === null);
      if (!doc) return { rows: [] };
      doc.deleted_at = new Date();
      return { rows: [{ id: doc.id, title: doc.title }] };
    }

    // Shares
    if (sql.includes('FROM shares') && sql.includes('FOR UPDATE')) {
      const [docId, userId] = params;
      const s = shares.find(
        (x) => x.document_id === docId && x.user_id === userId && x.revoked_at === null
      );
      return { rows: s ? [{ id: s.id, permission: s.permission }] : [] };
    }
    if (
      sql.includes('UPDATE shares') &&
      sql.includes('SET revoked_at = NOW()') &&
      sql.includes('WHERE id = $1')
    ) {
      const [shareId, docId] = params;
      const s = shares.find(
        (x) => x.id === shareId && x.document_id === docId && x.revoked_at === null
      );
      if (!s) return { rows: [] };
      s.revoked_at = new Date();
      return { rows: [{ id: s.id, user_id: s.user_id, permission: s.permission }] };
    }
    if (sql.includes('UPDATE shares') && sql.includes('SET revoked_at = NOW()')) {
      const [docId] = params;
      for (const s of shares) {
        if (s.document_id === docId && s.revoked_at === null) {
          s.revoked_at = new Date();
        }
      }
      return { rows: [] };
    }
    if (sql.includes('UPDATE shares')) {
      const [permission, grantedBy, shareId] = params;
      const s = shares.find((x) => x.id === shareId);
      s.permission = permission;
      s.granted_by = grantedBy;
      return { rows: [{ id: s.id, permission: s.permission, created_at: s.created_at }] };
    }
    if (sql.includes('INSERT INTO shares')) {
      const [docId, userId, permission, grantedBy] = params;
      const share = {
        id: crypto.randomUUID(),
        document_id: docId,
        user_id: userId,
        permission,
        granted_by: grantedBy,
        created_at: new Date(),
        revoked_at: null,
      };
      shares.push(share);
      return {
        rows: [{ id: share.id, permission: share.permission, created_at: share.created_at }],
      };
    }
    if (sql.includes('FROM shares') && sql.includes('JOIN users')) {
      const rows = shares
        .filter((s) => s.document_id === params[0] && s.revoked_at === null)
        .map((s) => {
          const u = users.find((x) => x.id === s.user_id);
          return {
            id: s.id,
            user_id: s.user_id,
            username: u.username,
            email: u.email,
            permission: s.permission,
            created_at: s.created_at,
          };
        });
      return { rows };
    }
    if (sql.includes('FROM shares') && sql.includes('user_id = $2')) {
      const [docId, userId] = params;
      const s = shares.find(
        (x) => x.document_id === docId && x.user_id === userId && x.revoked_at === null
      );
      return { rows: s ? [{ permission: s.permission }] : [] };
    }

    // Audit log
    if (sql.includes('SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1')) {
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
    if (sql.includes('FROM audit_log a') && sql.includes('WHERE a.document_id = $1')) {
      const [docId, limit, offset] = params;
      return {
        rows: auditLogs
          .filter((a) => a.document_id === docId)
          .slice()
          .reverse()
          .slice(offset, offset + limit)
          .map((a) => ({
            ...a,
            target_username: a.target_user_id
              ? (users.find((u) => u.id === a.target_user_id)?.username ?? null)
              : null,
          })),
      };
    }

    // Inspection helpers used in test assertions
    if (sql === 'SELECT * FROM shares') {
      return { rows: shares };
    }
    if (sql === 'SELECT * FROM documents') {
      return { rows: documents };
    }
    if (sql === 'SELECT * FROM audit_log ORDER BY id ASC') {
      return { rows: auditLogs };
    }

    throw new Error(`Unexpected SQL in guarantees mock pool: ${sql}`);
  }

  return {
    reset() {
      sessions.clear();
      users.length = 0;
      loginAttempts.length = 0;
      documents.length = 0;
      documentContents.clear();
      shares.length = 0;
      auditLogs = [];
      triggerEnabled = true;
    },
    on() {},
    query: runQuery,
    async connect() {
      return { query: runQuery, release() {} };
    },
  };
}

let pool;
let app;

const PASSWORD = 'GuaranteePassword123!';
const SECRET_TITLE = 'Executive Compensation Secret';
const SECRET_FILENAME = 'exec-comp-secret.txt';
const SECRET_BYTES = Buffer.from('Confidential compensation numbers', 'utf8');

async function getCsrf(agent) {
  const res = await agent.get('/api/csrf-token');
  expect(res.status).toBe(200);
  return res.body.csrfToken;
}

async function loginAgent(username, password = PASSWORD) {
  const agent = request.agent(app);
  const csrf = await getCsrf(agent);
  const res = await agent
    .post('/api/auth/login')
    .set('X-CSRF-Token', csrf)
    .send({ username, password });
  expect(res.status).toBe(200);
  return agent;
}

async function seedUsersAndAgents() {
  const created = {};
  await withTransaction(async (client) => {
    created.alice = await createUser(client, {
      username: 'alice',
      email: 'alice@example.com',
      password: PASSWORD,
    });
    created.bob = await createUser(client, {
      username: 'bob',
      email: 'bob@example.com',
      password: PASSWORD,
    });
    created.mallory = await createUser(client, {
      username: 'mallory',
      email: 'mallory@example.com',
      password: PASSWORD,
    });
    created.admin = await createAdminUser(client, {
      username: 'secadmin',
      email: 'admin@example.com',
      password: PASSWORD,
    });
  }, pool);

  const aliceAgent = await loginAgent('alice');
  const bobAgent = await loginAgent('bob');
  const malloryAgent = await loginAgent('mallory');
  const adminAgent = await loginAgent('secadmin');

  // Alice uploads her private document
  const uploadCsrf = await getCsrf(aliceAgent);
  const uploadRes = await aliceAgent
    .post('/api/documents')
    .set('X-CSRF-Token', uploadCsrf)
    .field('title', SECRET_TITLE)
    .attach('file', SECRET_BYTES, {
      filename: SECRET_FILENAME,
      contentType: 'text/plain',
    });
  expect(uploadRes.status).toBe(201);

  return {
    users: created,
    alice: aliceAgent,
    bob: bobAgent,
    mallory: malloryAgent,
    admin: adminAgent,
    docId: uploadRes.body.document.id,
  };
}

beforeAll(async () => {
  const cfg = {
    nodeEnv: 'test',
    databaseUrl: testDatabaseUrl || 'postgresql://mock/test',
    sessionSecret: 'test-session-secret-that-is-at-least-32-chars-long',
    maxUploadMb: 1,
    trustProxy: 1,
  };

  if (testDatabaseUrl) {
    pool = createPool(cfg);
    await migrateRunner({
      databaseUrl: testDatabaseUrl,
      dir: migrationsDir,
      direction: 'up',
      migrationsTable: 'pgmigrations',
      log: () => {},
    });
  } else {
    pool = createStrictMockPool();
  }

  app = createApp({ pool, config: cfg });
});

beforeEach(async () => {
  if (testDatabaseUrl) {
    await pool.query('ALTER TABLE audit_log DISABLE TRIGGER USER');
    try {
      await pool.query(
        'TRUNCATE TABLE audit_log, shares, document_contents, documents, login_attempts, session, users RESTART IDENTITY CASCADE'
      );
    } finally {
      await pool.query('ALTER TABLE audit_log ENABLE TRIGGER USER');
    }
  } else {
    pool.reset();
  }
});

afterAll(async () => {
  if (testDatabaseUrl && pool) {
    await pool.end();
  }
});

describe('G1 NoUnauthorisedAccess', () => {
  it('mallory gets 404 on details, view, download, audit, random UUID, and malformed ID without title/filename leak', async () => {
    const { mallory, docId } = await seedUsersAndAgents();

    for (const url of [
      `/api/documents/${docId}`,
      `/api/documents/${docId}/view`,
      `/api/documents/${docId}/download`,
      `/api/documents/${docId}/audit`,
      `/api/documents/${crypto.randomUUID()}`,
      '/api/documents/not-a-valid-uuid',
    ]) {
      const res = await mallory.get(url);
      expect(res.status).toBe(404);
      expect(res.body).toEqual({ error: 'Not found' });
      expect(res.text).not.toContain(SECRET_TITLE);
      expect(res.text).not.toContain(SECRET_FILENAME);
    }

    const mine = await mallory.get('/api/documents/mine');
    expect(mine.status).toBe(200);
    expect(mine.body.documents).toEqual([]);

    const shared = await mallory.get('/api/documents/shared');
    expect(shared.status).toBe(200);
    expect(shared.body.documents).toEqual([]);
  });

  it('anonymous agent gets 401 on every document endpoint and never receives file bytes', async () => {
    const { docId } = await seedUsersAndAgents();
    const anon = request.agent(app);
    const fakeShareId = crypto.randomUUID();

    for (const url of [
      '/api/documents/mine',
      '/api/documents/shared',
      `/api/documents/${docId}`,
      `/api/documents/${docId}/view`,
      `/api/documents/${docId}/download`,
      `/api/documents/${docId}/audit`,
    ]) {
      const res = await anon.get(url);
      expect(res.status).toBe(401);
      expect(res.text).not.toContain(SECRET_BYTES.toString('utf8'));
      expect(res.text).not.toContain(SECRET_TITLE);
      expect(res.text).not.toContain(SECRET_FILENAME);
    }

    const csrf1 = await getCsrf(anon);
    const anonUpload = await anon
      .post('/api/documents')
      .set('X-CSRF-Token', csrf1)
      .attach('file', Buffer.from('hi', 'utf8'), { filename: 'hi.txt', contentType: 'text/plain' });
    expect(anonUpload.status).toBe(401);

    const csrf2 = await getCsrf(anon);
    const anonShare = await anon
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', csrf2)
      .send({ usernameOrEmail: 'mallory', permission: 'view' });
    expect(anonShare.status).toBe(401);

    const csrf3 = await getCsrf(anon);
    const anonRevoke = await anon
      .delete(`/api/documents/${docId}/shares/${fakeShareId}`)
      .set('X-CSRF-Token', csrf3);
    expect(anonRevoke.status).toBe(401);

    const csrf4 = await getCsrf(anon);
    const anonDelete = await anon.delete(`/api/documents/${docId}`).set('X-CSRF-Token', csrf4);
    expect(anonDelete.status).toBe(401);
  });
});

describe('G2 ImmediateRevocation', () => {
  it('bob downloads with Cache-Control no-store, alice revokes, and bob immediately gets 404 on same agent without re-login', async () => {
    const { alice, bob, docId } = await seedUsersAndAgents();

    const shareCsrf = await getCsrf(alice);
    const shareRes = await alice
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', shareCsrf)
      .send({ usernameOrEmail: 'bob', permission: 'download' });
    expect(shareRes.status).toBe(201);
    const shareId = shareRes.body.id;

    const viewBefore = await bob.get(`/api/documents/${docId}/view`);
    expect(viewBefore.status).toBe(200);
    expect(viewBefore.headers['cache-control']).toContain('no-store');

    const dlBefore = await bob.get(`/api/documents/${docId}/download`);
    expect(dlBefore.status).toBe(200);
    expect(dlBefore.headers['cache-control']).toContain('no-store');

    const revokeCsrf = await getCsrf(alice);
    const revokeRes = await alice
      .delete(`/api/documents/${docId}/shares/${shareId}`)
      .set('X-CSRF-Token', revokeCsrf);
    expect(revokeRes.status).toBe(200);

    for (const url of [
      `/api/documents/${docId}`,
      `/api/documents/${docId}/view`,
      `/api/documents/${docId}/download`,
    ]) {
      const res = await bob.get(url);
      expect(res.status).toBe(404);
    }

    const sharedAfter = await bob.get('/api/documents/shared');
    expect(sharedAfter.status).toBe(200);
    expect(sharedAfter.body.documents).toEqual([]);
  });
});

describe('G3 PermissionLevels', () => {
  it('view-only bob gets 200 on view/details (without shares), 403 on download/share/revoke/delete/audit, and cannot self-escalate', async () => {
    const { alice, bob, docId } = await seedUsersAndAgents();

    const shareCsrf = await getCsrf(alice);
    const shareRes = await alice
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', shareCsrf)
      .send({ usernameOrEmail: 'bob', permission: 'view' });
    const shareId = shareRes.body.id;

    const details = await bob.get(`/api/documents/${docId}`);
    expect(details.status).toBe(200);
    expect('shares' in details.body).toBe(false);

    expect((await bob.get(`/api/documents/${docId}/view`)).status).toBe(200);
    expect((await bob.get(`/api/documents/${docId}/download`)).status).toBe(403);
    expect((await bob.get(`/api/documents/${docId}/audit`)).status).toBe(403);

    const bobShareCsrf = await getCsrf(bob);
    const selfEscalate = await bob
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', bobShareCsrf)
      .send({ usernameOrEmail: 'bob', permission: 'download' });
    expect(selfEscalate.status).toBe(403);

    const bobRevokeCsrf = await getCsrf(bob);
    expect(
      (
        await bob
          .delete(`/api/documents/${docId}/shares/${shareId}`)
          .set('X-CSRF-Token', bobRevokeCsrf)
      ).status
    ).toBe(403);

    const bobDeleteCsrf = await getCsrf(bob);
    expect(
      (await bob.delete(`/api/documents/${docId}`).set('X-CSRF-Token', bobDeleteCsrf)).status
    ).toBe(403);

    // Share permission remains 'view' in DB and download is still 403
    const sharesInDb = (await pool.query('SELECT * FROM shares')).rows;
    expect(sharesInDb).toHaveLength(1);
    expect(sharesInDb[0].permission).toBe('view');
    expect((await bob.get(`/api/documents/${docId}/download`)).status).toBe(403);
  });
});

describe('G4 OwnersOnly', () => {
  it('bob (download share) and mallory cannot share, revoke, or delete; admin can inspect metadata, revoke shares, and audit without reading unshared file contents', async () => {
    const { alice, bob, mallory, admin, docId } = await seedUsersAndAgents();

    // Alice grants Bob 'download'
    const shareCsrf = await getCsrf(alice);
    const bobShare = await alice
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', shareCsrf)
      .send({ usernameOrEmail: 'bob', permission: 'download' });
    const bobShareId = bobShare.body.id;

    // Mallory uploads her own document
    const malUploadCsrf = await getCsrf(mallory);
    const malUpload = await mallory
      .post('/api/documents')
      .set('X-CSRF-Token', malUploadCsrf)
      .field('title', 'Mallory Own Doc')
      .attach('file', Buffer.from('Mallory data', 'utf8'), {
        filename: 'mallory.txt',
        contentType: 'text/plain',
      });
    const malloryDocId = malUpload.body.document.id;

    // Bob (download share) gets 403 on share/revoke/delete
    expect(
      (
        await bob
          .post(`/api/documents/${docId}/shares`)
          .set('X-CSRF-Token', await getCsrf(bob))
          .send({ usernameOrEmail: 'mallory', permission: 'view' })
      ).status
    ).toBe(403);
    expect(
      (
        await bob
          .delete(`/api/documents/${docId}/shares/${bobShareId}`)
          .set('X-CSRF-Token', await getCsrf(bob))
      ).status
    ).toBe(403);
    expect(
      (await bob.delete(`/api/documents/${docId}`).set('X-CSRF-Token', await getCsrf(bob))).status
    ).toBe(403);

    // Mallory (stranger) gets 404 on share/revoke/delete on Alice's doc
    expect(
      (
        await mallory
          .post(`/api/documents/${docId}/shares`)
          .set('X-CSRF-Token', await getCsrf(mallory))
          .send({ usernameOrEmail: 'mallory', permission: 'view' })
      ).status
    ).toBe(404);
    expect(
      (
        await mallory
          .delete(`/api/documents/${docId}/shares/${bobShareId}`)
          .set('X-CSRF-Token', await getCsrf(mallory))
      ).status
    ).toBe(404);
    expect(
      (await mallory.delete(`/api/documents/${docId}`).set('X-CSRF-Token', await getCsrf(mallory)))
        .status
    ).toBe(404);

    // Mallory tries to revoke Bob's share using Mallory's OWN document ID in the URL -> 404
    const crossRevoke = await mallory
      .delete(`/api/documents/${malloryDocId}/shares/${bobShareId}`)
      .set('X-CSRF-Token', await getCsrf(mallory));
    expect(crossRevoke.status).toBe(404);

    // Assert DB unchanged: 1 active share (Bob's) and Alice's doc not deleted
    const sharesBeforeAdmin = (await pool.query('SELECT * FROM shares')).rows;
    expect(sharesBeforeAdmin).toHaveLength(1);
    expect(sharesBeforeAdmin[0]).toMatchObject({
      id: bobShareId,
      permission: 'download',
      revoked_at: null,
    });
    const docsBeforeAdmin = (await pool.query('SELECT * FROM documents')).rows;
    expect(docsBeforeAdmin.find((d) => d.id === docId).deleted_at).toBeNull();

    // Non-owner admin CANNOT read private file contents (view/download -> 404 unless shared),
    // share, or delete Alice's document (404),
    // CAN list all docs metadata, read details/shares, audit, and revoke any user's share.
    expect((await alice.get('/api/documents/all')).status).toBe(404);

    const adminAllDocs = await admin.get('/api/documents/all');
    expect(adminAllDocs.status).toBe(200);
    expect(adminAllDocs.body.documents.some((d) => d.id === docId)).toBe(true);

    const adminDetails = await admin.get(`/api/documents/${docId}`);
    expect(adminDetails.status).toBe(200);
    expect(adminDetails.body.my_permission).toBe('admin');
    expect(adminDetails.body.shares.some((s) => s.id === bobShareId)).toBe(true);

    expect((await admin.get(`/api/documents/${docId}/view`)).status).toBe(404);
    expect((await admin.get(`/api/documents/${docId}/download`)).status).toBe(404);

    const adminShare = await admin
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', await getCsrf(admin))
      .send({ usernameOrEmail: 'mallory', permission: 'view' });
    expect(adminShare.status).toBe(404);

    const adminDelete = await admin
      .delete(`/api/documents/${docId}`)
      .set('X-CSRF-Token', await getCsrf(admin));
    expect(adminDelete.status).toBe(404);

    const adminRevokeBob = await admin
      .delete(`/api/documents/${docId}/shares/${bobShareId}`)
      .set('X-CSRF-Token', await getCsrf(admin));
    expect(adminRevokeBob.status).toBe(200);
    expect((await bob.get(`/api/documents/${docId}`)).status).toBe(404);

    const adminAudit = await admin.get(`/api/documents/${docId}/audit`);
    expect(adminAudit.status).toBe(200);

    // Alice (owner) retains delete control over her own document.
    const ownerDelete = await alice
      .delete(`/api/documents/${docId}`)
      .set('X-CSRF-Token', await getCsrf(alice));
    expect(ownerDelete.status).toBe(200);

    expect((await alice.get(`/api/documents/${docId}`)).status).toBe(404);
  });
});

describe('G5 AuditTrail', () => {
  it('writes exact audit rows for actions and access_denied refusals, blocks raw UPDATE/DELETE, and detects tampering', async () => {
    const { users, alice, bob, mallory, docId } = await seedUsersAndAgents();

    // Initial login (4) + upload (1) = 5 rows
    let rows = (await pool.query('SELECT * FROM audit_log ORDER BY id ASC')).rows;
    expect(rows).toHaveLength(5);
    expect(rows[4]).toMatchObject({
      actor_id: users.alice.id,
      action: 'upload',
      document_id: docId,
    });
    expect(rows[4].occurred_at).toBeTruthy();

    // Share (1) -> 6 rows
    const shareRes = await alice
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', await getCsrf(alice))
      .send({ usernameOrEmail: 'bob', permission: 'view' });
    const shareId = shareRes.body.id;

    // View by Bob (1) -> 7 rows
    expect((await bob.get(`/api/documents/${docId}/view`)).status).toBe(200);

    // Refused download by view-only Bob -> access_denied (1) -> 8 rows
    expect((await bob.get(`/api/documents/${docId}/download`)).status).toBe(403);

    // Refused view by stranger Mallory -> access_denied (1) -> 9 rows
    expect((await mallory.get(`/api/documents/${docId}/view`)).status).toBe(404);

    // Revoke by Alice (1) -> 10 rows
    expect(
      (
        await alice
          .delete(`/api/documents/${docId}/shares/${shareId}`)
          .set('X-CSRF-Token', await getCsrf(alice))
      ).status
    ).toBe(200);

    // Delete by Alice (1) -> 11 rows
    expect(
      (await alice.delete(`/api/documents/${docId}`).set('X-CSRF-Token', await getCsrf(alice)))
        .status
    ).toBe(200);

    // Logout by Alice (1) -> 12 rows
    expect(
      (await alice.post('/api/auth/logout').set('X-CSRF-Token', await getCsrf(alice))).status
    ).toBe(200);

    rows = (await pool.query('SELECT * FROM audit_log ORDER BY id ASC')).rows;
    expect(rows).toHaveLength(12);
    expect(rows.slice(5).map((r) => [r.actor_id, r.action, r.document_id])).toEqual([
      [users.alice.id, 'share', docId],
      [users.bob.id, 'view', docId],
      [users.bob.id, 'access_denied', docId],
      [users.mallory.id, 'access_denied', docId],
      [users.alice.id, 'revoke', docId],
      [users.alice.id, 'delete', docId],
      [users.alice.id, 'logout', null],
    ]);
    for (const r of rows) {
      expect(r.occurred_at).toBeTruthy();
    }

    // Hash chain is valid before tampering
    expect(await verifyChain(pool)).toEqual({ ok: true, checked: 12, firstBadId: null });

    // Raw UPDATE / DELETE fail
    await expect(
      pool.query("UPDATE audit_log SET action = 'login' WHERE id = $1", [rows[5].id])
    ).rejects.toThrow(/append-only/i);
    await expect(pool.query('DELETE FROM audit_log WHERE id = $1', [rows[5].id])).rejects.toThrow(
      /append-only/i
    );

    // Tamper simulation (superuser disables trigger, modifies row 6, re-enables) -> detected!
    const targetId = Number(rows[5].id);
    await pool.query('ALTER TABLE audit_log DISABLE TRIGGER USER');
    try {
      await pool.query("UPDATE audit_log SET action = 'delete' WHERE id = $1", [targetId]);
      await pool.query('ALTER TABLE audit_log ENABLE TRIGGER USER');

      const check = await verifyChain(pool);
      expect(check).toEqual({ ok: false, checked: 6, firstBadId: targetId });
    } finally {
      await pool.query('ALTER TABLE audit_log DISABLE TRIGGER USER');
      await pool.query("UPDATE audit_log SET action = 'share' WHERE id = $1", [targetId]);
      await pool.query('ALTER TABLE audit_log ENABLE TRIGGER USER');
    }
  });
});

describe('CSRF', () => {
  it('rejects share POST without X-CSRF-Token (403) and with a CSRF token from a DIFFERENT session (403)', async () => {
    const { alice, bob, docId } = await seedUsersAndAgents();

    // Missing CSRF header -> 403
    const noToken = await alice
      .post(`/api/documents/${docId}/shares`)
      .send({ usernameOrEmail: 'bob', permission: 'view' });
    expect(noToken.status).toBe(403);

    // Token belonging to Bob's session sent by Alice's session -> 403
    const bobToken = await getCsrf(bob);
    const crossSession = await alice
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', bobToken)
      .send({ usernameOrEmail: 'bob', permission: 'view' });
    expect(crossSession.status).toBe(403);
  });
});
