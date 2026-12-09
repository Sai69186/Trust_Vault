import crypto from 'node:crypto';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';

const ALICE_ID = '11111111-1111-4111-8111-111111111111';
const BOB_ID = '22222222-2222-4222-8222-222222222222';
const CHARLIE_ID = '33333333-3333-4333-8333-333333333333';
const ADMIN_ID = '44444444-4444-4444-8444-444444444444';

function createAuditRoutesMockPool() {
  const sessions = new Map();
  const users = new Map([
    [ALICE_ID, { id: ALICE_ID, username: 'alice', email: 'alice@example.com', role: 'user' }],
    [BOB_ID, { id: BOB_ID, username: 'bob', email: 'bob@example.com', role: 'user' }],
    [
      CHARLIE_ID,
      { id: CHARLIE_ID, username: 'charlie', email: 'charlie@example.com', role: 'user' },
    ],
    [ADMIN_ID, { id: ADMIN_ID, username: 'secadmin', email: 'admin@example.com', role: 'admin' }],
  ]);
  const documents = [];
  const documentContents = new Map();
  const shares = [];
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

    // Users
    if (sql.includes('SELECT id, username, role FROM users WHERE id = $1')) {
      const u = users.get(params[0]);
      return { rows: u ? [{ id: u.id, username: u.username, role: u.role }] : [] };
    }
    if (sql.includes('SELECT username FROM users WHERE id = $1')) {
      const u = users.get(params[0]);
      return { rows: u ? [{ username: u.username }] : [] };
    }
    if (sql.includes('FROM users') && sql.includes('LOWER(email) = LOWER($1)')) {
      const target = String(params[0]).toLowerCase();
      const u = Array.from(users.values()).find(
        (x) => x.username === params[0] || x.email.toLowerCase() === target
      );
      return { rows: u ? [{ id: u.id, username: u.username }] : [] };
    }

    // Documents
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
    if (sql.includes('FROM documents') && sql.includes('deleted_at IS NULL')) {
      const doc = documents.find((d) => d.id === params[0] && d.deleted_at === null);
      if (!doc) return { rows: [] };
      const { deleted_at: _del, ...row } = doc;
      return { rows: [row] };
    }

    // Shares
    if (sql.includes('FROM shares') && sql.includes('FOR UPDATE')) {
      const [docId, userId] = params;
      const s = shares.find(
        (x) => x.document_id === docId && x.user_id === userId && x.revoked_at === null
      );
      return { rows: s ? [{ id: s.id, permission: s.permission }] : [] };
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
    if (sql.includes('FROM shares') && sql.includes('user_id = $2')) {
      const [docId, userId] = params;
      const s = shares.find(
        (x) => x.document_id === docId && x.user_id === userId && x.revoked_at === null
      );
      return { rows: s ? [{ permission: s.permission }] : [] };
    }

    // Audit writes & reads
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
      const rows = auditLogs
        .filter((a) => a.document_id === docId)
        .slice()
        .reverse()
        .slice(offset, offset + limit)
        .map((a) => ({
          ...a,
          target_username: a.target_user_id
            ? (users.get(a.target_user_id)?.username ?? null)
            : null,
        }));
      return { rows };
    }
    if (sql.includes('FROM audit_log a') && sql.includes('WHERE d.owner_id = $1')) {
      const [ownerId, limit, offset] = params;
      const ownedDocIds = new Set(documents.filter((d) => d.owner_id === ownerId).map((d) => d.id));
      const rows = auditLogs
        .filter((a) => a.document_id && ownedDocIds.has(a.document_id))
        .slice()
        .reverse()
        .slice(offset, offset + limit)
        .map((a) => ({
          ...a,
          document_title: documents.find((d) => d.id === a.document_id)?.title ?? null,
          target_username: a.target_user_id
            ? (users.get(a.target_user_id)?.username ?? null)
            : null,
        }));
      return { rows };
    }
    if (sql.includes('FROM audit_log a') && sql.includes('a.actor_username ILIKE')) {
      const [actionFilter, usernamePattern, limit, offset] = params;
      const needle = usernamePattern ? usernamePattern.replace(/^%|%$/g, '').toLowerCase() : null;

      const rows = auditLogs
        .slice()
        .reverse()
        .map((a) => ({
          ...a,
          document_title: a.document_id
            ? (documents.find((d) => d.id === a.document_id)?.title ?? null)
            : null,
          target_username: a.target_user_id
            ? (users.get(a.target_user_id)?.username ?? null)
            : null,
        }))
        .filter((a) => {
          if (actionFilter && a.action !== actionFilter) return false;
          if (needle) {
            const actorMatch = (a.actor_username || '').toLowerCase().includes(needle);
            const targetMatch = (a.target_username || '').toLowerCase().includes(needle);
            if (!actorMatch && !targetMatch) return false;
          }
          return true;
        })
        .slice(offset, offset + limit);

      return { rows };
    }
    if (sql.includes('FROM shares s') && sql.includes('JOIN users ou')) {
      const [limit, offset] = params;
      const rows = shares
        .slice()
        .sort((a, b) => b.created_at - a.created_at)
        .slice(offset, offset + limit)
        .map((s) => {
          const doc = documents.find((d) => d.id === s.document_id);
          return {
            id: s.id,
            document_id: s.document_id,
            document_title: doc?.title ?? 'Document',
            document_deleted: Boolean(doc?.deleted_at),
            owner_username: users.get(doc?.owner_id)?.username ?? null,
            shared_with_username: users.get(s.user_id)?.username ?? null,
            shared_with_email: users.get(s.user_id)?.email ?? null,
            granted_by_username: users.get(s.granted_by)?.username ?? null,
            permission: s.permission,
            created_at: s.created_at,
            revoked_at: s.revoked_at,
          };
        });
      return { rows };
    }

    throw new Error(`Unexpected SQL in auditRoutes mock pool: ${sql}`);
  }

  return {
    sessions,
    auditLogs,
    on() {},
    query: runQuery,
    async connect() {
      return { query: runQuery, release() {} };
    },
  };
}

async function createAgent(app, pool, userId) {
  const agent = request.agent(app);
  const csrfRes = await agent.get('/api/csrf-token');
  const setCookie = csrfRes.headers['set-cookie']?.[0] || '';
  const match = setCookie.match(/tv\.sid=s%3A([^.]+)\./);
  const sid = decodeURIComponent(match[1]);
  pool.sessions.get(sid).sess.userId = userId;
  return { agent, csrfToken: csrfRes.body.csrfToken };
}

async function setupAuditEnv() {
  const pool = createAuditRoutesMockPool();
  const app = createApp({
    pool,
    config: {
      nodeEnv: 'test',
      databaseUrl: 'postgresql://mock/test',
      sessionSecret: 'test-session-secret-that-is-at-least-32-chars-long',
      maxUploadMb: 1,
      trustProxy: 1,
    },
  });

  const alice = await createAgent(app, pool, ALICE_ID);
  const bob = await createAgent(app, pool, BOB_ID);
  const charlie = await createAgent(app, pool, CHARLIE_ID);
  const admin = await createAgent(app, pool, ADMIN_ID);

  // Alice uploads a doc and shares download permission with Bob
  const upload = await alice.agent
    .post('/api/documents')
    .set('X-CSRF-Token', alice.csrfToken)
    .field('title', 'Audit Target Doc')
    .attach('file', Buffer.from('Hello audit', 'utf8'), {
      filename: 'audit.txt',
      contentType: 'text/plain',
    });
  const docId = upload.body.document.id;

  await alice.agent
    .post(`/api/documents/${docId}/shares`)
    .set('X-CSRF-Token', alice.csrfToken)
    .send({ usernameOrEmail: 'bob', permission: 'download' });

  return { app, pool, alice, bob, charlie, admin, docId };
}

describe('Read-only audit routes', () => {
  it('owner sees their doc log newest first; grantee (even download) gets 403; stranger gets 404', async () => {
    const { alice, bob, charlie, docId } = await setupAuditEnv();

    const ownerAudit = await alice.agent.get(`/api/documents/${docId}/audit?page=1`);
    expect(ownerAudit.status).toBe(200);
    expect(ownerAudit.body.logs).toHaveLength(2);
    // Newest first: 'share' then 'upload'
    expect(ownerAudit.body.logs[0]).toMatchObject({
      actor_username: 'alice',
      action: 'share',
      target_username: 'bob',
    });
    expect(ownerAudit.body.logs[0].occurred_at).toMatch(/Z$/);
    expect(ownerAudit.body.logs[1]).toMatchObject({
      actor_username: 'alice',
      action: 'upload',
    });

    // Invalid page fails Zod validation -> 400
    expect((await alice.agent.get(`/api/documents/${docId}/audit?page=0`)).status).toBe(400);

    // Download-share grantee Bob -> 403 Forbidden
    const bobAudit = await bob.agent.get(`/api/documents/${docId}/audit`);
    expect(bobAudit.status).toBe(403);

    // Stranger Charlie -> 404 Not found
    const charlieAudit = await charlie.agent.get(`/api/documents/${docId}/audit`);
    expect(charlieAudit.status).toBe(404);
  });

  it('non-admin gets 404 on /api/audit and /api/audit/verify; admin can filter and verify chain', async () => {
    const { alice, admin, docId } = await setupAuditEnv();

    // Non-admin receives 404 (not 403) and generates access_denied audit entries
    const deniedList = await alice.agent.get('/api/audit');
    expect(deniedList.status).toBe(404);
    expect(deniedList.headers['cache-control']).toBe('no-store, private');

    const deniedVerify = await alice.agent.get('/api/audit/verify');
    expect(deniedVerify.status).toBe(404);

    // Admin reads all logs with empty query params (as sent by filter form)
    const adminAll = await admin.agent.get('/api/audit?action=&username=&page=');
    expect(adminAll.status).toBe(200);
    expect(adminAll.headers['cache-control']).toBe('no-store, private');
    expect(adminAll.body.logs.length).toBeGreaterThanOrEqual(4);
    expect(
      adminAll.body.logs.filter((r) => r.action === 'access_denied' && r.actor_username === 'alice')
    ).toHaveLength(2);

    // Admin filters by action and username
    const filtered = await admin.agent.get('/api/audit?action=share&username=bob&page=1');
    expect(filtered.status).toBe(200);
    expect(filtered.body.logs).toHaveLength(1);
    expect(filtered.body.logs[0]).toMatchObject({
      action: 'share',
      actor_username: 'alice',
      target_username: 'bob',
      document_id: docId,
    });

    // Admin verifies hash chain
    const verifyRes = await admin.agent.get('/api/audit/verify');
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.body).toEqual({
      ok: true,
      checked: adminAll.body.logs.length,
      firstBadId: null,
    });
  });

  it('GET /api/audit/mine returns only logs for documents owned by the caller', async () => {
    const { alice, bob, docId } = await setupAuditEnv();

    const aliceMine = await alice.agent.get('/api/audit/mine');
    expect(aliceMine.status).toBe(200);
    expect(aliceMine.body.logs).toHaveLength(2);
    expect(aliceMine.body.logs.every((r) => r.document_id === docId)).toBe(true);

    const bobMine = await bob.agent.get('/api/audit/mine');
    expect(bobMine.status).toBe(200);
    expect(bobMine.body.logs).toEqual([]);
  });

  it('GET /api/audit/shares lets admin audit all documents shared across members, and blocks non-admins with 404', async () => {
    const { alice, bob, charlie, admin, docId } = await setupAuditEnv();

    // Charlie uploads a second document and shares view-only with Alice
    const secondUpload = await charlie.agent
      .post('/api/documents')
      .set('X-CSRF-Token', charlie.csrfToken)
      .field('title', 'Charlie Shared Plan')
      .attach('file', Buffer.from('Plan details', 'utf8'), {
        filename: 'plan.txt',
        contentType: 'text/plain',
      });
    const charlieDocId = secondUpload.body.document.id;

    await charlie.agent
      .post(`/api/documents/${charlieDocId}/shares`)
      .set('X-CSRF-Token', charlie.csrfToken)
      .send({ usernameOrEmail: 'alice', permission: 'view' });

    // Non-admins receive 404 on /api/audit/shares
    expect((await alice.agent.get('/api/audit/shares')).status).toBe(404);
    expect((await bob.agent.get('/api/audit/shares')).status).toBe(404);

    // Admin sees shared documents across ALL members (both Alice->Bob and Charlie->Alice)
    const adminShares = await admin.agent.get('/api/audit/shares?page=1');
    expect(adminShares.status).toBe(200);
    expect(adminShares.body.shares).toHaveLength(2);
    expect(adminShares.body.shares).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          document_id: docId,
          document_title: 'Audit Target Doc',
          owner_username: 'alice',
          shared_with_username: 'bob',
          permission: 'download',
          document_deleted: false,
        }),
        expect.objectContaining({
          document_id: charlieDocId,
          document_title: 'Charlie Shared Plan',
          owner_username: 'charlie',
          shared_with_username: 'alice',
          permission: 'view',
          document_deleted: false,
        }),
      ])
    );

    // Admin can audit either member's shared document audit trail, while Alice cannot audit Charlie's doc
    expect((await admin.agent.get(`/api/documents/${charlieDocId}/audit`)).status).toBe(200);
    expect((await alice.agent.get(`/api/documents/${charlieDocId}/audit`)).status).toBe(403);
  });

  it('POST/PUT/PATCH/DELETE on audit URLs are refused with 404', async () => {
    const { admin, docId } = await setupAuditEnv();
    const auditUrls = [
      '/api/audit',
      '/api/audit/shares',
      '/api/audit/verify',
      '/api/audit/mine',
      `/api/documents/${docId}/audit`,
    ];

    for (const url of auditUrls) {
      for (const method of ['post', 'put', 'patch', 'delete']) {
        const res = await admin.agent[method](url).set('X-CSRF-Token', admin.csrfToken).send({});
        expect(res.status).toBe(404);
      }
    }
  });

  it('unknown /api routes return 404 JSON even when unauthenticated, while audit routes return 401', async () => {
    const { app, docId } = await setupAuditEnv();
    const anon = request.agent(app);

    const missingRes = await anon.get('/api/does-not-exist');
    expect(missingRes.status).toBe(404);
    expect(missingRes.body).toEqual({ error: 'Not found' });

    for (const url of [
      '/api/audit',
      '/api/audit/verify',
      '/api/audit/mine',
      `/api/documents/${docId}/audit`,
    ]) {
      const res = await anon.get(url);
      expect(res.status).toBe(401);
    }
  });
});
