import crypto from 'node:crypto';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';

const ALICE_ID = '11111111-1111-4111-8111-111111111111';
const BOB_ID = '22222222-2222-4222-8222-222222222222';
const CHARLIE_ID = '33333333-3333-4333-8333-333333333333';

function createSharesMockPool() {
  const sessions = new Map();
  const users = new Map([
    [ALICE_ID, { id: ALICE_ID, username: 'alice', email: 'alice@example.com', role: 'user' }],
    [BOB_ID, { id: BOB_ID, username: 'bob', email: 'bob@example.com', role: 'user' }],
    [
      CHARLIE_ID,
      { id: CHARLIE_ID, username: 'charlie', email: 'charlie@example.com', role: 'user' },
    ],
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
    if (sql.trim() === 'SELECT id FROM documents WHERE id = $1') {
      const doc = documents.find((d) => d.id === params[0]);
      return { rows: doc ? [{ id: doc.id }] : [] };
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
      const found = Array.from(users.values()).find(
        (u) => u.username === params[0] || u.email.toLowerCase() === target
      );
      return { rows: found ? [{ id: found.id, username: found.username }] : [] };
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
    if (sql.includes('FROM documents d') && sql.includes('JOIN shares s')) {
      const [userId] = params;
      const rows = shares
        .filter((s) => s.user_id === userId && s.revoked_at === null)
        .map((s) => {
          const doc = documents.find((d) => d.id === s.document_id && d.deleted_at === null);
          if (!doc) return null;
          const owner = users.get(doc.owner_id);
          return {
            id: doc.id,
            title: doc.title,
            owner_username: owner.username,
            my_permission: s.permission,
            created_at: doc.created_at,
          };
        })
        .filter(Boolean);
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

    // Shares
    if (sql.includes('FROM shares') && sql.includes('FOR UPDATE')) {
      const [docId, userId] = params;
      const found = shares.find(
        (s) => s.document_id === docId && s.user_id === userId && s.revoked_at === null
      );
      return { rows: found ? [{ id: found.id, permission: found.permission }] : [] };
    }
    if (sql.includes('UPDATE shares') && sql.includes('SET revoked_at = NOW()')) {
      const [shareId, docId] = params;
      const found = shares.find(
        (s) => s.id === shareId && s.document_id === docId && s.revoked_at === null
      );
      if (!found) {
        return { rows: [] };
      }
      found.revoked_at = new Date();
      return {
        rows: [{ id: found.id, user_id: found.user_id, permission: found.permission }],
      };
    }
    if (sql.includes('UPDATE shares')) {
      const [permission, grantedBy, shareId] = params;
      const found = shares.find((s) => s.id === shareId);
      found.permission = permission;
      found.granted_by = grantedBy;
      return {
        rows: [{ id: found.id, permission: found.permission, created_at: found.created_at }],
      };
    }
    if (sql.includes('INSERT INTO shares')) {
      const [docId, userId, permission, grantedBy] = params;
      const duplicate = shares.find(
        (s) => s.document_id === docId && s.user_id === userId && s.revoked_at === null
      );
      if (duplicate) {
        const err = new Error('duplicate key');
        err.code = '23505';
        throw err;
      }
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
      const [docId] = params;
      const rows = shares
        .filter((s) => s.document_id === docId && s.revoked_at === null)
        .map((s) => {
          const u = users.get(s.user_id);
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
      const found = shares.find(
        (s) => s.document_id === docId && s.user_id === userId && s.revoked_at === null
      );
      return { rows: found ? [{ permission: found.permission }] : [] };
    }

    throw new Error(`Unexpected SQL in mock pool: ${sql}`);
  }

  return {
    sessions,
    documents,
    shares,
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

async function setupEnv() {
  const pool = createSharesMockPool();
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

  const upload = await alice.agent
    .post('/api/documents')
    .set('X-CSRF-Token', alice.csrfToken)
    .field('title', 'Alice Private File')
    .attach('file', Buffer.from('Top secret content', 'utf8'), {
      filename: 'secret.txt',
      contentType: 'text/plain',
    });
  expect(upload.status).toBe(201);

  return { pool, alice, bob, charlie, docId: upload.body.document.id };
}

describe('POST /api/documents/:id/shares', () => {
  it('owner shares view -> grantee can view details and inline file', async () => {
    const { alice, bob, docId } = await setupEnv();

    const shareRes = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ usernameOrEmail: 'bob', permission: 'view' });

    expect(shareRes.status).toBe(201);
    expect(shareRes.body).toMatchObject({
      username: 'bob',
      permission: 'view',
    });
    expect(shareRes.body.id).toBeTruthy();

    const bobDetails = await bob.agent.get(`/api/documents/${docId}`);
    expect(bobDetails.status).toBe(200);
    expect(bobDetails.body.my_permission).toBe('view');

    const bobView = await bob.agent.get(`/api/documents/${docId}/view`);
    expect(bobView.status).toBe(200);
  });

  it("Bob (not owner/not shared) trying to share Alice's doc gets 404", async () => {
    const { bob, docId } = await setupEnv();

    const res = await bob.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', bob.csrfToken)
      .send({ usernameOrEmail: 'charlie', permission: 'view' });

    expect(res.status).toBe(404);
    expect(res.body).toEqual({ error: 'Not found' });
  });

  it('a download-share grantee trying to share onward gets 403', async () => {
    const { alice, bob, docId } = await setupEnv();

    await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ usernameOrEmail: 'bob@example.com', permission: 'download' });

    const onwardShare = await bob.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', bob.csrfToken)
      .send({ usernameOrEmail: 'charlie', permission: 'view' });

    expect(onwardShare.status).toBe(403);
    expect(onwardShare.body).toEqual({ error: 'Forbidden' });
  });

  it("rejects permission 'owner' with 400", async () => {
    const { alice, docId } = await setupEnv();

    const res = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ usernameOrEmail: 'bob', permission: 'owner' });

    expect(res.status).toBe(400);
  });

  it('re-sharing updates existing active share permission with no second active row', async () => {
    const { pool, alice, bob, docId } = await setupEnv();

    const first = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ usernameOrEmail: 'bob', permission: 'view' });
    expect(first.status).toBe(201);

    const second = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ usernameOrEmail: 'bob', permission: 'download' });
    expect(second.status).toBe(200);
    expect(second.body.id).toBe(first.body.id);
    expect(second.body.permission).toBe('download');

    const activeShares = pool.shares.filter(
      (s) => s.document_id === docId && s.user_id === BOB_ID && s.revoked_at === null
    );
    expect(activeShares).toHaveLength(1);
    expect(activeShares[0].permission).toBe('download');

    const dl = await bob.agent.get(`/api/documents/${docId}/download`);
    expect(dl.status).toBe(200);
  });

  it('rejects share request without CSRF header with 403', async () => {
    const { alice, docId } = await setupEnv();

    const res = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .send({ usernameOrEmail: 'bob', permission: 'view' });

    expect(res.status).toBe(403);
  });

  it('returns 404 No such user when recipient does not exist and 400 when sharing with owner', async () => {
    const { alice, docId } = await setupEnv();

    const missing = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ usernameOrEmail: 'nobody', permission: 'view' });
    expect(missing.status).toBe(404);
    expect(missing.body).toEqual({ error: 'No such user' });

    const selfShare = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ usernameOrEmail: 'alice', permission: 'view' });
    expect(selfShare.status).toBe(400);
  });
});

describe('DELETE /api/documents/:id/shares/:shareId (G2 revocation)', () => {
  it('revocation is immediate: Bob downloads OK, Alice revokes, Bob gets 404 on details/view/download with same agent', async () => {
    const { alice, bob, docId } = await setupEnv();

    const shareRes = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ usernameOrEmail: 'bob', permission: 'download' });
    expect(shareRes.status).toBe(201);
    const shareId = shareRes.body.id;

    // Before revoke: Bob downloads 200 OK
    const dlBefore = await bob.agent.get(`/api/documents/${docId}/download`);
    expect(dlBefore.status).toBe(200);

    // Alice revokes Bob's share
    const revokeRes = await alice.agent
      .delete(`/api/documents/${docId}/shares/${shareId}`)
      .set('X-CSRF-Token', alice.csrfToken);
    expect(revokeRes.status).toBe(200);
    expect(revokeRes.body).toEqual({ ok: true });

    // Immediately after revoke, same agent + same session gets 404 on all endpoints
    for (const url of [
      `/api/documents/${docId}`,
      `/api/documents/${docId}/view`,
      `/api/documents/${docId}/download`,
    ]) {
      const res = await bob.agent.get(url);
      expect(res.status).toBe(404);
      expect(res.body).toEqual({ error: 'Not found' });
    }
  });

  it("revoking share X with document Y's id in the URL returns 404 and keeps share X active", async () => {
    const { pool, alice, bob, docId: docXId } = await setupEnv();

    // Alice uploads a second document Y
    const uploadY = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .field('title', 'Document Y')
      .attach('file', Buffer.from('Doc Y body', 'utf8'), {
        filename: 'docy.txt',
        contentType: 'text/plain',
      });
    expect(uploadY.status).toBe(201);
    const docYId = uploadY.body.document.id;

    // Share doc X with Bob (shareXId)
    const shareX = await alice.agent
      .post(`/api/documents/${docXId}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ usernameOrEmail: 'bob', permission: 'download' });
    const shareXId = shareX.body.id;

    // Attempt to revoke share X under document Y's URL
    const mixedRevoke = await alice.agent
      .delete(`/api/documents/${docYId}/shares/${shareXId}`)
      .set('X-CSRF-Token', alice.csrfToken);
    expect(mixedRevoke.status).toBe(404);

    // Share X must remain active and Bob can still download doc X
    const stored = pool.shares.find((s) => s.id === shareXId);
    expect(stored.revoked_at).toBeNull();
    const bobDl = await bob.agent.get(`/api/documents/${docXId}/download`);
    expect(bobDl.status).toBe(200);
  });

  it('refuses when Bob (recipient) or Mallory (stranger) tries to revoke, leaving share active', async () => {
    const { pool, alice, bob, charlie: mallory, docId } = await setupEnv();

    const shareRes = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ usernameOrEmail: 'bob', permission: 'download' });
    const shareId = shareRes.body.id;

    // Bob (recipient with download access) gets 403 Forbidden
    const bobRevoke = await bob.agent
      .delete(`/api/documents/${docId}/shares/${shareId}`)
      .set('X-CSRF-Token', bob.csrfToken);
    expect(bobRevoke.status).toBe(403);

    // Mallory (stranger with zero access) gets 404 Not found
    const malloryRevoke = await mallory.agent
      .delete(`/api/documents/${docId}/shares/${shareId}`)
      .set('X-CSRF-Token', mallory.csrfToken);
    expect(malloryRevoke.status).toBe(404);

    // Share stays active
    const stored = pool.shares.find((s) => s.id === shareId);
    expect(stored.revoked_at).toBeNull();
    expect((await bob.agent.get(`/api/documents/${docId}/download`)).status).toBe(200);
  });

  it('re-sharing after revoke creates a new active share and restores access while preserving revoked history', async () => {
    const { pool, alice, bob, docId } = await setupEnv();

    const first = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ usernameOrEmail: 'bob', permission: 'view' });
    const firstShareId = first.body.id;

    const revoke = await alice.agent
      .delete(`/api/documents/${docId}/shares/${firstShareId}`)
      .set('X-CSRF-Token', alice.csrfToken);
    expect(revoke.status).toBe(200);
    expect((await bob.agent.get(`/api/documents/${docId}`)).status).toBe(404);

    // Re-share after revoke
    const second = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ usernameOrEmail: 'bob', permission: 'download' });
    expect(second.status).toBe(201);
    expect(second.body.id).not.toBe(firstShareId);

    // Old row stays soft-revoked; new row is active; Bob has access again
    const oldRow = pool.shares.find((s) => s.id === firstShareId);
    const newRow = pool.shares.find((s) => s.id === second.body.id);
    expect(oldRow.revoked_at).not.toBeNull();
    expect(newRow.revoked_at).toBeNull();

    expect((await bob.agent.get(`/api/documents/${docId}/download`)).status).toBe(200);
  });

  it('returns 404 for malformed shareId without throwing a DB error', async () => {
    const { alice, docId } = await setupEnv();

    const res = await alice.agent
      .delete(`/api/documents/${docId}/shares/not-a-uuid`)
      .set('X-CSRF-Token', alice.csrfToken);
    expect(res.status).toBe(404);
    expect(res.body).toEqual({ error: 'Not found' });
  });
});

describe('GET /api/documents/shared', () => {
  it('returns active shared documents for recipient, disappears immediately on revoke, and never exposes documents shared with others', async () => {
    const { alice, bob, charlie, docId } = await setupEnv();

    // Alice shares with Bob as 'view'
    const shareRes = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ usernameOrEmail: 'bob', permission: 'view' });
    expect(shareRes.status).toBe(201);
    const shareId = shareRes.body.id;

    // Bob sees the shared document with owner_username and my_permission
    const bobShared1 = await bob.agent.get('/api/documents/shared');
    expect(bobShared1.status).toBe(200);
    expect(bobShared1.body.documents).toHaveLength(1);
    expect(bobShared1.body.documents[0]).toMatchObject({
      id: docId,
      title: 'Alice Private File',
      owner_username: 'alice',
      my_permission: 'view',
    });

    // Charlie (not shared with) and Alice (owner) never see it in /shared
    const charlieShared = await charlie.agent.get('/api/documents/shared');
    expect(charlieShared.status).toBe(200);
    expect(charlieShared.body.documents).toEqual([]);

    const aliceShared = await alice.agent.get('/api/documents/shared');
    expect(aliceShared.status).toBe(200);
    expect(aliceShared.body.documents).toEqual([]);

    // Alice revokes Bob's share -> disappears immediately from Bob's /shared
    const revokeRes = await alice.agent
      .delete(`/api/documents/${docId}/shares/${shareId}`)
      .set('X-CSRF-Token', alice.csrfToken);
    expect(revokeRes.status).toBe(200);

    const bobShared2 = await bob.agent.get('/api/documents/shared');
    expect(bobShared2.status).toBe(200);
    expect(bobShared2.body.documents).toEqual([]);
  });
});
