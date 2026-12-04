import crypto from 'node:crypto';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';

const ALICE_ID = '11111111-1111-4111-8111-111111111111';
const BOB_ID = '22222222-2222-4222-8222-222222222222';
const CHARLIE_ID = '33333333-3333-4333-8333-333333333333';

/**
 * Lightweight in-memory PostgreSQL Pool mock so supertest exercises the full
 * Express 5 stack (session, CSRF, Content-Type, requireAuth, loadDocument,
 * authorize, multer, file-type, withTransaction, errorHandler).
 */
function createInMemoryPool() {
  const sessions = new Map();
  const users = new Map([
    [
      ALICE_ID,
      {
        id: ALICE_ID,
        username: 'alice',
        email: 'alice@example.com',
        role: 'user',
      },
    ],
    [
      BOB_ID,
      {
        id: BOB_ID,
        username: 'bob',
        email: 'bob@example.com',
        role: 'user',
      },
    ],
    [
      CHARLIE_ID,
      {
        id: CHARLIE_ID,
        username: 'charlie',
        email: 'charlie@example.com',
        role: 'user',
      },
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

    // connect-pg-simple queries
    if (sql.includes('SELECT sess FROM')) {
      const [sid] = params;
      const row = sessions.get(sid);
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

    // loadUser / owner lookup
    if (sql.includes('SELECT id, username, role FROM users WHERE id = $1')) {
      const user = users.get(params[0]);
      return {
        rows: user ? [{ id: user.id, username: user.username, role: user.role }] : [],
      };
    }
    if (sql.includes('SELECT username FROM users WHERE id = $1')) {
      const user = users.get(params[0]);
      return { rows: user ? [{ username: user.username }] : [] };
    }

    // documents insert + authorize() queries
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
      const [docId, data] = params;
      documentContents.set(docId, data);
      return { rows: [] };
    }
    if (sql.includes('FROM documents') && sql.includes('d.owner_id = $1')) {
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
    if (sql.includes('FROM documents') && sql.includes('deleted_at IS NULL')) {
      const [docId] = params;
      const doc = documents.find((d) => d.id === docId && d.deleted_at === null);
      if (!doc) return { rows: [] };
      const { deleted_at: _del, ...row } = doc;
      return { rows: [row] };
    }
    if (sql.includes('SELECT data FROM document_contents WHERE document_id = $1')) {
      const data = documentContents.get(params[0]);
      return { rows: data ? [{ data }] : [] };
    }
    if (sql.includes('UPDATE documents') && sql.includes('SET deleted_at = NOW()')) {
      const [docId] = params;
      const doc = documents.find((d) => d.id === docId && d.deleted_at === null);
      if (!doc) return { rows: [] };
      doc.deleted_at = new Date();
      return { rows: [{ id: doc.id, title: doc.title }] };
    }
    if (sql.includes('UPDATE shares') && sql.includes('WHERE document_id = $1')) {
      const [docId] = params;
      for (const s of shares) {
        if (s.document_id === docId && s.revoked_at === null) {
          s.revoked_at = new Date();
        }
      }
      return { rows: [] };
    }

    // shares queries (authorize() vs owner share list)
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
      const share = shares.find(
        (s) => s.document_id === docId && s.user_id === userId && s.revoked_at === null
      );
      return { rows: share ? [{ permission: share.permission }] : [] };
    }

    throw new Error(`Unexpected SQL in mock pool: ${sql}`);
  }

  return {
    sessions,
    documents,
    documentContents,
    shares,
    on() {},
    query: runQuery,
    async connect() {
      return {
        query: runQuery,
        release() {},
      };
    },
  };
}

function buildTestApp(maxUploadMb = 1) {
  const pool = createInMemoryPool();
  const app = createApp({
    pool,
    config: {
      nodeEnv: 'test',
      databaseUrl: 'postgresql://mock/test',
      sessionSecret: 'test-session-secret-that-is-at-least-32-chars-long',
      maxUploadMb,
      trustProxy: 1,
    },
  });
  return { app, pool };
}

async function createAgentForUser(app, pool, userId) {
  const agent = request.agent(app);
  const csrfRes = await agent.get('/api/csrf-token');
  expect(csrfRes.status).toBe(200);

  const setCookie = csrfRes.headers['set-cookie']?.[0] || '';
  const match = setCookie.match(/tv\.sid=s%3A([^.]+)\./);
  expect(match).toBeTruthy();
  const sid = decodeURIComponent(match[1]);
  pool.sessions.get(sid).sess.userId = userId;

  return { agent, csrfToken: csrfRes.body.csrfToken };
}

describe('POST /api/documents', () => {
  it('uploads a valid PDF, stores metadata + bytea, sanitizes filename, and returns 201 without bytes', async () => {
    const { app, pool } = buildTestApp();
    const { agent, csrfToken } = await createAgentForUser(app, pool, ALICE_ID);
    const pdfBuffer = Buffer.from('%PDF-1.7\n1 0 obj\n<<>>\nendobj\n', 'utf8');
    const expectedSha = crypto.createHash('sha256').update(pdfBuffer).digest('hex');

    const res = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .field('title', 'Q4 Report')
      .attach('file', pdfBuffer, {
        filename: '../../evil"report.pdf',
        contentType: 'text/html',
      });

    expect(res.status).toBe(201);
    expect(res.body.document).toMatchObject({
      owner_id: ALICE_ID,
      title: 'Q4 Report',
      original_filename: 'evilreport.pdf',
      mime_type: 'application/pdf',
      size_bytes: pdfBuffer.length,
      sha256: expectedSha,
    });
    expect(res.body.document.data).toBeUndefined();
    expect(res.body.document.content).toBeUndefined();
    expect(pool.documentContents.get(res.body.document.id)).toEqual(pdfBuffer);
  });

  it('returns 413 JSON when uploaded file exceeds MAX_UPLOAD_MB limit', async () => {
    const { app, pool } = buildTestApp(0.001);
    const { agent, csrfToken } = await createAgentForUser(app, pool, ALICE_ID);
    const bigTxt = Buffer.alloc(2048, 'a');

    const res = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .attach('file', bigTxt, {
        filename: 'large.txt',
        contentType: 'text/plain',
      });

    expect(res.status).toBe(413);
    expect(res.body.error).toMatch(/maximum/i);
  });

  it('rejects a .exe renamed to .pdf with 400', async () => {
    const { app, pool } = buildTestApp();
    const { agent, csrfToken } = await createAgentForUser(app, pool, ALICE_ID);
    const exeHeader = Buffer.from([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]);

    const res = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .field('title', 'Disguised Executable')
      .attach('file', exeHeader, {
        filename: 'payload.pdf',
        contentType: 'application/pdf',
      });

    expect(res.status).toBe(400);
    expect(pool.documents).toHaveLength(0);
  });

  it('ignores owner_id of another user sent in the request body', async () => {
    const { app, pool } = buildTestApp();
    const { agent, csrfToken } = await createAgentForUser(app, pool, ALICE_ID);

    const res = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .field('owner_id', BOB_ID)
      .attach('file', Buffer.from('Hello TrustVault', 'utf8'), {
        filename: 'notes.txt',
        contentType: 'text/plain',
      });

    expect(res.status).toBe(201);
    expect(res.body.document.owner_id).toBe(ALICE_ID);
    expect(res.body.document.title).toBe('notes.txt');
    expect(res.body.document.mime_type).toBe('text/plain');
  });

  it('rejects upload without CSRF header with 403', async () => {
    const { app, pool } = buildTestApp();
    const { agent } = await createAgentForUser(app, pool, ALICE_ID);

    const res = await agent
      .post('/api/documents')
      .attach('file', Buffer.from('Hello TrustVault', 'utf8'), {
        filename: 'notes.txt',
        contentType: 'text/plain',
      });

    expect(res.status).toBe(403);
  });

  it('rejects anonymous upload with 401', async () => {
    const { app } = buildTestApp();
    const agent = request.agent(app);
    const csrfRes = await agent.get('/api/csrf-token');

    const res = await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfRes.body.csrfToken)
      .attach('file', Buffer.from('Hello TrustVault', 'utf8'), {
        filename: 'notes.txt',
        contentType: 'text/plain',
      });

    expect(res.status).toBe(401);
  });
});

async function setupSharedDocument() {
  const { app, pool } = buildTestApp();
  const alice = await createAgentForUser(app, pool, ALICE_ID);
  const bob = await createAgentForUser(app, pool, BOB_ID);
  const charlie = await createAgentForUser(app, pool, CHARLIE_ID);

  const secretTitle = 'Ultra Secret Merger Memo';
  const fileBytes = Buffer.from('Confidential merger details', 'utf8');

  const uploadRes = await alice.agent
    .post('/api/documents')
    .set('X-CSRF-Token', alice.csrfToken)
    .field('title', secretTitle)
    .attach('file', fileBytes, {
      filename: 'merger.txt',
      contentType: 'text/plain',
    });
  expect(uploadRes.status).toBe(201);
  const docId = uploadRes.body.document.id;

  // Share view-only with Bob; Charlie remains a stranger.
  pool.shares.push({
    id: crypto.randomUUID(),
    document_id: docId,
    user_id: BOB_ID,
    permission: 'view',
    granted_by: ALICE_ID,
    created_at: new Date(),
    revoked_at: null,
  });

  return { alice, bob, charlie, docId, secretTitle, fileBytes, pool };
}

describe('GET /api/documents/:id, /:id/view, /:id/download', () => {
  it('owner gets 200 on details (with shares), view (inline), and download (attachment) with security headers', async () => {
    const { alice, docId, secretTitle, fileBytes } = await setupSharedDocument();

    const details = await alice.agent.get(`/api/documents/${docId}`);
    expect(details.status).toBe(200);
    expect(details.body).toMatchObject({
      id: docId,
      title: secretTitle,
      mime_type: 'text/plain',
      owner_username: 'alice',
      my_permission: 'owner',
    });
    expect(Array.isArray(details.body.shares)).toBe(true);
    expect(details.body.shares).toHaveLength(1);
    expect(details.body.shares[0].username).toBe('bob');

    const viewRes = await alice.agent.get(`/api/documents/${docId}/view`);
    expect(viewRes.status).toBe(200);
    expect(viewRes.headers['content-type']).toContain('text/plain; charset=utf-8');
    expect(viewRes.headers['content-disposition']).toMatch(/^inline;/);
    expect(viewRes.headers['x-content-type-options']).toBe('nosniff');
    expect(viewRes.headers['cache-control']).toBe('no-store, private');
    expect(viewRes.headers['content-security-policy']).toBe("sandbox; default-src 'none'");
    expect(viewRes.text).toBe(fileBytes.toString('utf8'));

    const dlRes = await alice.agent.get(`/api/documents/${docId}/download`);
    expect(dlRes.status).toBe(200);
    expect(dlRes.headers['content-type']).toContain('text/plain; charset=utf-8');
    expect(dlRes.headers['content-disposition']).toMatch(/^attachment;/);
    expect(dlRes.headers['x-content-type-options']).toBe('nosniff');
    expect(dlRes.headers['cache-control']).toBe('no-store, private');
    expect(dlRes.headers['content-security-policy']).toBe("sandbox; default-src 'none'");
    expect(dlRes.text).toBe(fileBytes.toString('utf8'));
  });

  it('stranger gets 404 on details, view, and download without leaking title', async () => {
    const { charlie, docId, secretTitle } = await setupSharedDocument();

    for (const url of [
      `/api/documents/${docId}`,
      `/api/documents/${docId}/view`,
      `/api/documents/${docId}/download`,
    ]) {
      const res = await charlie.agent.get(url);
      expect(res.status).toBe(404);
      expect(res.body).toEqual({ error: 'Not found' });
      expect(JSON.stringify(res.body)).not.toContain(secretTitle);
    }
  });

  it('view-share user gets 200 on details (without shares) and view, and 403 on download without leaking title', async () => {
    const { bob, docId, secretTitle, fileBytes } = await setupSharedDocument();

    const details = await bob.agent.get(`/api/documents/${docId}`);
    expect(details.status).toBe(200);
    expect(details.body.my_permission).toBe('view');
    expect('shares' in details.body).toBe(false);

    const viewRes = await bob.agent.get(`/api/documents/${docId}/view`);
    expect(viewRes.status).toBe(200);
    expect(viewRes.headers['cache-control']).toBe('no-store, private');
    expect(viewRes.text).toBe(fileBytes.toString('utf8'));

    const dlRes = await bob.agent.get(`/api/documents/${docId}/download`);
    expect(dlRes.status).toBe(403);
    expect(dlRes.body).toEqual({ error: 'Forbidden' });
    expect(JSON.stringify(dlRes.body)).not.toContain(secretTitle);
  });

  it("GET /api/documents/mine returns owner's documents with share_count and Bob never sees Alice's documents", async () => {
    const { alice, bob, docId, secretTitle } = await setupSharedDocument();

    const aliceMine = await alice.agent.get('/api/documents/mine');
    expect(aliceMine.status).toBe(200);
    expect(aliceMine.body.documents).toHaveLength(1);
    expect(aliceMine.body.documents[0]).toMatchObject({
      id: docId,
      title: secretTitle,
      share_count: 1,
    });

    const bobMine = await bob.agent.get('/api/documents/mine');
    expect(bobMine.status).toBe(200);
    expect(bobMine.body.documents).toEqual([]);
  });
});

describe('DELETE /api/documents/:id', () => {
  it('soft-deletes document, revokes active shares, preserves bytes, and returns 404 to owner and grantees afterwards', async () => {
    const { alice, bob, docId, fileBytes, pool } = await setupSharedDocument();

    const delRes = await alice.agent
      .delete(`/api/documents/${docId}`)
      .set('X-CSRF-Token', alice.csrfToken);
    expect(delRes.status).toBe(200);
    expect(delRes.body).toEqual({ ok: true });

    // Owner and grantee both get 404 on details, view, and download afterwards.
    for (const actor of [alice, bob]) {
      for (const url of [
        `/api/documents/${docId}`,
        `/api/documents/${docId}/view`,
        `/api/documents/${docId}/download`,
      ]) {
        const res = await actor.agent.get(url);
        expect(res.status).toBe(404);
        expect(res.body).toEqual({ error: 'Not found' });
      }
    }

    // Deleted document is absent from /mine, all active shares were revoked, and bytes remain intact.
    const aliceMine = await alice.agent.get('/api/documents/mine');
    expect(aliceMine.body.documents).toEqual([]);
    expect(pool.shares.every((s) => s.revoked_at !== null)).toBe(true);
    expect(pool.documentContents.get(docId)).toEqual(fileBytes);
  });

  it("refuses Bob (grantee -> 403) and Charlie (stranger -> 404) deleting Alice's doc and leaves document unchanged", async () => {
    const { alice, bob, charlie, docId, pool } = await setupSharedDocument();

    const bobDelete = await bob.agent
      .delete(`/api/documents/${docId}`)
      .set('X-CSRF-Token', bob.csrfToken);
    expect(bobDelete.status).toBe(403);

    const charlieDelete = await charlie.agent
      .delete(`/api/documents/${docId}`)
      .set('X-CSRF-Token', charlie.csrfToken);
    expect(charlieDelete.status).toBe(404);

    // Document and active share remain untouched.
    const doc = pool.documents.find((d) => d.id === docId);
    expect(doc.deleted_at).toBeNull();
    expect(pool.shares[0].revoked_at).toBeNull();
    expect((await alice.agent.get(`/api/documents/${docId}`)).status).toBe(200);
  });

  it('rejects delete without CSRF token with 403', async () => {
    const { alice, docId, pool } = await setupSharedDocument();

    const res = await alice.agent.delete(`/api/documents/${docId}`);
    expect(res.status).toBe(403);
    expect(pool.documents.find((d) => d.id === docId).deleted_at).toBeNull();
  });
});
