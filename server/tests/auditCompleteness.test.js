import crypto from 'node:crypto';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';
import { verifyChain } from '../src/services/audit.js';

function createAuditTestPool() {
  const sessions = new Map();
  const users = [];
  const loginAttempts = [];
  const documents = [];
  const documentContents = new Map();
  const shares = [];
  let auditLogs = [];
  let failNextAuditInsert = false;

  // Snapshot auditLogs on BEGIN so ROLLBACK reverts uncommitted audit writes.
  let txAuditSnapshot = null;

  async function runQuery(sql, params = []) {
    if (sql === 'BEGIN') {
      txAuditSnapshot = [...auditLogs];
      return { rows: [] };
    }
    if (sql === 'COMMIT') {
      txAuditSnapshot = null;
      return { rows: [] };
    }
    if (sql === 'ROLLBACK') {
      if (txAuditSnapshot !== null) {
        auditLogs = txAuditSnapshot;
        txAuditSnapshot = null;
      }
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

    // Users & login_attempts
    if (sql.includes('INSERT INTO users')) {
      const [username, email, passwordHash] = params;
      const user = {
        id: crypto.randomUUID(),
        username,
        email,
        password_hash: passwordHash,
        role: 'user',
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
      if (failNextAuditInsert) {
        failNextAuditInsert = false;
        throw new Error('Simulated audit_log insert failure');
      }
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

    throw new Error(`Unexpected SQL in auditCompleteness mock pool: ${sql}`);
  }

  return {
    get auditLogs() {
      return auditLogs;
    },
    shares,
    setFailNextAuditInsert(flag) {
      failNextAuditInsert = flag;
    },
    on() {},
    query: runQuery,
    async connect() {
      return { query: runQuery, release() {} };
    },
  };
}

async function getCsrf(agent) {
  const res = await agent.get('/api/csrf-token');
  expect(res.status).toBe(200);
  return res.body.csrfToken;
}

describe('Audit completeness across all actions and refusals', () => {
  it('each action writes EXACTLY one audit_log row with accurate fields, and refused actions write one access_denied row with no mutation', async () => {
    const pool = createAuditTestPool();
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

    const alice = request.agent(app);
    const bob = request.agent(app);

    // Signup Alice & Bob (signup is not audited in the 10-action CHECK constraint)
    const aliceSignupCsrf = await getCsrf(alice);
    const aliceRes = await alice
      .post('/api/auth/signup')
      .set('X-CSRF-Token', aliceSignupCsrf)
      .send({ username: 'alice', email: 'alice@example.com', password: 'StrongPassword123!' });
    expect(aliceRes.status).toBe(201);
    const aliceId = aliceRes.body.user.id;

    const bobSignupCsrf = await getCsrf(bob);
    const bobRes = await bob
      .post('/api/auth/signup')
      .set('X-CSRF-Token', bobSignupCsrf)
      .send({ username: 'bob', email: 'bob@example.com', password: 'StrongPassword123!' });
    expect(bobRes.status).toBe(201);
    const bobId = bobRes.body.user.id;
    expect(pool.auditLogs).toHaveLength(0);

    // 1. login_failed (must never log the password)
    const secretWrongPw = 'NeverLogThisPassword99!';
    const failedLoginCsrf = await getCsrf(alice);
    const failedLogin = await alice
      .post('/api/auth/login')
      .set('X-CSRF-Token', failedLoginCsrf)
      .send({ username: 'alice', password: secretWrongPw });
    expect(failedLogin.status).toBe(401);
    expect(pool.auditLogs).toHaveLength(1);
    expect(pool.auditLogs[0]).toMatchObject({
      actor_id: aliceId,
      action: 'login_failed',
      document_id: null,
      details: { username_attempted: 'alice' },
    });
    expect(JSON.stringify(pool.auditLogs[0])).not.toContain(secretWrongPw);

    // 2. login (Alice & Bob)
    const aliceLoginCsrf = await getCsrf(alice);
    expect(
      (
        await alice
          .post('/api/auth/login')
          .set('X-CSRF-Token', aliceLoginCsrf)
          .send({ username: 'alice', password: 'StrongPassword123!' })
      ).status
    ).toBe(200);
    expect(pool.auditLogs).toHaveLength(2);
    expect(pool.auditLogs[1]).toMatchObject({
      actor_id: aliceId,
      action: 'login',
      document_id: null,
    });
    expect(pool.auditLogs[1].occurred_at).toBeInstanceOf(Date);

    const bobLoginCsrf = await getCsrf(bob);
    expect(
      (
        await bob
          .post('/api/auth/login')
          .set('X-CSRF-Token', bobLoginCsrf)
          .send({ username: 'bob', password: 'StrongPassword123!' })
      ).status
    ).toBe(200);
    expect(pool.auditLogs).toHaveLength(3);

    // 3. upload (Alice)
    const aliceUploadCsrf = await getCsrf(alice);
    const uploadRes = await alice
      .post('/api/documents')
      .set('X-CSRF-Token', aliceUploadCsrf)
      .field('title', 'Audit Trail Doc')
      .attach('file', Buffer.from('Secret payload', 'utf8'), {
        filename: 'audit.txt',
        contentType: 'text/plain',
      });
    expect(uploadRes.status).toBe(201);
    const docId = uploadRes.body.document.id;
    expect(pool.auditLogs).toHaveLength(4);
    expect(pool.auditLogs[3]).toMatchObject({
      actor_id: aliceId,
      action: 'upload',
      document_id: docId,
    });

    // 4. Refused: Bob (not shared) tries to share Alice's doc -> 404 + ONE access_denied row + NO share row
    const bobDeniedShareCsrf = await getCsrf(bob);
    const bobShareAttempt = await bob
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', bobDeniedShareCsrf)
      .send({ usernameOrEmail: 'bob', permission: 'download' });
    expect(bobShareAttempt.status).toBe(404);
    expect(pool.shares).toHaveLength(0);
    expect(pool.auditLogs).toHaveLength(5);
    expect(pool.auditLogs[4]).toMatchObject({
      actor_id: bobId,
      action: 'access_denied',
      document_id: docId,
      details: { attempted: 'share', document_id_attempted: docId },
    });

    // 5. Refused: probing non-existent UUID -> 404 + access_denied with document_id = null (FK safe)
    const missingId = '99999999-9999-4999-8999-999999999999';
    expect((await bob.get(`/api/documents/${missingId}`)).status).toBe(404);
    expect(pool.auditLogs).toHaveLength(6);
    expect(pool.auditLogs[5]).toMatchObject({
      actor_id: bobId,
      action: 'access_denied',
      document_id: null,
      details: { attempted: 'read_details', document_id_attempted: missingId },
    });

    // 6. share (Alice grants Bob 'view')
    const share1Csrf = await getCsrf(alice);
    const share1 = await alice
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', share1Csrf)
      .send({ usernameOrEmail: 'bob', permission: 'view' });
    expect(share1.status).toBe(201);
    const shareId = share1.body.id;
    expect(pool.auditLogs).toHaveLength(7);
    expect(pool.auditLogs[6]).toMatchObject({
      actor_id: aliceId,
      action: 'share',
      document_id: docId,
      target_user_id: bobId,
      details: { permission: 'view', previous_permission: null },
    });

    // 7. view (Bob views file)
    expect((await bob.get(`/api/documents/${docId}/view`)).status).toBe(200);
    expect(pool.auditLogs).toHaveLength(8);
    expect(pool.auditLogs[7]).toMatchObject({
      actor_id: bobId,
      action: 'view',
      document_id: docId,
    });

    // 8. Refused: view-only Bob attempts download -> 403 + ONE access_denied row
    expect((await bob.get(`/api/documents/${docId}/download`)).status).toBe(403);
    expect(pool.auditLogs).toHaveLength(9);
    expect(pool.auditLogs[8]).toMatchObject({
      actor_id: bobId,
      action: 'access_denied',
      document_id: docId,
      details: { attempted: 'download', document_id_attempted: docId },
    });

    // 9. Re-share (Alice upgrades Bob 'view' -> 'download')
    const share2Csrf = await getCsrf(alice);
    const share2 = await alice
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', share2Csrf)
      .send({ usernameOrEmail: 'bob', permission: 'download' });
    expect(share2.status).toBe(200);
    expect(pool.auditLogs).toHaveLength(10);
    expect(pool.auditLogs[9]).toMatchObject({
      actor_id: aliceId,
      action: 'share',
      document_id: docId,
      target_user_id: bobId,
      details: { permission: 'download', previous_permission: 'view' },
    });

    // 10. download (Bob downloads file)
    expect((await bob.get(`/api/documents/${docId}/download`)).status).toBe(200);
    expect(pool.auditLogs).toHaveLength(11);
    expect(pool.auditLogs[10]).toMatchObject({
      actor_id: bobId,
      action: 'download',
      document_id: docId,
    });

    // 11. If audit insert fails on view/download, no file bytes are sent
    const countBeforeFail = pool.auditLogs.length;
    pool.setFailNextAuditInsert(true);
    const failedDl = await bob.get(`/api/documents/${docId}/download`);
    expect(failedDl.status).toBe(500);
    expect(failedDl.text).not.toContain('Secret payload');
    expect(pool.auditLogs).toHaveLength(countBeforeFail);

    // 12. revoke (Alice revokes Bob)
    const revokeCsrf = await getCsrf(alice);
    const revokeRes = await alice
      .delete(`/api/documents/${docId}/shares/${shareId}`)
      .set('X-CSRF-Token', revokeCsrf);
    expect(revokeRes.status).toBe(200);
    expect(pool.auditLogs).toHaveLength(12);
    expect(pool.auditLogs[11]).toMatchObject({
      actor_id: aliceId,
      action: 'revoke',
      document_id: docId,
      target_user_id: bobId,
    });

    // 13. delete (Alice deletes document)
    const deleteCsrf = await getCsrf(alice);
    const delRes = await alice.delete(`/api/documents/${docId}`).set('X-CSRF-Token', deleteCsrf);
    expect(delRes.status).toBe(200);
    expect(pool.auditLogs).toHaveLength(13);
    expect(pool.auditLogs[12]).toMatchObject({
      actor_id: aliceId,
      action: 'delete',
      document_id: docId,
    });

    // 14. logout (Alice)
    const logoutCsrf = await getCsrf(alice);
    const logoutRes = await alice.post('/api/auth/logout').set('X-CSRF-Token', logoutCsrf);
    expect(logoutRes.status).toBe(200);
    expect(pool.auditLogs).toHaveLength(14);
    expect(pool.auditLogs[13]).toMatchObject({
      actor_id: aliceId,
      action: 'logout',
      document_id: null,
    });

    // Entire hash chain across all 14 rows must verify intact
    const chain = await verifyChain(pool);
    expect(chain).toEqual({ ok: true, checked: 14, firstBadId: null });
  });
});
