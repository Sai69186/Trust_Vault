import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { runner as migrateRunner } from 'node-pg-migrate';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createPool, withTransaction } from '../src/db.js';
import { computeAuditHash, verifyChain, writeAudit } from '../src/services/audit.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const migrationsDir = path.resolve(__dirname, '../migrations');

const serverEnvTest = path.resolve(__dirname, '../.env.test');
const rootEnvTest = path.resolve(__dirname, '../../.env.test');
if (fs.existsSync(serverEnvTest)) {
  dotenv.config({ path: serverEnvTest });
} else if (fs.existsSync(rootEnvTest)) {
  dotenv.config({ path: rootEnvTest });
}

const testDatabaseUrl = process.env.TEST_DATABASE_URL || process.env.DATABASE_URL || '';

// Pure unit checks (always run even without a test DB)
describe('audit hash & transaction guards (unit)', () => {
  it('writeAudit throws immediately when given a plain pool instead of a withTransaction() client', async () => {
    const fakePool = { query: async () => ({ rows: [] }) };
    await expect(
      writeAudit(fakePool, {
        actor: { id: '11111111-1111-4111-8111-111111111111', username: 'alice' },
        action: 'login',
      })
    ).rejects.toThrow(/withTransaction/);
  });

  it('verifyChain detects tampered action and broken prev_hash across rows', async () => {
    const t1 = '2026-12-01T00:00:00.123Z';
    const t2 = '2026-12-01T00:00:01.456Z';
    const genesis = '0'.repeat(64);
    const h1 = computeAuditHash({
      occurred_at: t1,
      actor_id: null,
      actor_username: 'alice',
      action: 'login',
      document_id: null,
      target_user_id: null,
      ip: '127.0.0.1',
      details: {},
      prev_hash: genesis,
    });
    const h2 = computeAuditHash({
      occurred_at: t2,
      actor_id: null,
      actor_username: 'alice',
      action: 'logout',
      document_id: null,
      target_user_id: null,
      ip: '127.0.0.1',
      details: {},
      prev_hash: h1,
    });

    const validPool = {
      async query() {
        return {
          rows: [
            {
              id: '1',
              occurred_at: new Date(t1),
              actor_id: null,
              actor_username: 'alice',
              action: 'login',
              document_id: null,
              target_user_id: null,
              ip: '127.0.0.1',
              details: {},
              prev_hash: genesis,
              hash: h1,
            },
            {
              id: '2',
              occurred_at: new Date(t2),
              actor_id: null,
              actor_username: 'alice',
              action: 'logout',
              document_id: null,
              target_user_id: null,
              ip: '127.0.0.1',
              details: {},
              prev_hash: h1,
              hash: h2,
            },
          ],
        };
      },
    };
    expect(await verifyChain(validPool)).toEqual({ ok: true, checked: 2, firstBadId: null });

    const tamperedPool = {
      async query() {
        return {
          rows: [
            {
              id: '1',
              occurred_at: new Date(t1),
              actor_id: null,
              actor_username: 'alice',
              action: 'login',
              document_id: null,
              target_user_id: null,
              ip: '127.0.0.1',
              details: {},
              prev_hash: genesis,
              hash: h1,
            },
            {
              id: '2',
              occurred_at: new Date(t2),
              actor_id: null,
              actor_username: 'alice',
              action: 'delete', // tampered
              document_id: null,
              target_user_id: null,
              ip: '127.0.0.1',
              details: {},
              prev_hash: h1,
              hash: h2,
            },
          ],
        };
      },
    };
    expect(await verifyChain(tamperedPool)).toEqual({ ok: false, checked: 2, firstBadId: 2 });
  });
});

// Real PostgreSQL trigger, rollback, and tamper-detection tests (requires .env.test)
describe.skipIf(!testDatabaseUrl)('audit_log PostgreSQL integration tests', () => {
  let pool;

  beforeAll(async () => {
    const cfg = {
      nodeEnv: 'test',
      databaseUrl: testDatabaseUrl,
      sessionSecret: 'test-session-secret-that-is-at-least-32-chars-long',
      maxUploadMb: 10,
      trustProxy: 1,
    };
    pool = createPool(cfg);

    await migrateRunner({
      databaseUrl: testDatabaseUrl,
      dir: migrationsDir,
      direction: 'up',
      migrationsTable: 'pgmigrations',
      log: () => {},
    });
  });

  afterAll(async () => {
    if (pool) {
      await pool.end();
    }
  });

  it('two writes chain properly and verifyChain().ok is true', async () => {
    const row1 = await withTransaction(async (client) => {
      return writeAudit(client, {
        req: { ip: '127.0.0.1' },
        actor: null,
        action: 'login_failed',
        details: { b: 2, a: 1 },
      });
    }, pool);

    const row2 = await withTransaction(async (client) => {
      return writeAudit(client, {
        req: { ip: '::1' },
        actor: null,
        action: 'login_failed',
        details: { attempt: 2 },
      });
    }, pool);

    expect(row2.prev_hash).toBe(row1.hash);
    const check = await verifyChain(pool);
    expect(check.ok).toBe(true);
    expect(check.firstBadId).toBeNull();
  });

  it('blocks raw UPDATE, DELETE, and TRUNCATE on audit_log via trigger', async () => {
    const inserted = await withTransaction(async (client) => {
      return writeAudit(client, {
        req: { ip: '127.0.0.1' },
        actor: null,
        action: 'login_failed',
      });
    }, pool);

    await expect(
      pool.query("UPDATE audit_log SET action = 'login' WHERE id = $1", [inserted.id])
    ).rejects.toThrow(/audit_log is append-only/);

    await expect(pool.query('DELETE FROM audit_log WHERE id = $1', [inserted.id])).rejects.toThrow(
      /audit_log is append-only/
    );

    await expect(pool.query('TRUNCATE TABLE audit_log')).rejects.toThrow(
      /audit_log is append-only/
    );
  });

  it('detects tampering when a privileged user disables trigger, alters a row, and re-enables trigger', async () => {
    const inserted = await withTransaction(async (client) => {
      return writeAudit(client, {
        req: { ip: '127.0.0.1' },
        actor: null,
        action: 'login_failed',
      });
    }, pool);

    const targetId = Number(inserted.id);

    await pool.query('ALTER TABLE audit_log DISABLE TRIGGER USER');
    try {
      await pool.query("UPDATE audit_log SET action = 'logout' WHERE id = $1", [targetId]);
      await pool.query('ALTER TABLE audit_log ENABLE TRIGGER USER');

      const result = await verifyChain(pool);
      expect(result.ok).toBe(false);
      expect(result.firstBadId).toBe(targetId);
    } finally {
      // Restore original action so subsequent tests keep a valid chain.
      await pool.query('ALTER TABLE audit_log DISABLE TRIGGER USER');
      await pool.query("UPDATE audit_log SET action = 'login_failed' WHERE id = $1", [targetId]);
      await pool.query('ALTER TABLE audit_log ENABLE TRIGGER USER');
    }
  });

  it('writeAudit with the plain pool throws', async () => {
    await expect(
      writeAudit(pool, {
        actor: null,
        action: 'login_failed',
      })
    ).rejects.toThrow(/withTransaction/);
  });

  it("rolls back both rows when the action's own INSERT fails in the same transaction", async () => {
    const beforeCount = Number((await pool.query('SELECT COUNT(*) FROM audit_log')).rows[0].count);
    const fakeUsername = `rollback_test_${Date.now()}`;

    await expect(
      withTransaction(async (client) => {
        await writeAudit(client, {
          req: { ip: '127.0.0.1' },
          actor: null,
          action: 'login_failed',
          details: { marker: fakeUsername },
        });

        // Force a failing INSERT (NOT NULL violation on password_hash)
        await client.query(
          'INSERT INTO users (username, email, password_hash) VALUES ($1, $2, NULL)',
          [fakeUsername, `${fakeUsername}@example.com`]
        );
      }, pool)
    ).rejects.toThrow();

    const afterCount = Number((await pool.query('SELECT COUNT(*) FROM audit_log')).rows[0].count);
    expect(afterCount).toBe(beforeCount);

    const userCheck = await pool.query('SELECT 1 FROM users WHERE username = $1', [fakeUsername]);
    expect(userCheck.rows).toHaveLength(0);
  });
});
