import crypto from 'node:crypto';
import { getPool } from '../db.js';

// Fixed advisory lock key so concurrent transactions serialize hash-chain appends
// in PostgreSQL without blocking SELECT queries.
const AUDIT_CHAIN_LOCK_ID = 918273645;
const GENESIS_HASH = '0'.repeat(64);
const VERIFY_BATCH_SIZE = 1000;

/**
 * Deterministic JSON serializer that recursively sorts object keys.
 * PostgreSQL JSONB reorders object keys on storage; sorting keys ensures
 * `verifyChain()` produces the exact same canonical string on readback.
 */
export function stableStringify(value) {
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableStringify(item)).join(',')}]`;
  }
  if (value !== null && typeof value === 'object') {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort();
    const entries = keys.map((k) => `${JSON.stringify(k)}:${stableStringify(value[k])}`);
    return `{${entries.join(',')}}`;
  }
  return JSON.stringify(value);
}

/**
 * Builds the canonical JSON payload (fixed top-level key order + sorted details)
 * and computes its SHA-256 hex digest.
 */
export function computeAuditHash({
  occurred_at,
  actor_id,
  actor_username,
  action,
  document_id,
  target_user_id,
  ip,
  details,
  prev_hash,
}) {
  const canonical =
    `{"occurred_at":${JSON.stringify(occurred_at)},` +
    `"actor_id":${JSON.stringify(actor_id ?? null)},` +
    `"actor_username":${JSON.stringify(actor_username ?? null)},` +
    `"action":${JSON.stringify(action)},` +
    `"document_id":${JSON.stringify(document_id ?? null)},` +
    `"target_user_id":${JSON.stringify(target_user_id ?? null)},` +
    `"ip":${JSON.stringify(ip ?? null)},` +
    `"details":${stableStringify(details ?? {})},` +
    `"prev_hash":${JSON.stringify(prev_hash)}}`;

  return crypto.createHash('sha256').update(canonical).digest('hex');
}

/**
 * Appends one tamper-evident row to `audit_log` inside an active `withTransaction()` client.
 *
 * Security notes:
 * - Asserts `client.inTransaction` so the security action and its audit record commit or
 *   roll back atomically together.
 * - Uses `pg_advisory_xact_lock` to serialize concurrent chain appends.
 * - `occurredAt` uses `new Date().toISOString()` (millisecond precision) passed explicitly to
 *   PostgreSQL `timestamptz`; `verifyChain()` calls `new Date(row.occurred_at).toISOString()`
 *   to reproduce the exact same UTC string (PostgreSQL preserves millisecond precision).
 * - `ip` comes from `req?.ip` (accurate when `trust proxy = 1` behind Render's TLS proxy;
 *   trade-off: if the app were exposed directly without a trusted proxy stripping
 *   X-Forwarded-For, clients could spoof that header).
 */
export async function writeAudit(
  client,
  { req = null, actor = null, action, documentId = null, targetUserId = null, details = {} }
) {
  if (!client || client.inTransaction !== true) {
    throw new Error('writeAudit() must be called with a transaction client from withTransaction()');
  }

  await client.query('SELECT pg_advisory_xact_lock($1)', [AUDIT_CHAIN_LOCK_ID]);

  const prevResult = await client.query('SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1');
  const prevHash = prevResult.rows[0]?.hash ?? GENESIS_HASH;

  const occurredAt = new Date().toISOString();
  const actorId = actor?.id ?? null;
  const actorUsername = actor?.username ?? null;

  // Canonicalize IP through PostgreSQL INET formatting when present so IPv6/IPv4
  // representations match identically during later `verifyChain()` verification.
  const rawIp = req?.ip ?? null;
  let ip = null;
  if (rawIp) {
    const ipRes = await client.query('SELECT $1::inet AS ip', [rawIp]);
    ip = ipRes.rows[0].ip;
  }

  const normalizedDetails = details ?? {};
  const hash = computeAuditHash({
    occurred_at: occurredAt,
    actor_id: actorId,
    actor_username: actorUsername,
    action,
    document_id: documentId,
    target_user_id: targetUserId,
    ip,
    details: normalizedDetails,
    prev_hash: prevHash,
  });

  const insertResult = await client.query(
    `INSERT INTO audit_log (
       occurred_at,
       actor_id,
       actor_username,
       action,
       document_id,
       target_user_id,
       ip,
       details,
       prev_hash,
       hash
     )
     VALUES ($1::timestamptz, $2, $3, $4, $5, $6, $7::inet, $8::jsonb, $9, $10)
     RETURNING id, occurred_at, actor_id, actor_username, action, document_id, target_user_id, ip, details, prev_hash, hash`,
    [
      occurredAt,
      actorId,
      actorUsername,
      action,
      documentId,
      targetUserId,
      ip,
      JSON.stringify(normalizedDetails),
      prevHash,
      hash,
    ]
  );

  return insertResult.rows[0];
}

/**
 * Verifies the entire `audit_log` hash chain in batches of 1000 rows ordered by `id ASC`.
 * Returns `{ ok: true, checked, firstBadId: null }` when valid, or
 * `{ ok: false, checked, firstBadId }` pointing to the first tampered/broken row.
 */
export async function verifyChain(clientOrPool = getPool()) {
  let lastId = 0;
  let checked = 0;
  let expectedPrevHash = GENESIS_HASH;

  while (true) {
    const batch = await clientOrPool.query(
      `SELECT
         id,
         occurred_at,
         actor_id,
         actor_username,
         action,
         document_id,
         target_user_id,
         ip,
         details,
         prev_hash,
         hash
       FROM audit_log
       WHERE id > $1
       ORDER BY id ASC
       LIMIT $2`,
      [lastId, VERIFY_BATCH_SIZE]
    );

    if (batch.rows.length === 0) {
      break;
    }

    for (const row of batch.rows) {
      checked += 1;
      const rowId = Number(row.id);

      if (row.prev_hash !== expectedPrevHash) {
        return { ok: false, checked, firstBadId: rowId };
      }

      const expectedHash = computeAuditHash({
        occurred_at: new Date(row.occurred_at).toISOString(),
        actor_id: row.actor_id,
        actor_username: row.actor_username,
        action: row.action,
        document_id: row.document_id,
        target_user_id: row.target_user_id,
        ip: row.ip,
        details: row.details,
        prev_hash: row.prev_hash,
      });

      if (row.hash !== expectedHash) {
        return { ok: false, checked, firstBadId: rowId };
      }

      expectedPrevHash = row.hash;
      lastId = rowId;
    }

    if (batch.rows.length < VERIFY_BATCH_SIZE) {
      break;
    }
  }

  return { ok: true, checked, firstBadId: null };
}

const AUDIT_PER_PAGE = 50;

function formatAuditRow(row) {
  return {
    id: Number(row.id),
    occurred_at: new Date(row.occurred_at).toISOString(),
    actor_username: row.actor_username ?? null,
    action: row.action,
    document_id: row.document_id ?? null,
    document_title: row.document_title ?? null,
    target_username: row.target_username ?? null,
    ip: row.ip ?? null,
    details: row.details ?? {},
  };
}

/**
 * Lists audit rows for a single document, newest first, 50 per page.
 * Caller must have already passed loadDocument('read_audit').
 */
export async function listDocumentAuditLogs(client, documentId, page = 1) {
  const offset = (page - 1) * AUDIT_PER_PAGE;
  const result = await client.query(
    `SELECT
       a.id,
       a.occurred_at,
       a.actor_username,
       a.action,
       a.document_id,
       tu.username AS target_username,
       a.ip,
       a.details
     FROM audit_log a
     LEFT JOIN users tu ON tu.id = a.target_user_id
     WHERE a.document_id = $1
     ORDER BY a.id DESC
     LIMIT $2 OFFSET $3`,
    [documentId, AUDIT_PER_PAGE, offset]
  );

  return result.rows.map(formatAuditRow);
}

/**
 * Lists audit rows for all documents owned by `ownerId`, newest first, 50 per page.
 */
export async function listMyDocumentAuditLogs(client, ownerId, page = 1) {
  const offset = (page - 1) * AUDIT_PER_PAGE;
  const result = await client.query(
    `SELECT
       a.id,
       a.occurred_at,
       a.actor_username,
       a.action,
       a.document_id,
       d.title AS document_title,
       tu.username AS target_username,
       a.ip,
       a.details
     FROM audit_log a
     JOIN documents d ON d.id = a.document_id
     LEFT JOIN users tu ON tu.id = a.target_user_id
     WHERE d.owner_id = $1
     ORDER BY a.id DESC
     LIMIT $2 OFFSET $3`,
    [ownerId, AUDIT_PER_PAGE, offset]
  );

  return result.rows.map(formatAuditRow);
}

/**
 * Admin-only global audit log query with parameterized action and username filters.
 */
export async function listAdminAuditLogs(
  client,
  { action = null, username = null, page = 1 } = {}
) {
  const offset = (page - 1) * AUDIT_PER_PAGE;
  const usernamePattern = username ? `%${username.replace(/[%_\\]/g, '\\$&')}%` : null;

  const result = await client.query(
    `SELECT
       a.id,
       a.occurred_at,
       a.actor_username,
       a.action,
       a.document_id,
       d.title AS document_title,
       tu.username AS target_username,
       a.ip,
       a.details
     FROM audit_log a
     LEFT JOIN documents d ON d.id = a.document_id
     LEFT JOIN users tu ON tu.id = a.target_user_id
     WHERE ($1::text IS NULL OR a.action = $1)
       AND (
         $2::text IS NULL
         OR a.actor_username ILIKE $2 ESCAPE '\\'
         OR tu.username ILIKE $2 ESCAPE '\\'
       )
     ORDER BY a.id DESC
     LIMIT $3 OFFSET $4`,
    [action || null, usernamePattern, AUDIT_PER_PAGE, offset]
  );

  return result.rows.map(formatAuditRow);
}

/**
 * Admin-only query listing all share grants across all members and documents, newest first.
 */
export async function listAdminSharedDocumentsAudit(client, { page = 1 } = {}) {
  const offset = (page - 1) * AUDIT_PER_PAGE;
  const result = await client.query(
    `SELECT
       s.id,
       s.document_id,
       d.title AS document_title,
       (d.deleted_at IS NOT NULL) AS document_deleted,
       ou.username AS owner_username,
       tu.username AS shared_with_username,
       tu.email AS shared_with_email,
       gu.username AS granted_by_username,
       s.permission,
       s.created_at,
       s.revoked_at
     FROM shares s
     JOIN documents d ON d.id = s.document_id
     JOIN users ou ON ou.id = d.owner_id
     JOIN users tu ON tu.id = s.user_id
     JOIN users gu ON gu.id = s.granted_by
     ORDER BY s.created_at DESC, s.id DESC
     LIMIT $1 OFFSET $2`,
    [AUDIT_PER_PAGE, offset]
  );

  return result.rows.map((row) => ({
    id: row.id,
    document_id: row.document_id,
    document_title: row.document_title,
    document_deleted: Boolean(row.document_deleted),
    owner_username: row.owner_username,
    shared_with_username: row.shared_with_username,
    shared_with_email: row.shared_with_email,
    granted_by_username: row.granted_by_username,
    permission: row.permission,
    created_at: new Date(row.created_at).toISOString(),
    revoked_at: row.revoked_at ? new Date(row.revoked_at).toISOString() : null,
  }));
}
