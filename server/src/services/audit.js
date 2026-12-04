import crypto from 'node:crypto';

// Fixed advisory lock key used inside PostgreSQL transactions to serialize audit_log
// hash-chain appends across concurrent requests without blocking SELECT queries.
const AUDIT_CHAIN_LOCK_ID = 918273645;
const GENESIS_HASH = '0'.repeat(64);

/**
 * Recursively sorts object keys so JSONB storage in PostgreSQL (which reorders keys)
 * produces the exact same canonical JSON string during later hash-chain verification.
 */
function canonicalizeJson(value) {
  if (Array.isArray(value)) {
    return value.map(canonicalizeJson);
  }
  if (value !== null && typeof value === 'object') {
    const sorted = {};
    for (const key of Object.keys(value).sort()) {
      if (value[key] !== undefined) {
        sorted[key] = canonicalizeJson(value[key]);
      }
    }
    return sorted;
  }
  return value;
}

/**
 * Computes the SHA-256 hash for a single audit_log row, chained to prevHash.
 * Security Rule 7: Chaining each row's hash to prev_hash makes tampering or
 * deletion of any historical row detectable.
 */
export function computeAuditRowHash({
  prevHash,
  actorId,
  actorEmail,
  action,
  documentId,
  documentTitle,
  details,
  ipAddress,
  createdAt,
}) {
  const payload = JSON.stringify({
    prevHash,
    actorId: actorId ?? null,
    actorEmail: actorEmail ?? null,
    action,
    documentId: documentId ?? null,
    documentTitle: documentTitle ?? null,
    details: canonicalizeJson(details ?? {}),
    ipAddress: ipAddress ?? null,
    createdAt,
  });

  return crypto.createHash('sha256').update(payload).digest('hex');
}

/**
 * Appends exactly one row to audit_log using the caller's transaction client.
 * Security Rule 6: Called inside withTransaction() so the security event and its
 * audit record commit or roll back together atomically.
 * Security Rule 7: Append-only — there are no UPDATE or DELETE code paths anywhere.
 */
export async function writeAuditLog(
  client,
  {
    actorId = null,
    actorEmail = null,
    action,
    documentId = null,
    documentTitle = null,
    details = {},
    ipAddress = null,
  }
) {
  if (!client || client.inTransaction !== true) {
    throw new Error('writeAuditLog() must be called with an active withTransaction() client');
  }
  // Serialize appends in PostgreSQL so two concurrent transactions never read the same prev_hash.
  await client.query('SELECT pg_advisory_xact_lock($1)', [AUDIT_CHAIN_LOCK_ID]);

  const prevResult = await client.query(
    'SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1'
  );
  const prevHash = prevResult.rows[0]?.row_hash ?? GENESIS_HASH;

  // Generate timestamp in JS and pass it explicitly so hash verification matches exact millisecond ISO value.
  const createdAt = new Date().toISOString();
  const canonicalDetails = canonicalizeJson(details ?? {});
  const rowHash = computeAuditRowHash({
    prevHash,
    actorId,
    actorEmail,
    action,
    documentId,
    documentTitle,
    details: canonicalDetails,
    ipAddress,
    createdAt,
  });

  const insertResult = await client.query(
    `INSERT INTO audit_log (
       actor_id,
       actor_email,
       action,
       document_id,
       document_title,
       details,
       ip_address,
       created_at,
       prev_hash,
       row_hash
     )
     VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8::timestamptz, $9, $10)
     RETURNING id, actor_id, actor_email, action, document_id, document_title, details, ip_address, created_at, prev_hash, row_hash`,
    [
      actorId,
      actorEmail,
      action,
      documentId,
      documentTitle,
      JSON.stringify(canonicalDetails),
      ipAddress,
      createdAt,
      prevHash,
      rowHash,
    ]
  );

  return insertResult.rows[0];
}

/**
 * Reads audit logs for a single document (caller must already pass authorize(..., 'read_audit')).
 */
export async function getDocumentAuditLogs(client, documentId, { limit = 100, offset = 0 } = {}) {
  const result = await client.query(
    `SELECT
       id,
       actor_id,
       actor_email,
       action,
       document_id,
       document_title,
       details,
       ip_address,
       created_at,
       prev_hash,
       row_hash
     FROM audit_log
     WHERE document_id = $1
     ORDER BY id DESC
     LIMIT $2 OFFSET $3`,
    [documentId, limit, offset]
  );
  return result.rows;
}

/**
 * Reads global audit logs (restricted to role='admin' in the route handler).
 */
export async function getAllAuditLogs(client, { limit = 100, offset = 0 } = {}) {
  const result = await client.query(
    `SELECT
       id,
       actor_id,
       actor_email,
       action,
       document_id,
       document_title,
       details,
       ip_address,
       created_at,
       prev_hash,
       row_hash
     FROM audit_log
     ORDER BY id DESC
     LIMIT $1 OFFSET $2`,
    [limit, offset]
  );
  return result.rows;
}

/**
 * Recomputes every row's SHA-256 hash from genesis to the latest row to verify
 * that no audit records were modified, inserted out of order, or removed.
 */
export async function verifyAuditChain(client) {
  const result = await client.query(
    `SELECT
       id,
       actor_id,
       actor_email,
       action,
       document_id,
       document_title,
       details,
       ip_address,
       created_at,
       prev_hash,
       row_hash
     FROM audit_log
     ORDER BY id ASC`
  );

  let expectedPrevHash = GENESIS_HASH;
  for (const row of result.rows) {
    if (row.prev_hash !== expectedPrevHash) {
      return { valid: false, totalRows: result.rows.length, brokenAtId: Number(row.id) };
    }

    const expectedRowHash = computeAuditRowHash({
      prevHash: row.prev_hash,
      actorId: row.actor_id,
      actorEmail: row.actor_email,
      action: row.action,
      documentId: row.document_id,
      documentTitle: row.document_title,
      details: row.details,
      ipAddress: row.ip_address,
      createdAt: new Date(row.created_at).toISOString(),
    });

    if (row.row_hash !== expectedRowHash) {
      return { valid: false, totalRows: result.rows.length, brokenAtId: Number(row.id) };
    }

    expectedPrevHash = row.row_hash;
  }

  return { valid: true, totalRows: result.rows.length, brokenAtId: null };
}
