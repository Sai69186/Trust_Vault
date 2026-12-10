import { getPool } from '../db.js';

// PostgreSQL UUID syntax (8-4-4-4-12 hex digits) checked before querying to prevent 22P02 cast errors.
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const ACTIONS = [
  'view',
  'download',
  'share',
  'revoke',
  'delete',
  'read_audit',
  'read_details',
];

export class NotFoundError extends Error {
  constructor(message = 'Not found') {
    super(message);
    this.name = 'NotFoundError';
  }
}

export class ForbiddenError extends Error {
  constructor(message = 'Forbidden') {
    super(message);
    this.name = 'ForbiddenError';
  }
}

/**
 * Single central authorization gate for every API request touching a document.
 *
 * Security Rules enforced:
 * - Rule 1: Every document request passes through authorize(user, documentId, action, client).
 * - Rule 2: Reads documents and active shares directly from PostgreSQL on every call
 *   (no session, cookie, JWT, React state, or in-memory permission caching).
 * - Rule 3: Missing/deleted document, malformed UUID, unauthenticated caller, or no active
 *   share throws NotFoundError (404) so attackers cannot enumerate document IDs.
 *   View-only share asking to download throws ForbiddenError (403).
 * - Rule 4: Only owner can share or delete their document; owner or role='admin' can read_details,
 *   revoke active shares, and read_audit. Admins cannot view or download another user's document
 *   contents unless an active share is explicitly granted to them.
 */
export async function authorize(user, documentId, action, client = getPool()) {
  if (!ACTIONS.includes(action)) {
    throw new Error(`Unknown authorization action: ${action}`);
  }

  if (!user || !user.id) {
    throw new NotFoundError('Not found');
  }

  // Never pass a non-UUID string to PostgreSQL `WHERE id = $1` (22P02 would cause a 500).
  if (typeof documentId !== 'string' || !UUID_REGEX.test(documentId)) {
    throw new NotFoundError('Not found');
  }

  // Fresh DB query on every call; excludes soft-deleted documents and omits file bytes.
  const docResult = await client.query(
    `SELECT id, owner_id, title, original_filename, mime_type, size_bytes, created_at
     FROM documents
     WHERE id = $1 AND deleted_at IS NULL`,
    [documentId]
  );

  if (docResult.rows.length === 0) {
    throw new NotFoundError('Not found');
  }

  const doc = docResult.rows[0];

  // Owner has full access to all 6 document actions.
  if (doc.owner_id === user.id) {
    return { doc, permission: 'owner' };
  }

  // Administrator oversight: admins can inspect document metadata/shares ('read_details'),
  // revoke any user's share ('revoke'), and read document audit logs ('read_audit').
  // Private file content access ('view', 'download') still requires owner or explicit share grant.
  if (user.role === 'admin' && ['read_details', 'revoke', 'read_audit'].includes(action)) {
    return { doc, permission: 'admin' };
  }

  // Check for an active (non-revoked) share for this user.
  const shareResult = await client.query(
    `SELECT permission
     FROM shares
     WHERE document_id = $1 AND user_id = $2 AND revoked_at IS NULL`,
    [documentId, user.id]
  );

  if (shareResult.rows.length === 0) {
    throw new NotFoundError('Not found');
  }

  const { permission } = shareResult.rows[0];

  if (action === 'view' || action === 'read_details') {
    return { doc, permission };
  }

  if (action === 'download') {
    if (permission !== 'download') {
      throw new ForbiddenError('Forbidden');
    }
    return { doc, permission };
  }

  // 'share', 'revoke', 'delete', 'read_audit' are forbidden for non-owner/non-admin recipients.
  throw new ForbiddenError('Forbidden');
}
