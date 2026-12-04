import crypto from 'node:crypto';
import path from 'node:path';
import { fileTypeFromBuffer } from 'file-type';

// Strict allowlist of safe document MIME types verified by magic bytes (file-type).
// HTML, SVG, JS, and executable binaries are deliberately excluded to prevent stored XSS/malware.
const ALLOWED_BINARY_MIMES = new Set([
  'application/pdf',
  'image/png',
  'image/jpeg',
  'image/webp',
]);

/**
 * Strips path segments, quotes, and control characters from filenames so
 * Content-Disposition headers cannot be exploited for header injection or path traversal.
 */
export function sanitizeFilename(rawName) {
  const base = path.basename(String(rawName || 'document'));
  const cleaned = base.replace(/[^\w.\- ]+/g, '_').trim();
  return cleaned || 'document';
}

/**
 * Inspects uploaded file bytes using magic-byte detection (ignoring spoofable
 * client Content-Type headers) and validates against the allowed MIME types.
 */
export async function detectAndValidateFile(file) {
  if (!file || !Buffer.isBuffer(file.buffer) || file.buffer.length === 0) {
    const err = new Error('Uploaded file is empty or missing');
    err.status = 400;
    throw err;
  }

  const safeFilename = sanitizeFilename(file.originalname);
  const detected = await fileTypeFromBuffer(file.buffer);

  if (detected) {
    if (!ALLOWED_BINARY_MIMES.has(detected.mime)) {
      const err = new Error(
        `Unsupported file type (${detected.mime}). Allowed: PDF, PNG, JPEG, WEBP, or plain TXT.`
      );
      err.status = 400;
      throw err;
    }
    return { mimeType: detected.mime, originalFilename: safeFilename };
  }

  // Plain text files have no magic-byte signature; allow .txt only if valid UTF-8 without NUL bytes.
  const ext = path.extname(safeFilename).toLowerCase();
  if (ext === '.txt' && !file.buffer.includes(0)) {
    try {
      new TextDecoder('utf-8', { fatal: true }).decode(file.buffer);
      return { mimeType: 'text/plain', originalFilename: safeFilename };
    } catch {
      // Invalid UTF-8 falls through to rejection below.
    }
  }

  const err = new Error(
    'Unrecognized or disallowed file content. Allowed: PDF, PNG, JPEG, WEBP, or UTF-8 TXT.'
  );
  err.status = 400;
  throw err;
}

/**
 * Lists documents the user is permitted to see (owned, shared, or all if admin).
 * Security Rule 12: Never returns file bytes or other users' share lists here.
 */
export async function listDocumentsForUser(client, user) {
  if (user.role === 'admin') {
    const result = await client.query(
      `SELECT
         d.id,
         d.owner_id,
         d.title,
         d.original_filename,
         d.mime_type,
         d.size_bytes,
         d.sha256_hex,
         d.created_at,
         d.updated_at,
         u.email AS owner_email,
         u.name AS owner_name,
         CASE WHEN d.owner_id = $1 THEN 'owner' ELSE 'admin' END AS permission
       FROM documents d
       JOIN users u ON u.id = d.owner_id
       ORDER BY d.created_at DESC`,
      [user.id]
    );
    return result.rows;
  }

  const result = await client.query(
    `SELECT
       d.id,
       d.owner_id,
       d.title,
       d.original_filename,
       d.mime_type,
       d.size_bytes,
       d.sha256_hex,
       d.created_at,
       d.updated_at,
       u.email AS owner_email,
       u.name AS owner_name,
       CASE WHEN d.owner_id = $1 THEN 'owner' ELSE ds.permission END AS permission
     FROM documents d
     JOIN users u ON u.id = d.owner_id
     LEFT JOIN document_shares ds
       ON ds.document_id = d.id AND ds.user_id = $1
     WHERE d.owner_id = $1 OR ds.user_id = $1
     ORDER BY d.created_at DESC`,
    [user.id]
  );
  return result.rows;
}

/**
 * Inserts a validated document and its raw bytes (bytea) into PostgreSQL.
 */
export async function createDocument(client, { ownerId, title, file }) {
  const { mimeType, originalFilename } = await detectAndValidateFile(file);
  const sha256Hex = crypto.createHash('sha256').update(file.buffer).digest('hex');

  const result = await client.query(
    `INSERT INTO documents (
       owner_id,
       title,
       original_filename,
       mime_type,
       size_bytes,
       sha256_hex,
       content
     )
     VALUES ($1, $2, $3, $4, $5, $6, $7)
     RETURNING id, owner_id, title, original_filename, mime_type, size_bytes, sha256_hex, created_at, updated_at`,
    [
      ownerId,
      title.trim(),
      originalFilename,
      mimeType,
      file.buffer.length,
      sha256Hex,
      file.buffer,
    ]
  );

  return result.rows[0];
}

/**
 * Fetches file bytes (bytea) for download.
 * Security Rule 5: Must only be called after authorize(user, documentId, 'download', client) passes.
 */
export async function getDocumentContent(client, documentId) {
  const result = await client.query(
    `SELECT id, original_filename, mime_type, size_bytes, sha256_hex, content
     FROM documents
     WHERE id = $1`,
    [documentId]
  );
  return result.rows[0] ?? null;
}

/**
 * Lists recipients of a document.
 * Security Rule 12: Only exposed to the document owner or an admin.
 */
export async function listDocumentShares(client, documentId) {
  const result = await client.query(
    `SELECT
       ds.id,
       ds.user_id,
       u.email,
       u.name,
       ds.permission,
       ds.created_at
     FROM document_shares ds
     JOIN users u ON u.id = ds.user_id
     WHERE ds.document_id = $1
     ORDER BY ds.created_at DESC`,
    [documentId]
  );
  return result.rows;
}

/**
 * Grants or updates a share permission ('view' or 'download') for a target user by email.
 */
export async function shareDocument(
  client,
  { document, targetEmail, permission, grantedBy }
) {
  const normalized = String(targetEmail).trim().toLowerCase();
  const userResult = await client.query(
    'SELECT id, email, name FROM users WHERE email = $1',
    [normalized]
  );

  if (userResult.rows.length === 0) {
    const err = new Error('Target user not found');
    err.status = 404;
    throw err;
  }

  const targetUser = userResult.rows[0];
  if (targetUser.id === document.owner_id) {
    const err = new Error('Cannot share a document with its owner');
    err.status = 400;
    throw err;
  }

  const shareResult = await client.query(
    `INSERT INTO document_shares (document_id, user_id, permission, granted_by)
     VALUES ($1, $2, $3, $4)
     ON CONFLICT (document_id, user_id) DO UPDATE
       SET permission = EXCLUDED.permission,
           granted_by = EXCLUDED.granted_by,
           created_at = NOW()
     RETURNING id, document_id, user_id, permission, created_at`,
    [document.id, targetUser.id, permission, grantedBy]
  );

  return {
    ...shareResult.rows[0],
    email: targetUser.email,
    name: targetUser.name,
  };
}

/**
 * Revokes a user's share on a document.
 */
export async function revokeDocumentShare(client, { documentId, targetUserId }) {
  const result = await client.query(
    `DELETE FROM document_shares
     WHERE document_id = $1 AND user_id = $2
     RETURNING id, user_id, permission`,
    [documentId, targetUserId]
  );

  if (result.rows.length === 0) {
    const err = new Error('Share not found');
    err.status = 404;
    throw err;
  }

  return result.rows[0];
}

/**
 * Permanently deletes a document (cascades document_shares, leaves audit_log intact).
 */
export async function deleteDocument(client, documentId) {
  const result = await client.query(
    'DELETE FROM documents WHERE id = $1 RETURNING id, title',
    [documentId]
  );
  return result.rows[0] ?? null;
}
