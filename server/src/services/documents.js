import crypto from 'node:crypto';
import path from 'node:path';
import { fileTypeFromBuffer } from 'file-type';

// Strict allowlist mapping expected file extensions to verified magic-byte MIME types.
// Both extension AND real fileTypeFromBuffer() MIME must match; client-supplied
// req.file.mimetype is never trusted.
const EXTENSION_TO_MIME = new Map([
  ['.pdf', 'application/pdf'],
  ['.png', 'image/png'],
  ['.jpg', 'image/jpeg'],
  ['.jpeg', 'image/jpeg'],
  ['.docx', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'],
  ['.txt', 'text/plain'],
]);

/**
 * Sanitises an uploaded filename for safe metadata storage and Content-Disposition headers.
 * - Uses win32.basename so both '/' and '\' path traversals are stripped on any OS.
 * - Strips ASCII control characters (0x00-0x1F, 0x7F) and quotes (' ").
 * - Caps length at 200 characters. Never used as a filesystem path.
 */
export function sanitizeFilename(rawName) {
  const base = path.win32.basename(String(rawName || 'document'));
  const cleaned = base
    // eslint-disable-next-line no-control-regex
    .replace(/[\x00-\x1f\x7f"']/g, '')
    .trim()
    .slice(0, 200);
  return cleaned || 'document';
}

/**
 * Validates an uploaded file buffer against both its extension and magic-byte signature.
 * For .txt (no magic bytes), accepts only valid UTF-8 with zero NUL bytes.
 * Always returns OUR detected MIME type, ignoring spoofable req.file.mimetype.
 */
export async function detectAndValidateFile(file) {
  if (!file || !Buffer.isBuffer(file.buffer) || file.buffer.length === 0) {
    const err = new Error('Uploaded file is empty or missing');
    err.status = 400;
    throw err;
  }

  const originalFilename = sanitizeFilename(file.originalname);
  const ext = path.extname(originalFilename).toLowerCase();
  const expectedMime = EXTENSION_TO_MIME.get(ext);

  if (!expectedMime) {
    const err = new Error(
      'Unsupported file extension. Allowed: .pdf, .png, .jpg, .jpeg, .txt, .docx.'
    );
    err.status = 400;
    throw err;
  }

  let detected;
  try {
    detected = await fileTypeFromBuffer(file.buffer);
  } catch {
    // Truncated/corrupt headers can throw EndOfStreamError inside file-type; treat as invalid 400.
    const err = new Error('Invalid or corrupted file header');
    err.status = 400;
    throw err;
  }

  if (ext === '.txt') {
    // Reject binary files disguised with a .txt extension.
    if (detected) {
      const err = new Error(`File content (${detected.mime}) does not match .txt extension`);
      err.status = 400;
      throw err;
    }
    if (file.buffer.includes(0)) {
      const err = new Error('Text files must not contain NUL bytes');
      err.status = 400;
      throw err;
    }
    try {
      new TextDecoder('utf-8', { fatal: true }).decode(file.buffer);
      return { mimeType: 'text/plain', originalFilename };
    } catch {
      const err = new Error('Text file must be valid UTF-8');
      err.status = 400;
      throw err;
    }
  }

  // Binary formats (.pdf, .png, .jpg/.jpeg, .docx): require an exact magic-byte match.
  if (!detected || detected.mime !== expectedMime) {
    const err = new Error(
      `File content (${detected ? detected.mime : 'unknown'}) does not match ${ext} extension`
    );
    err.status = 400;
    throw err;
  }

  return { mimeType: detected.mime, originalFilename };
}

/**
 * Stores document metadata in `documents` and raw bytes in `document_contents`
 * inside the caller's PostgreSQL transaction. Never creates shares (private by default).
 */
export async function createDocument(
  client,
  { ownerId, title, originalFilename, mimeType, buffer }
) {
  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');

  const docResult = await client.query(
    `INSERT INTO documents (
       owner_id,
       title,
       original_filename,
       mime_type,
       size_bytes,
       sha256
     )
     VALUES ($1, $2, $3, $4, $5, $6)
     RETURNING id, owner_id, title, original_filename, mime_type, size_bytes, sha256, created_at`,
    [ownerId, title, originalFilename, mimeType, buffer.length, sha256]
  );

  const doc = docResult.rows[0];

  await client.query(
    `INSERT INTO document_contents (document_id, data)
     VALUES ($1, $2)`,
    [doc.id, buffer]
  );

  return doc;
}

/**
 * Loads the document owner's username for metadata display.
 */
export async function getOwnerUsername(client, ownerId) {
  const result = await client.query('SELECT username FROM users WHERE id = $1', [ownerId]);
  return result.rows[0]?.username ?? null;
}

/**
 * Lists active (non-revoked) shares for a document.
 * Security Rule 12: Must only be called when caller has 'owner' or 'admin' permission.
 */
export async function listActiveDocumentShares(client, documentId) {
  const result = await client.query(
    `SELECT s.id, s.user_id, u.username, u.email, s.permission, s.created_at
     FROM shares s
     JOIN users u ON u.id = s.user_id
     WHERE s.document_id = $1 AND s.revoked_at IS NULL
     ORDER BY s.created_at DESC`,
    [documentId]
  );
  return result.rows;
}

/**
 * Lists all non-deleted documents across all users for administrator oversight.
 * Never loads file bytes.
 */
export async function listAllDocuments(client) {
  const result = await client.query(
    `SELECT
       d.id,
       d.title,
       d.original_filename,
       d.mime_type,
       d.size_bytes,
       d.created_at,
       u.username AS owner_username,
       (
         SELECT COUNT(*)::int
         FROM shares s
         WHERE s.document_id = d.id AND s.revoked_at IS NULL
       ) AS share_count
     FROM documents d
     JOIN users u ON u.id = d.owner_id
     WHERE d.deleted_at IS NULL
     ORDER BY d.created_at DESC`
  );
  return result.rows;
}

/**
 * Fetches raw file bytes from `document_contents`.
 * Security Rule 5: Must only be called after authorize() passes in loadDocument().
 */
export async function getDocumentBytes(client, documentId) {
  const result = await client.query('SELECT data FROM document_contents WHERE document_id = $1', [
    documentId,
  ]);
  return result.rows[0]?.data ?? null;
}

/**
 * Lists non-deleted documents owned by `ownerId` with active share counts.
 * Filtered strictly in SQL (`owner_id = $1 AND deleted_at IS NULL`); never loads file bytes.
 */
export async function listMyDocuments(client, ownerId) {
  const result = await client.query(
    `SELECT
       d.id,
       d.title,
       d.original_filename,
       d.mime_type,
       d.size_bytes,
       d.created_at,
       (
         SELECT COUNT(*)::int
         FROM shares s
         WHERE s.document_id = d.id AND s.revoked_at IS NULL
       ) AS share_count
     FROM documents d
     WHERE d.owner_id = $1 AND d.deleted_at IS NULL
     ORDER BY d.created_at DESC`,
    [ownerId]
  );
  return result.rows;
}

/**
 * Finds a user by exact username or case-insensitive email.
 */
export async function findUserByUsernameOrEmail(client, usernameOrEmail) {
  const value = String(usernameOrEmail).trim();
  const result = await client.query(
    `SELECT id, username
     FROM users
     WHERE username = $1 OR LOWER(email) = LOWER($1)
     LIMIT 1`,
    [value]
  );
  return result.rows[0] ?? null;
}

/**
 * Grants or updates an active share for (documentId, targetUserId) inside a transaction.
 * Locks any existing active share FOR UPDATE so concurrent re-shares stay race-free.
 */
export async function upsertDocumentShare(
  client,
  { documentId, targetUserId, permission, grantedBy }
) {
  const existingResult = await client.query(
    `SELECT id, permission
     FROM shares
     WHERE document_id = $1 AND user_id = $2 AND revoked_at IS NULL
     FOR UPDATE`,
    [documentId, targetUserId]
  );

  try {
    if (existingResult.rows.length > 0) {
      const existing = existingResult.rows[0];
      const updatedResult = await client.query(
        `UPDATE shares
         SET permission = $1, granted_by = $2
         WHERE id = $3
         RETURNING id, permission, created_at`,
        [permission, grantedBy, existing.id]
      );
      return {
        share: updatedResult.rows[0],
        previousPermission: existing.permission,
        updated: true,
      };
    }

    const insertedResult = await client.query(
      `INSERT INTO shares (document_id, user_id, permission, granted_by)
       VALUES ($1, $2, $3, $4)
       RETURNING id, permission, created_at`,
      [documentId, targetUserId, permission, grantedBy]
    );
    return {
      share: insertedResult.rows[0],
      previousPermission: null,
      updated: false,
    };
  } catch (err) {
    if (err.code === '23505') {
      const conflictError = new Error('Active share already exists for this user');
      conflictError.status = 409;
      throw conflictError;
    }
    throw err;
  }
}

/**
 * Soft-revokes an active share scoped strictly to `documentId` (`req.document.id`).
 * Never deletes the row so revocation history remains intact for audit forensics.
 */
export async function revokeDocumentShare(client, { shareId, documentId }) {
  const result = await client.query(
    `UPDATE shares
     SET revoked_at = NOW()
     WHERE id = $1 AND document_id = $2 AND revoked_at IS NULL
     RETURNING id, user_id, permission`,
    [shareId, documentId]
  );
  return result.rows[0] ?? null;
}

/**
 * Soft-deletes a document and revokes all of its active shares inside the transaction.
 * Keeps `document_contents` bytes and historical `shares`/`audit_log` rows intact.
 */
export async function softDeleteDocument(client, documentId) {
  const docResult = await client.query(
    `UPDATE documents
     SET deleted_at = NOW()
     WHERE id = $1 AND deleted_at IS NULL
     RETURNING id, title`,
    [documentId]
  );

  if (docResult.rows.length === 0) {
    return null;
  }

  await client.query(
    `UPDATE shares
     SET revoked_at = NOW()
     WHERE document_id = $1 AND revoked_at IS NULL`,
    [documentId]
  );

  return docResult.rows[0];
}

/**
 * Lists non-deleted documents actively shared with `userId`.
 * Filtered strictly in SQL (`s.user_id = $1 AND s.revoked_at IS NULL AND d.deleted_at IS NULL`).
 */
export async function listSharedDocuments(client, userId) {
  const result = await client.query(
    `SELECT
       d.id,
       d.title,
       u.username AS owner_username,
       s.permission AS my_permission,
       d.created_at
     FROM documents d
     JOIN shares s ON s.document_id = d.id
     JOIN users u ON u.id = d.owner_id
     WHERE s.user_id = $1
       AND s.revoked_at IS NULL
       AND d.deleted_at IS NULL
     ORDER BY s.created_at DESC`,
    [userId]
  );
  return result.rows;
}
