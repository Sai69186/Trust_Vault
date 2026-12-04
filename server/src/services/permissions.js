const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export const DOCUMENT_ACTIONS = new Set([
  'view',
  'download',
  'share',
  'revoke',
  'delete',
  'read_audit',
]);

/**
 * Single central authorization gate for every API request that touches a document.
 *
 * Security Rules enforced here:
 * - Rule 1: Every document request goes through authorize(user, documentId, action, client).
 * - Rule 2: Reads ownership and document_shares directly from PostgreSQL on every call
 *   (no session, cookie, JWT, React state, or in-memory permission caching).
 * - Rule 3: Missing document or zero access -> 404 { error: "Not found" } so callers cannot
 *   enumerate document IDs. View-only user requesting download -> 403 { error: "Forbidden" }.
 * - Rule 4: Only owner or role='admin' can share, revoke, delete, or read_audit.
 */
export async function authorize(user, documentId, action, client) {
  if (!client || client.inTransaction !== true) {
    throw new Error('authorize() must be called with an active withTransaction() client');
  }
  if (!DOCUMENT_ACTIONS.has(action)) {
    throw new Error(`Unsupported document authorization action: ${action}`);
  }

  if (!user || !user.id) {
    return {
      allowed: false,
      status: 401,
      error: 'Authentication required',
      reason: 'unauthenticated',
      document: null,
      isUuid: UUID_REGEX.test(String(documentId ?? '')),
    };
  }

  // Reject non-UUID document IDs before querying PostgreSQL (prevents 22P02 UUID cast errors)
  // and return 404 Not found so malformed IDs are indistinguishable from missing documents.
  if (!UUID_REGEX.test(String(documentId ?? ''))) {
    return {
      allowed: false,
      status: 404,
      error: 'Not found',
      reason: 'invalid_document_id',
      document: null,
      isUuid: false,
    };
  }

  // Query document metadata + this specific user's share row live from PostgreSQL.
  // Intentionally omits `content` (bytea) so metadata/permission checks stay lightweight.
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
       ds.permission AS share_permission
     FROM documents d
     JOIN users u ON u.id = d.owner_id
     LEFT JOIN document_shares ds
       ON ds.document_id = d.id AND ds.user_id = $2
     WHERE d.id = $1`,
    [documentId, user.id]
  );

  if (result.rows.length === 0) {
    return {
      allowed: false,
      status: 404,
      error: 'Not found',
      reason: 'document_not_found',
      document: null,
      isUuid: true,
    };
  }

  const doc = result.rows[0];
  const isOwner = doc.owner_id === user.id;
  const isAdmin = user.role === 'admin';
  const sharePermission = doc.share_permission; // 'view' | 'download' | null

  // Rule 3: Stranger with no share entry gets 404 (hides document existence).
  if (!isOwner && !isAdmin && !sharePermission) {
    return {
      allowed: false,
      status: 404,
      error: 'Not found',
      reason: 'no_document_access',
      document: doc,
      isUuid: true,
    };
  }

  // Rule 4: Owner and admin are authorized for all 6 document actions.
  if (isOwner || isAdmin) {
    return {
      allowed: true,
      document: doc,
      effectivePermission: isOwner ? 'owner' : 'admin',
      isOwner,
      isAdmin,
      isUuid: true,
    };
  }

  // Shared recipient: allowed to 'view' always, and 'download' only with 'download' permission.
  if (action === 'view') {
    return {
      allowed: true,
      document: doc,
      effectivePermission: sharePermission,
      isOwner: false,
      isAdmin: false,
      isUuid: true,
    };
  }

  if (action === 'download') {
    if (sharePermission === 'download') {
      return {
        allowed: true,
        document: doc,
        effectivePermission: 'download',
        isOwner: false,
        isAdmin: false,
        isUuid: true,
      };
    }

    // Rule 3: View-only user asking to download -> 403 Forbidden.
    return {
      allowed: false,
      status: 403,
      error: 'Forbidden',
      reason: 'view_only_cannot_download',
      document: doc,
      isUuid: true,
    };
  }

  // Rule 4: Shared users (view or download) cannot share, revoke, delete, or read_audit -> 403.
  return {
    allowed: false,
    status: 403,
    error: 'Forbidden',
    reason: 'owner_or_admin_required',
    document: doc,
    isUuid: true,
  };
}
