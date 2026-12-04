import { withTransaction } from '../db.js';
import { writeAudit } from '../services/audit.js';
import { authorize, ForbiddenError, NotFoundError } from '../services/permissions.js';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Records a single `access_denied` audit row in its own transaction when an
 * authenticated user is denied by authorize(). Only attaches `documentId` if
 * that document actually exists in `documents` so the FK constraint stays valid.
 */
async function logAccessDenied(req, action) {
  if (!req.user) {
    return;
  }

  const rawId = String(req.params.id ?? '');
  await withTransaction(async (client) => {
    let existingDocId = null;
    if (UUID_REGEX.test(rawId)) {
      const exists = await client.query('SELECT id FROM documents WHERE id = $1', [rawId]);
      existingDocId = exists.rows[0]?.id ?? null;
    }

    await writeAudit(client, {
      req,
      actor: req.user,
      action: 'access_denied',
      documentId: existingDocId,
      details: {
        attempted: action,
        document_id_attempted: rawId,
      },
    });
  }, req.db);
}

/**
 * Express middleware enforcing central document authorization via authorize().
 *
 * Security design:
 * - Attaches `req.document` and `req.permission` only after authorize() succeeds.
 * - Maps NotFoundError -> 404 { error: 'Not found' } and ForbiddenError -> 403 { error: 'Forbidden' }
 *   without ever leaking the document title or ID in error responses.
 * - Logs one `access_denied` audit_log entry whenever req.user exists.
 */
export function loadDocument(action) {
  return async function loadDocumentMiddleware(req, res, next) {
    try {
      const { doc, permission } = await authorize(req.user, req.params.id, action, req.db);
      req.document = doc;
      req.permission = permission;
      return next();
    } catch (err) {
      if (err instanceof NotFoundError) {
        await logAccessDenied(req, action);
        return res.status(404).json({ error: 'Not found' });
      }
      if (err instanceof ForbiddenError) {
        await logAccessDenied(req, action);
        return res.status(403).json({ error: 'Forbidden' });
      }
      return next(err);
    }
  };
}
