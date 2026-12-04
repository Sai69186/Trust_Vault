import { create as createContentDisposition } from 'content-disposition';
import { withTransaction } from '../db.js';
import { authorize } from '../services/permissions.js';
import { writeAuditLog } from '../services/audit.js';

/**
 * Route wrapper middleware for every endpoint that touches a specific document.
 *
 * Security design:
 * - Rule 1: Forces every document route through authorize(req.user, id, action, client).
 * - Rule 6: Executes authorize(), the document operation, and the audit_log write
 *   inside ONE PostgreSQL transaction via withTransaction().
 * - Denied attempts commit an `access_denied` audit_log entry before returning 403 or 404.
 * - Responses (JSON or file download bytes) are only sent AFTER the transaction commits.
 */
export function createLoadDocument(pool) {
  return function loadDocument(action, handler) {
    return async function documentRouteMiddleware(req, res, next) {
      try {
        const result = await withTransaction(async (client) => {
          const authResult = await authorize(req.user, req.params.id, action, client);

          if (!authResult.allowed) {
            await writeAuditLog(client, {
              actorId: req.user?.id ?? null,
              actorEmail: req.user?.email ?? null,
              action: 'access_denied',
              documentId: authResult.isUuid ? req.params.id : null,
              documentTitle: authResult.document?.title ?? null,
              details: {
                attemptedAction: action,
                status: authResult.status,
                reason: authResult.reason,
              },
              ipAddress: req.ip,
            });

            return {
              denied: true,
              status: authResult.status,
              json: { error: authResult.error },
            };
          }

          req.document = authResult.document;
          req.documentPermission = authResult.effectivePermission;
          req.isDocumentOwnerOrAdmin = authResult.isOwner || authResult.isAdmin;

          return handler(req, res, client);
        }, pool);

        if (result?.denied) {
          return res.status(result.status).json(result.json);
        }

        if (result?.download) {
          const { buffer, mimeType, filename, sha256Hex } = result.download;
          res.setHeader('Content-Type', mimeType);
          // RFC 6266 safe attachment header so browsers download instead of rendering inline.
          res.setHeader('Content-Disposition', createContentDisposition(filename));
          res.setHeader('X-Content-Type-Options', 'nosniff');
          res.setHeader('Cache-Control', 'no-store');
          res.setHeader('X-Content-SHA256', sha256Hex);
          return res.status(200).send(buffer);
        }

        return res.status(result?.status ?? 200).json(result?.json ?? {});
      } catch (err) {
        return next(err);
      }
    };
  };
}
