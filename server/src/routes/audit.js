import express from 'express';
import { z } from 'zod';
import { withTransaction } from '../db.js';
import { loadDocument } from '../middleware/loadDocument.js';
import {
  listAdminAuditLogs,
  listAdminSharedDocumentsAudit,
  listDocumentAuditLogs,
  listMyDocumentAuditLogs,
  verifyChain,
  writeAudit,
} from '../services/audit.js';

const AUDIT_ACTIONS = [
  'upload',
  'share',
  'revoke',
  'view',
  'download',
  'delete',
  'login',
  'login_failed',
  'logout',
  'access_denied',
];

const optionalNonEmptyString = (val) =>
  typeof val === 'string' && val.trim() === '' ? undefined : val;

const pageQuerySchema = z.object({
  page: z.preprocess(
    optionalNonEmptyString,
    z.coerce.number().int().min(1, 'page must be >= 1').default(1)
  ),
});

const adminAuditQuerySchema = z.object({
  action: z.preprocess(optionalNonEmptyString, z.enum(AUDIT_ACTIONS).optional()),
  username: z.preprocess(optionalNonEmptyString, z.string().trim().max(100).optional()),
  page: z.preprocess(
    optionalNonEmptyString,
    z.coerce.number().int().min(1, 'page must be >= 1').default(1)
  ),
});

/**
 * Read-only (GET only) audit router.
 * No routes or methods exist to edit or delete audit_log rows.
 */
export function createAuditRouter({ pool, requireAuth }) {
  const router = express.Router();

  // Hides admin audit endpoints from non-admins with 404 Not found and logs access_denied.
  function requireAdmin404(attempted) {
    return async (req, res, next) => {
      if (!req.user || req.user.role !== 'admin') {
        if (req.user) {
          await withTransaction(async (client) => {
            await writeAudit(client, {
              req,
              actor: req.user,
              action: 'access_denied',
              details: {
                attempted,
                path: req.path,
              },
            });
          }, pool);
        }
        return res.status(404).json({ error: 'Not found' });
      }
      return next();
    };
  }

  // Attach requireAuth per route (instead of router.use at /api) so unmatched
  // /api/* paths fall through to notFoundApiHandler (404) even when unauthenticated.

  // Document-scoped audit log: owner or admin only via loadDocument('read_audit').
  router.get('/documents/:id/audit', requireAuth, loadDocument('read_audit'), async (req, res) => {
    const { page } = pageQuerySchema.parse(req.query);
    const logs = await listDocumentAuditLogs(pool, req.document.id, page);
    return res.json({ logs, page, per_page: 50 });
  });

  // All audit entries across documents owned by the signed-in user.
  router.get('/audit/mine', requireAuth, async (req, res) => {
    const { page } = pageQuerySchema.parse(req.query);
    const logs = await listMyDocumentAuditLogs(pool, req.user.id, page);
    return res.json({ logs, page, per_page: 50 });
  });

  // Admin-only hash-chain verification endpoint (returns 404 to non-admins).
  router.get('/audit/verify', requireAuth, requireAdmin404('verify_audit'), async (req, res) => {
    const result = await verifyChain(pool);
    return res.json(result);
  });

  // Admin-only overview of all documents shared across all members.
  router.get('/audit/shares', requireAuth, requireAdmin404('read_all_shares'), async (req, res) => {
    const { page } = pageQuerySchema.parse(req.query);
    const shares = await listAdminSharedDocumentsAudit(pool, { page });
    return res.json({ shares, page, per_page: 50 });
  });

  // Admin-only global audit log with parameterized action & username filters.
  router.get('/audit', requireAuth, requireAdmin404('read_global_audit'), async (req, res) => {
    const { action, username, page } = adminAuditQuerySchema.parse(req.query);
    const logs = await listAdminAuditLogs(pool, { action, username, page });
    return res.json({ logs, page, per_page: 50 });
  });

  return router;
}
