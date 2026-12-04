import express from 'express';
import { z } from 'zod';
import { withTransaction } from '../db.js';
import {
  getAllAuditLogs,
  getDocumentAuditLogs,
  verifyAuditChain,
  writeAuditLog,
} from '../services/audit.js';
import { requireAdmin } from '../middleware/requireAuth.js';

const paginationSchema = z.object({
  limit: z.coerce.number().int().min(1).max(200).default(100),
  offset: z.coerce.number().int().min(0).default(0),
});

export function createAuditRouter({ pool, requireAuth, loadDocument }) {
  const router = express.Router();

  router.use(requireAuth);

  // Document-scoped audit log: must pass authorize(user, id, 'read_audit', client)
  // so only the document owner or role='admin' can read it (Rule 4).
  router.get(
    '/documents/:id/audit',
    loadDocument('read_audit', async (req, res, client) => {
      const { limit, offset } = paginationSchema.parse(req.query);

      await writeAuditLog(client, {
        actorId: req.user.id,
        actorEmail: req.user.email,
        action: 'audit_read',
        documentId: req.document.id,
        documentTitle: req.document.title,
        ipAddress: req.ip,
      });

      const logs = await getDocumentAuditLogs(client, req.document.id, {
        limit,
        offset,
      });

      return { status: 200, json: { logs } };
    })
  );

  // Global audit log + hash-chain integrity verification (admin only).
  router.get('/audit', requireAdmin, async (req, res) => {
    const { limit, offset } = paginationSchema.parse(req.query);

    const result = await withTransaction(async (client) => {
      await writeAuditLog(client, {
        actorId: req.user.id,
        actorEmail: req.user.email,
        action: 'audit_read',
        details: { scope: 'global', limit, offset },
        ipAddress: req.ip,
      });

      const logs = await getAllAuditLogs(client, { limit, offset });
      const chainIntegrity = await verifyAuditChain(client);
      return { logs, chainIntegrity };
    }, pool);

    res.json(result);
  });

  // Dedicated hash-chain verification endpoint (admin only).
  router.get('/audit/verify', requireAdmin, async (req, res) => {
    const chainIntegrity = await verifyAuditChain(pool);
    res.json(chainIntegrity);
  });

  return router;
}
