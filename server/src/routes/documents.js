import express from 'express';
import multer from 'multer';
import { create as createContentDisposition } from 'content-disposition';
import { z } from 'zod';
import { withTransaction } from '../db.js';
import { loadDocument } from '../middleware/loadDocument.js';
import { writeAudit } from '../services/audit.js';
import { authorize } from '../services/permissions.js';
import {
  createDocument,
  detectAndValidateFile,
  findUserByUsernameOrEmail,
  getDocumentBytes,
  getOwnerUsername,
  listActiveDocumentShares,
  listAllDocuments,
  listMyDocuments,
  listSharedDocuments,
  revokeDocumentShare,
  softDeleteDocument,
  upsertDocumentShare,
} from '../services/documents.js';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const titleSchema = z
  .string()
  .trim()
  .min(1, 'Title must be between 1 and 200 characters')
  .max(200, 'Title must be between 1 and 200 characters');

const shareBodySchema = z.object({
  usernameOrEmail: z
    .string()
    .trim()
    .min(1, 'usernameOrEmail is required')
    .max(254, 'usernameOrEmail must be at most 254 characters'),
  permission: z.enum(['view', 'download'], {
    errorMap: () => ({ message: "permission must be 'view' or 'download'" }),
  }),
});

/**
 * Sends raw document bytes with strict security headers.
 * - `Cache-Control: no-store, private`: ensures browsers and proxies never cache
 *   sensitive files so a user whose share is revoked cannot read a cached copy.
 * - `Content-Security-Policy: sandbox; default-src 'none'`: isolates inline file
 *   previews opened in a browser tab so files can never execute scripts in our origin.
 * - `X-Content-Type-Options: nosniff`: blocks MIME-sniffing XSS.
 */
function sendDocumentBytes(res, doc, buffer, dispositionType) {
  const contentType = doc.mime_type === 'text/plain' ? 'text/plain; charset=utf-8' : doc.mime_type;

  res.setHeader('Content-Type', contentType);
  res.setHeader(
    'Content-Disposition',
    createContentDisposition(doc.original_filename, { type: dispositionType })
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store, private');
  res.setHeader('Content-Security-Policy', "sandbox; default-src 'none'");

  return res.status(200).send(buffer);
}

export function createDocumentsRouter({ pool, config, requireAuth }) {
  const router = express.Router();

  // Store uploaded bytes strictly in RAM (Buffer) so files never touch disk or static folders.
  const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: config.maxFileSizeBytes,
      files: 1,
      fields: 5,
    },
  });

  // Require an authenticated session on all document endpoints.
  router.use(requireAuth);

  // POST /api/documents — authenticated upload (CSRF enforced at /api mount in app.js).
  router.post('/', upload.single('file'), async (req, res) => {
    if (!req.file) {
      return res.status(400).json({ error: 'A file upload is required' });
    }

    // Validate extension + magic bytes (ignoring spoofable req.file.mimetype).
    const { mimeType, originalFilename } = await detectAndValidateFile(req.file);

    // Default title to sanitized originalFilename when omitted/blank; ignore any posted owner/owner_id.
    const rawTitle = typeof req.body?.title === 'string' ? req.body.title.trim() : '';
    const title = titleSchema.parse(rawTitle || originalFilename);

    const document = await withTransaction(async (client) => {
      const created = await createDocument(client, {
        ownerId: req.user.id,
        title,
        originalFilename,
        mimeType,
        buffer: req.file.buffer,
      });

      await writeAudit(client, {
        req,
        actor: req.user,
        action: 'upload',
        documentId: created.id,
        details: {
          title: created.title,
          mime_type: created.mime_type,
          size_bytes: created.size_bytes,
        },
      });

      return created;
    }, pool);

    // Return metadata only — never file bytes.
    return res.status(201).json({ document });
  });

  // GET /api/documents/mine — registered BEFORE /:id so 'mine' is never matched as :id.
  router.get('/mine', async (req, res) => {
    const documents = await listMyDocuments(pool, req.user.id);
    return res.json({ documents });
  });

  // GET /api/documents/shared — registered BEFORE /:id so 'shared' is never matched as :id.
  router.get('/shared', async (req, res) => {
    const documents = await listSharedDocuments(pool, req.user.id);
    return res.json({ documents });
  });

  // GET /api/documents/all — admin-only listing of all non-deleted documents across all users.
  router.get('/all', async (req, res) => {
    if (!req.user || req.user.role !== 'admin') {
      if (req.user) {
        await withTransaction(async (client) => {
          await writeAudit(client, {
            req,
            actor: req.user,
            action: 'access_denied',
            details: {
              attempted: 'list_all_documents',
              path: req.path,
            },
          });
        }, pool);
      }
      return res.status(404).json({ error: 'Not found' });
    }
    const documents = await listAllDocuments(pool);
    return res.json({ documents });
  });

  // GET /api/documents/:id — document details; active shares visible to owner or admin.
  router.get('/:id', loadDocument('read_details'), async (req, res) => {
    const details = await withTransaction(async (client) => {
      const { doc, permission } = await authorize(
        req.user,
        req.document.id,
        'read_details',
        client
      );
      const ownerUsername = await getOwnerUsername(client, doc.owner_id);

      const payload = {
        id: doc.id,
        title: doc.title,
        size_bytes: doc.size_bytes,
        mime_type: doc.mime_type,
        created_at: doc.created_at,
        owner_username: ownerUsername,
        my_permission: permission,
      };

      // Security Rule 12: Never include the share list for non-owner/non-admin share recipients.
      if (permission === 'owner' || permission === 'admin') {
        payload.shares = await listActiveDocumentShares(client, doc.id);
      }

      await writeAudit(client, {
        req,
        actor: req.user,
        action: 'view',
        documentId: doc.id,
        details: { scope: 'details' },
      });

      return payload;
    }, pool);

    return res.json(details);
  });

  // GET /api/documents/:id/view — re-verifies authorization, writes 'view' audit row, and reads bytes
  // inside withTransaction, commits first, and only sends bytes if the audit write succeeded.
  router.get('/:id/view', loadDocument('view'), async (req, res) => {
    const bytes = await withTransaction(async (client) => {
      const { doc } = await authorize(req.user, req.document.id, 'view', client);
      await writeAudit(client, {
        req,
        actor: req.user,
        action: 'view',
        documentId: doc.id,
        details: { scope: 'content' },
      });

      return getDocumentBytes(client, doc.id);
    }, pool);

    if (!bytes) {
      return res.status(404).json({ error: 'Not found' });
    }

    return sendDocumentBytes(res, req.document, bytes, 'inline');
  });

  // GET /api/documents/:id/download — re-verifies authorization, writes 'download' audit row, and reads
  // bytes inside withTransaction, commits first, and only sends bytes if the audit write succeeded.
  router.get('/:id/download', loadDocument('download'), async (req, res) => {
    const bytes = await withTransaction(async (client) => {
      const { doc } = await authorize(req.user, req.document.id, 'download', client);
      await writeAudit(client, {
        req,
        actor: req.user,
        action: 'download',
        documentId: doc.id,
      });

      return getDocumentBytes(client, doc.id);
    }, pool);

    if (!bytes) {
      return res.status(404).json({ error: 'Not found' });
    }

    return sendDocumentBytes(res, req.document, bytes, 'attachment');
  });

  // POST /api/documents/:id/shares — owner/admin only (loadDocument('share') runs first).
  router.post('/:id/shares', loadDocument('share'), async (req, res) => {
    const input = shareBodySchema.parse(req.body ?? {});

    const result = await withTransaction(async (client) => {
      const { doc } = await authorize(req.user, req.document.id, 'share', client);
      const targetUser = await findUserByUsernameOrEmail(client, input.usernameOrEmail);
      if (!targetUser) {
        const err = new Error('No such user');
        err.status = 404;
        throw err;
      }

      if (targetUser.id === doc.owner_id) {
        const err = new Error('Cannot share a document with its owner');
        err.status = 400;
        throw err;
      }

      const { share, previousPermission, updated } = await upsertDocumentShare(client, {
        documentId: doc.id,
        targetUserId: targetUser.id,
        permission: input.permission,
        grantedBy: req.user.id,
      });

      await writeAudit(client, {
        req,
        actor: req.user,
        action: 'share',
        documentId: doc.id,
        targetUserId: targetUser.id,
        details: {
          permission: share.permission,
          previous_permission: previousPermission,
        },
      });

      return {
        status: updated ? 200 : 201,
        share: {
          id: share.id,
          username: targetUser.username,
          permission: share.permission,
          created_at: share.created_at,
        },
      };
    }, pool);

    return res.status(result.status).json(result.share);
  });

  // DELETE /api/documents/:id/shares/:shareId — owner/admin soft-revoke (loadDocument('revoke') first).
  router.delete('/:id/shares/:shareId', loadDocument('revoke'), async (req, res) => {
    const { shareId } = req.params;
    if (typeof shareId !== 'string' || !UUID_REGEX.test(shareId)) {
      return res.status(404).json({ error: 'Not found' });
    }

    const revoked = await withTransaction(async (client) => {
      const { doc } = await authorize(req.user, req.document.id, 'revoke', client);
      const row = await revokeDocumentShare(client, {
        shareId,
        documentId: doc.id,
      });

      if (!row) {
        return null;
      }

      await writeAudit(client, {
        req,
        actor: req.user,
        action: 'revoke',
        documentId: doc.id,
        targetUserId: row.user_id,
        details: {
          previous_permission: row.permission,
        },
      });

      return row;
    }, pool);

    if (!revoked) {
      return res.status(404).json({ error: 'Not found' });
    }

    return res.json({ ok: true });
  });

  // DELETE /api/documents/:id — owner/admin soft-delete (CSRF + loadDocument('delete') first).
  router.delete('/:id', loadDocument('delete'), async (req, res) => {
    await withTransaction(async (client) => {
      const { doc } = await authorize(req.user, req.document.id, 'delete', client);
      await softDeleteDocument(client, doc.id);
      await writeAudit(client, {
        req,
        actor: req.user,
        action: 'delete',
        documentId: doc.id,
      });
    }, pool);

    return res.json({ ok: true });
  });

  return router;
}
