import express from 'express';
import multer from 'multer';
import { z } from 'zod';
import { withTransaction } from '../db.js';
import { writeAuditLog } from '../services/audit.js';
import {
  createDocument,
  deleteDocument,
  getDocumentContent,
  listDocumentShares,
  listDocumentsForUser,
  revokeDocumentShare,
  shareDocument,
} from '../services/documents.js';
import { csrfSynchronisedProtection } from '../middleware/csrf.js';

const uploadBodySchema = z.object({
  title: z.string().trim().min(1, 'Document title is required').max(150),
});

const shareBodySchema = z
  .object({
    email: z.string().trim().email('Valid recipient email is required').max(255),
    permission: z.enum(['view', 'download'], {
      errorMap: () => ({ message: "Permission must be 'view' or 'download'" }),
    }),
  })
  .strict();

const uuidParamSchema = z.string().uuid('Invalid user ID');

export function createDocumentsRouter({ pool, config, requireAuth, loadDocument }) {
  const router = express.Router();

  // Store uploaded bytes only in memory (Buffer) so files never touch disk/temp folders.
  const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: config.maxFileSizeBytes,
      files: 1,
    },
  });

  // Every route below requires an authenticated session.
  router.use(requireAuth);

  // List documents accessible to the authenticated user (metadata only, no file bytes).
  router.get('/', async (req, res) => {
    const documents = await listDocumentsForUser(pool, req.user);
    res.json({ documents });
  });

  // Upload a new document and store its bytes in PostgreSQL bytea + audit row atomically.
  router.post(
    '/',
    csrfSynchronisedProtection,
    upload.single('file'),
    async (req, res) => {
      const { title } = uploadBodySchema.parse(req.body);
      if (!req.file) {
        return res.status(400).json({ error: 'A file upload is required' });
      }

      const document = await withTransaction(async (client) => {
        const created = await createDocument(client, {
          ownerId: req.user.id,
          title,
          file: req.file,
        });

        await writeAuditLog(client, {
          actorId: req.user.id,
          actorEmail: req.user.email,
          action: 'document_uploaded',
          documentId: created.id,
          documentTitle: created.title,
          details: {
            mimeType: created.mime_type,
            sizeBytes: created.size_bytes,
            sha256Hex: created.sha256_hex,
          },
          ipAddress: req.ip,
        });

        return created;
      }, pool);

      return res.status(201).json({ document });
    }
  );

  // View document metadata (authorize(..., 'view')).
  // Security Rule 12: Share list is only included when caller is owner or admin.
  router.get(
    '/:id',
    loadDocument('view', async (req, res, client) => {
      await writeAuditLog(client, {
        actorId: req.user.id,
        actorEmail: req.user.email,
        action: 'document_viewed',
        documentId: req.document.id,
        documentTitle: req.document.title,
        ipAddress: req.ip,
      });

      const doc = {
        id: req.document.id,
        owner_id: req.document.owner_id,
        owner_email: req.document.owner_email,
        owner_name: req.document.owner_name,
        title: req.document.title,
        original_filename: req.document.original_filename,
        mime_type: req.document.mime_type,
        size_bytes: req.document.size_bytes,
        sha256_hex: req.document.sha256_hex,
        created_at: req.document.created_at,
        updated_at: req.document.updated_at,
      };

      const payload = {
        document: doc,
        permission: req.documentPermission,
      };

      if (req.isDocumentOwnerOrAdmin) {
        payload.shares = await listDocumentShares(client, req.document.id);
      }

      return { status: 200, json: payload };
    })
  );

  // Download raw document bytes (authorize(..., 'download')).
  // Security Rule 5: Bytes are only fetched and sent after authorize() passes.
  router.get(
    '/:id/download',
    loadDocument('download', async (req, res, client) => {
      const contentRow = await getDocumentContent(client, req.document.id);
      if (!contentRow) {
        const err = new Error('Not found');
        err.status = 404;
        throw err;
      }

      await writeAuditLog(client, {
        actorId: req.user.id,
        actorEmail: req.user.email,
        action: 'document_downloaded',
        documentId: req.document.id,
        documentTitle: req.document.title,
        ipAddress: req.ip,
      });

      return {
        download: {
          buffer: contentRow.content,
          mimeType: contentRow.mime_type,
          filename: contentRow.original_filename,
          sha256Hex: contentRow.sha256_hex,
        },
      };
    })
  );

  // Share a document with another user (authorize(..., 'share') — owner or admin only).
  router.post(
    '/:id/shares',
    csrfSynchronisedProtection,
    loadDocument('share', async (req, res, client) => {
      const { email, permission } = shareBodySchema.parse(req.body);

      const share = await shareDocument(client, {
        document: req.document,
        targetEmail: email,
        permission,
        grantedBy: req.user.id,
      });

      await writeAuditLog(client, {
        actorId: req.user.id,
        actorEmail: req.user.email,
        action: 'document_shared',
        documentId: req.document.id,
        documentTitle: req.document.title,
        details: {
          targetUserId: share.user_id,
          targetEmail: share.email,
          permission,
        },
        ipAddress: req.ip,
      });

      return { status: 201, json: { share } };
    })
  );

  // Revoke a user's share on a document (authorize(..., 'revoke') — owner or admin only).
  router.delete(
    '/:id/shares/:userId',
    csrfSynchronisedProtection,
    loadDocument('revoke', async (req, res, client) => {
      const targetUserId = uuidParamSchema.parse(req.params.userId);

      const revoked = await revokeDocumentShare(client, {
        documentId: req.document.id,
        targetUserId,
      });

      await writeAuditLog(client, {
        actorId: req.user.id,
        actorEmail: req.user.email,
        action: 'document_revoked',
        documentId: req.document.id,
        documentTitle: req.document.title,
        details: {
          targetUserId,
          previousPermission: revoked.permission,
        },
        ipAddress: req.ip,
      });

      return { status: 200, json: { ok: true } };
    })
  );

  // Delete a document (authorize(..., 'delete') — owner or admin only).
  router.delete(
    '/:id',
    csrfSynchronisedProtection,
    loadDocument('delete', async (req, res, client) => {
      await deleteDocument(client, req.document.id);

      await writeAuditLog(client, {
        actorId: req.user.id,
        actorEmail: req.user.email,
        action: 'document_deleted',
        documentId: req.document.id,
        documentTitle: req.document.title,
        ipAddress: req.ip,
      });

      return { status: 200, json: { ok: true } };
    })
  );

  return router;
}
