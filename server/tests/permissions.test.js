import { describe, expect, it, vi } from 'vitest';
import { ACTIONS, authorize, ForbiddenError, NotFoundError } from '../src/services/permissions.js';

const OWNER_ID = '11111111-1111-4111-8111-111111111111';
const ADMIN_ID = '22222222-2222-4222-8222-222222222222';
const RECIPIENT_ID = '33333333-3333-4333-8333-333333333333';
const STRANGER_ID = '44444444-4444-4444-8444-444444444444';
const DOC_ID = '55555555-5555-4555-8555-555555555555';

const OWNER = { id: OWNER_ID, username: 'owner', role: 'user' };
const ADMIN = { id: ADMIN_ID, username: 'secadmin', role: 'admin' };
const RECIPIENT = { id: RECIPIENT_ID, username: 'bob', role: 'user' };
const STRANGER = { id: STRANGER_ID, username: 'eve', role: 'user' };

/**
 * In-memory PostgreSQL query mock matching 002_documents_and_shares.sql semantics:
 * - documents query filters `deleted_at IS NULL`
 * - shares query filters `revoked_at IS NULL`
 */
function createMockDb({ documents = [], shares = [] }) {
  const query = vi.fn(async (sql, params) => {
    if (sql.includes('FROM documents')) {
      const [docId] = params;
      const found = documents.find((d) => d.id === docId && d.deleted_at === null);
      if (!found) {
        return { rows: [] };
      }
      const { deleted_at: _deletedAt, ...docRow } = found;
      return { rows: [docRow] };
    }

    if (sql.includes('FROM shares')) {
      const [docId, userId] = params;
      const found = shares.find(
        (s) => s.document_id === docId && s.user_id === userId && s.revoked_at === null
      );
      return { rows: found ? [{ permission: found.permission }] : [] };
    }

    throw new Error(`Unexpected SQL query in mock: ${sql}`);
  });

  return { query };
}

const ACTIVE_DOC = {
  id: DOC_ID,
  owner_id: OWNER_ID,
  title: 'Board Deck',
  original_filename: 'board-deck.pdf',
  mime_type: 'application/pdf',
  size_bytes: 2048,
  created_at: new Date('2026-12-01T00:00:00Z'),
  deleted_at: null,
};

describe('permissions.authorize()', () => {
  it('allows owner for all 6 actions and returns permission="owner"', async () => {
    const db = createMockDb({ documents: [ACTIVE_DOC] });

    for (const action of ACTIONS) {
      const result = await authorize(OWNER, DOC_ID, action, db);
      expect(result.doc.id).toBe(DOC_ID);
      expect(result.permission).toBe('owner');
    }
  });

  it('allows unshared admin only for read_details, revoke, read_audit and throws NotFoundError for view, download, share, delete', async () => {
    const db = createMockDb({ documents: [ACTIVE_DOC] });

    for (const action of ['read_details', 'revoke', 'read_audit']) {
      const result = await authorize(ADMIN, DOC_ID, action, db);
      expect(result.doc.id).toBe(DOC_ID);
      expect(result.permission).toBe('admin');
    }

    for (const action of ['view', 'download', 'share', 'delete']) {
      await expect(authorize(ADMIN, DOC_ID, action, db)).rejects.toBeInstanceOf(NotFoundError);
    }

    const dbWithShare = createMockDb({
      documents: [ACTIVE_DOC],
      shares: [
        {
          document_id: DOC_ID,
          user_id: ADMIN_ID,
          permission: 'view',
          revoked_at: null,
        },
      ],
    });
    const sharedAdminView = await authorize(ADMIN, DOC_ID, 'view', dbWithShare);
    expect(sharedAdminView.permission).toBe('view');
    await expect(authorize(ADMIN, DOC_ID, 'download', dbWithShare)).rejects.toBeInstanceOf(
      ForbiddenError
    );
  });

  it('throws NotFoundError for stranger on every action (hides existence)', async () => {
    const db = createMockDb({ documents: [ACTIVE_DOC] });

    for (const action of ACTIONS) {
      await expect(authorize(STRANGER, DOC_ID, action, db)).rejects.toBeInstanceOf(NotFoundError);
    }
  });

  it('view-share: allows view, throws ForbiddenError on download/share/revoke/delete/read_audit', async () => {
    const db = createMockDb({
      documents: [ACTIVE_DOC],
      shares: [
        {
          document_id: DOC_ID,
          user_id: RECIPIENT_ID,
          permission: 'view',
          revoked_at: null,
        },
      ],
    });

    const viewResult = await authorize(RECIPIENT, DOC_ID, 'view', db);
    expect(viewResult.doc.id).toBe(DOC_ID);
    expect(viewResult.permission).toBe('view');

    for (const action of ['download', 'share', 'revoke', 'delete', 'read_audit']) {
      await expect(authorize(RECIPIENT, DOC_ID, action, db)).rejects.toBeInstanceOf(ForbiddenError);
    }
  });

  it('download-share: allows view and download, throws ForbiddenError on share/revoke/delete/read_audit', async () => {
    const db = createMockDb({
      documents: [ACTIVE_DOC],
      shares: [
        {
          document_id: DOC_ID,
          user_id: RECIPIENT_ID,
          permission: 'download',
          revoked_at: null,
        },
      ],
    });

    const viewResult = await authorize(RECIPIENT, DOC_ID, 'view', db);
    expect(viewResult.permission).toBe('download');

    const dlResult = await authorize(RECIPIENT, DOC_ID, 'download', db);
    expect(dlResult.permission).toBe('download');

    for (const action of ['share', 'revoke', 'delete', 'read_audit']) {
      await expect(authorize(RECIPIENT, DOC_ID, action, db)).rejects.toBeInstanceOf(ForbiddenError);
    }
  });

  it('throws NotFoundError for all actions when share has been revoked', async () => {
    const db = createMockDb({
      documents: [ACTIVE_DOC],
      shares: [
        {
          document_id: DOC_ID,
          user_id: RECIPIENT_ID,
          permission: 'download',
          revoked_at: new Date('2026-12-02T00:00:00Z'),
        },
      ],
    });

    for (const action of ACTIONS) {
      await expect(authorize(RECIPIENT, DOC_ID, action, db)).rejects.toBeInstanceOf(NotFoundError);
    }
  });

  it('throws NotFoundError for malformed document ID without querying Postgres', async () => {
    const db = createMockDb({ documents: [ACTIVE_DOC] });

    for (const badId of ['not-a-uuid', '123', '', null, undefined, '../../etc/passwd']) {
      await expect(authorize(OWNER, badId, 'view', db)).rejects.toBeInstanceOf(NotFoundError);
    }

    expect(db.query).not.toHaveBeenCalled();
  });

  it('throws NotFoundError for soft-deleted document even for owner and admin', async () => {
    const deletedDoc = { ...ACTIVE_DOC, deleted_at: new Date('2026-12-03T00:00:00Z') };
    const db = createMockDb({ documents: [deletedDoc] });

    await expect(authorize(OWNER, DOC_ID, 'view', db)).rejects.toBeInstanceOf(NotFoundError);
    await expect(authorize(ADMIN, DOC_ID, 'view', db)).rejects.toBeInstanceOf(NotFoundError);
  });

  it('throws NotFoundError when user is null/unauthenticated without querying DB', async () => {
    const db = createMockDb({ documents: [ACTIVE_DOC] });

    await expect(authorize(null, DOC_ID, 'view', db)).rejects.toBeInstanceOf(NotFoundError);
    await expect(authorize(undefined, DOC_ID, 'view', db)).rejects.toBeInstanceOf(NotFoundError);
    expect(db.query).not.toHaveBeenCalled();
  });

  it('throws a programming Error for an unknown action', async () => {
    const db = createMockDb({ documents: [ACTIVE_DOC] });

    await expect(authorize(OWNER, DOC_ID, 'edit', db)).rejects.toThrow(
      /Unknown authorization action/
    );
    expect(db.query).not.toHaveBeenCalled();
  });
});
