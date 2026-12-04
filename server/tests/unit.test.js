import { describe, expect, it } from 'vitest';
import { computeAuditRowHash } from '../src/services/audit.js';
import { detectAndValidateFile, sanitizeFilename } from '../src/services/documents.js';
import { authorize } from '../src/services/permissions.js';

const ALICE_ID = '11111111-1111-4111-8111-111111111111';
const BOB_ID = '22222222-2222-4222-8222-222222222222';
const DOC_ID = '33333333-3333-4333-8333-333333333333';

function makeMockClient(row) {
  return {
    inTransaction: true,
    async query() {
      return { rows: row ? [row] : [] };
    },
  };
}

describe('Audit hash-chain helper', () => {
  it('produces identical SHA-256 hashes regardless of JSONB key order', () => {
    const base = {
      prevHash: '0'.repeat(64),
      actorId: ALICE_ID,
      actorEmail: 'alice@example.com',
      action: 'document_shared',
      documentId: DOC_ID,
      documentTitle: 'Q4 Report',
      ipAddress: '127.0.0.1',
      createdAt: '2026-01-01T00:00:00.000Z',
    };

    const h1 = computeAuditRowHash({
      ...base,
      details: { targetEmail: 'bob@example.com', permission: 'view' },
    });
    const h2 = computeAuditRowHash({
      ...base,
      details: { permission: 'view', targetEmail: 'bob@example.com' },
    });

    expect(h1).toBe(h2);
    expect(h1).toMatch(/^[a-f0-9]{64}$/);
  });

  it('changes hash if any audited field is tampered with', () => {
    const base = {
      prevHash: '0'.repeat(64),
      actorId: ALICE_ID,
      actorEmail: 'alice@example.com',
      action: 'document_viewed',
      documentId: DOC_ID,
      documentTitle: 'Q4 Report',
      details: {},
      ipAddress: '127.0.0.1',
      createdAt: '2026-01-01T00:00:00.000Z',
    };

    const original = computeAuditRowHash(base);
    const tampered = computeAuditRowHash({ ...base, action: 'document_deleted' });
    expect(tampered).not.toBe(original);
  });
});

describe('File validation and filename sanitization', () => {
  it('rejects HTML disguised with a .pdf filename and application/pdf client mimetype', async () => {
    const fakePdf = {
      originalname: 'evil.pdf',
      mimetype: 'application/pdf',
      buffer: Buffer.from('<html><script>alert(1)</script></html>', 'utf8'),
    };
    await expect(detectAndValidateFile(fakePdf)).rejects.toMatchObject({ status: 400 });
  });

  it('rejects SVG files', async () => {
    const svg = {
      originalname: 'icon.svg',
      mimetype: 'image/svg+xml',
      buffer: Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"></svg>', 'utf8'),
    };
    await expect(detectAndValidateFile(svg)).rejects.toMatchObject({ status: 400 });
  });

  it('accepts valid PDF magic bytes and valid UTF-8 .txt files', async () => {
    const pdf = await detectAndValidateFile({
      originalname: '../../secret report.pdf',
      mimetype: 'application/octet-stream',
      buffer: Buffer.from('%PDF-1.7\n1 0 obj\n<<>>\nendobj\n', 'utf8'),
    });
    expect(pdf.mimeType).toBe('application/pdf');
    expect(pdf.originalFilename).toBe('secret report.pdf');

    const txt = await detectAndValidateFile({
      originalname: 'notes.txt',
      mimetype: 'text/plain',
      buffer: Buffer.from('Confidential plain text notes', 'utf8'),
    });
    expect(txt.mimeType).toBe('text/plain');
  });

  it('strips path traversal and header injection chars from filenames', () => {
    expect(sanitizeFilename('../../evil"\r\n.pdf')).toBe('evil_.pdf');
  });
});

describe('Central authorize() permission rules', () => {
  const baseDoc = {
    id: DOC_ID,
    owner_id: ALICE_ID,
    title: 'Secret',
    original_filename: 'secret.pdf',
    mime_type: 'application/pdf',
    size_bytes: 100,
    sha256_hex: 'a'.repeat(64),
    created_at: new Date(),
    updated_at: new Date(),
    owner_email: 'alice@example.com',
    owner_name: 'Alice',
  };

  it('returns 404 Not found for invalid UUID or missing document', async () => {
    const alice = { id: ALICE_ID, role: 'user' };
    const invalid = await authorize(alice, 'not-a-uuid', 'view', makeMockClient(null));
    expect(invalid.allowed).toBe(false);
    expect(invalid.status).toBe(404);
    expect(invalid.error).toBe('Not found');

    const missing = await authorize(alice, DOC_ID, 'view', makeMockClient(null));
    expect(missing.allowed).toBe(false);
    expect(missing.status).toBe(404);
    expect(missing.error).toBe('Not found');
  });

  it('returns 404 Not found (not 403) when a stranger has zero access', async () => {
    const bob = { id: BOB_ID, role: 'user' };
    const client = makeMockClient({ ...baseDoc, share_permission: null });

    for (const action of ['view', 'download', 'share', 'revoke', 'delete', 'read_audit']) {
      const res = await authorize(bob, DOC_ID, action, client);
      expect(res.allowed).toBe(false);
      expect(res.status).toBe(404);
      expect(res.error).toBe('Not found');
    }
  });

  it('enforces view vs download and owner-only actions for shared users', async () => {
    const bob = { id: BOB_ID, role: 'user' };
    const viewClient = makeMockClient({ ...baseDoc, share_permission: 'view' });

    expect((await authorize(bob, DOC_ID, 'view', viewClient)).allowed).toBe(true);
    const dlDenied = await authorize(bob, DOC_ID, 'download', viewClient);
    expect(dlDenied.allowed).toBe(false);
    expect(dlDenied.status).toBe(403);

    for (const action of ['share', 'revoke', 'delete', 'read_audit']) {
      const res = await authorize(bob, DOC_ID, action, viewClient);
      expect(res.allowed).toBe(false);
      expect(res.status).toBe(403);
    }

    const downloadClient = makeMockClient({ ...baseDoc, share_permission: 'download' });
    expect((await authorize(bob, DOC_ID, 'download', downloadClient)).allowed).toBe(true);
    expect((await authorize(bob, DOC_ID, 'share', downloadClient)).status).toBe(403);
  });

  it('allows owner and admin for all 6 actions', async () => {
    const alice = { id: ALICE_ID, role: 'user' };
    const admin = { id: BOB_ID, role: 'admin' };
    const client = makeMockClient({ ...baseDoc, share_permission: null });

    for (const action of ['view', 'download', 'share', 'revoke', 'delete', 'read_audit']) {
      expect((await authorize(alice, DOC_ID, action, client)).allowed).toBe(true);
      expect((await authorize(admin, DOC_ID, action, client)).allowed).toBe(true);
    }
  });
});
