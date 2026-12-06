import { describe, expect, it, vi } from 'vitest';
import { loadConfig } from '../src/config.js';
import { createRequestLogger, sanitizeLogFields } from '../src/logger.js';
import { enforceJsonContentType } from '../src/middleware/csrf.js';
import { errorHandler } from '../src/middleware/errors.js';
import { computeAuditHash } from '../src/services/audit.js';
import { detectAndValidateFile, sanitizeFilename } from '../src/services/documents.js';

const ALICE_ID = '11111111-1111-4111-8111-111111111111';
const DOC_ID = '33333333-3333-4333-8333-333333333333';

describe('Audit hash-chain helper', () => {
  it('produces identical SHA-256 hashes regardless of JSONB key order', () => {
    const base = {
      prev_hash: '0'.repeat(64),
      actor_id: ALICE_ID,
      actor_username: 'alice',
      action: 'share',
      document_id: DOC_ID,
      target_user_id: null,
      ip: '127.0.0.1',
      occurred_at: '2026-01-01T00:00:00.000Z',
    };

    const h1 = computeAuditHash({
      ...base,
      details: { targetEmail: 'bob@example.com', permission: 'view' },
    });
    const h2 = computeAuditHash({
      ...base,
      details: { permission: 'view', targetEmail: 'bob@example.com' },
    });

    expect(h1).toBe(h2);
    expect(h1).toMatch(/^[a-f0-9]{64}$/);
  });

  it('changes hash if any audited field is tampered with', () => {
    const base = {
      prev_hash: '0'.repeat(64),
      actor_id: ALICE_ID,
      actor_username: 'alice',
      action: 'view',
      document_id: DOC_ID,
      target_user_id: null,
      ip: '127.0.0.1',
      details: {},
      occurred_at: '2026-01-01T00:00:00.000Z',
    };

    const original = computeAuditHash(base);
    const tampered = computeAuditHash({ ...base, action: 'delete' });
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

  it('strips path traversal, quotes, and control chars from filenames', () => {
    expect(sanitizeFilename('../../evil"\r\n.pdf')).toBe('evil.pdf');
    expect(sanitizeFilename('C:\\temp\\secret.txt')).toBe('secret.txt');
  });
});

describe('enforceJsonContentType middleware', () => {
  function runMiddleware(method, headers) {
    const req = {
      method,
      path: '/documents/11111111-1111-4111-8111-111111111111',
      headers,
      is: vi.fn(() => null),
    };
    const res = {
      statusCode: 200,
      body: null,
      status(code) {
        this.statusCode = code;
        return this;
      },
      json(payload) {
        this.body = payload;
        return this;
      },
    };
    const next = vi.fn();
    enforceJsonContentType(req, res, next);
    return { res, next };
  }

  it('allows empty-body DELETE with Content-Type: application/json', () => {
    const { next } = runMiddleware('DELETE', { 'content-type': 'application/json' });
    expect(next).toHaveBeenCalledOnce();
  });

  it('allows empty-body DELETE with no Content-Type', () => {
    const { next } = runMiddleware('DELETE', {});
    expect(next).toHaveBeenCalledOnce();
  });

  it('rejects empty-body POST with non-JSON Content-Type (415)', () => {
    const { res, next } = runMiddleware('POST', { 'content-type': 'text/plain' });
    expect(next).not.toHaveBeenCalled();
    expect(res.statusCode).toBe(415);
  });
});

describe('stdout logger safety', () => {
  it('logs HTTP metadata to stdout without passwords, session IDs, CSRF tokens, or file bytes', () => {
    const stdoutSpy = vi.spyOn(process.stdout, 'write').mockReturnValue(true);
    try {
      let finishCb;
      const middleware = createRequestLogger({ enabled: true });
      const req = {
        method: 'POST',
        originalUrl: '/api/auth/login?ignore=1',
        ip: '127.0.0.1',
        user: { id: ALICE_ID },
        sessionID: 'secret-session-id-12345',
        headers: { cookie: 'tv.sid=secret-cookie', 'x-csrf-token': 'secret-csrf-token' },
        body: { username: 'alice', password: 'SuperSecretPassword!' },
        file: { buffer: Buffer.from('TOP SECRET FILE BYTES') },
      };
      const res = {
        statusCode: 200,
        on(event, cb) {
          if (event === 'finish') finishCb = cb;
        },
      };
      const next = vi.fn();

      middleware(req, res, next);
      expect(next).toHaveBeenCalledOnce();
      finishCb();

      expect(stdoutSpy).toHaveBeenCalledOnce();
      const line = stdoutSpy.mock.calls[0][0];
      expect(line).not.toContain('SuperSecretPassword!');
      expect(line).not.toContain('secret-session-id-12345');
      expect(line).not.toContain('secret-cookie');
      expect(line).not.toContain('secret-csrf-token');
      expect(line).not.toContain('TOP SECRET FILE BYTES');

      const parsed = JSON.parse(line);
      expect(parsed).toMatchObject({
        level: 'info',
        event: 'http_request',
        method: 'POST',
        path: '/api/auth/login',
        status: 200,
        user_id: ALICE_ID,
      });
    } finally {
      stdoutSpy.mockRestore();
    }
  });

  it('redacts sensitive keys and binary buffers passed to sanitizeLogFields', () => {
    const sanitized = sanitizeLogFields({
      username: 'alice',
      password: 'pw',
      csrfToken: 'tok',
      sessionId: 'sid-1',
      fileContent: 'raw-text',
      payload: Buffer.from('secret-bytes'),
    });

    expect(sanitized).toEqual({
      username: 'alice',
      password: '[REDACTED]',
      csrfToken: '[REDACTED]',
      sessionId: '[REDACTED]',
      fileContent: '[REDACTED]',
      payload: '[REDACTED_BINARY]',
    });
  });
});

describe('errorHandler and config security', () => {
  it('hides error message and stack trace on 500 in NODE_ENV=production', () => {
    const prevEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    const stdoutSpy = vi.spyOn(process.stdout, 'write').mockReturnValue(true);
    try {
      const err = new Error('SELECT * FROM users WHERE password_hash = ... internal detail');
      const req = { method: 'GET', originalUrl: '/api/documents', user: { id: ALICE_ID } };
      const res = {
        statusCode: 200,
        body: null,
        status(code) {
          this.statusCode = code;
          return this;
        },
        json(payload) {
          this.body = payload;
          return this;
        },
      };

      errorHandler(err, req, res, vi.fn());

      expect(res.statusCode).toBe(500);
      expect(res.body).toEqual({ error: 'Internal server error' });
      expect(JSON.stringify(res.body)).not.toContain('internal detail');
      expect(JSON.stringify(res.body)).not.toContain('stack');
    } finally {
      stdoutSpy.mockRestore();
      process.env.NODE_ENV = prevEnv;
    }
  });

  it('honors COOKIE_SECURE and BCRYPT_ROUNDS config overrides', () => {
    const cfg = loadConfig({
      nodeEnv: 'production',
      databaseUrl: 'postgresql://postgres:postgres@localhost:5432/trustvault',
      sessionSecret: 'a-very-long-session-secret-that-is-32-chars',
      cookieSecure: false,
      bcryptRounds: 10,
    });
    expect(cfg.isProduction).toBe(true);
    expect(cfg.cookieSecure).toBe(false);
    expect(cfg.bcryptRounds).toBe(10);
  });

  it('is idempotent when loadConfig output is passed back into loadConfig', () => {
    const first = loadConfig({
      nodeEnv: 'production',
      databaseUrl: 'postgresql://postgres:postgres@localhost:5432/trustvault',
      sessionSecret: 'a-very-long-session-secret-that-is-32-chars',
      corsOrigins: 'https://trustvault-tl4u.onrender.com',
    });
    const second = loadConfig(first);
    expect(second.corsOrigins).toEqual(first.corsOrigins);
    expect(second.cookieSecure).toBe(first.cookieSecure);
    expect(second.cookieSameSite).toBe(first.cookieSameSite);
  });
});
