import { csrfSync } from 'csrf-sync';

/**
 * Synchronizer-Token CSRF protection backed by PostgreSQL express-session storage.
 *
 * Security design:
 * - Auth cookies use httpOnly + sameSite='strict'.
 * - Every state-changing request (POST, PUT, PATCH, DELETE) under /api must also
 *   include the session-bound token from GET /api/csrf-token in `X-CSRF-Token`.
 * - Cross-origin attackers cannot read /api/csrf-token or forge custom headers.
 */
export const { csrfSynchronisedProtection, generateToken, revokeToken } = csrfSync({
  getTokenFromRequest: (req) => req.headers['x-csrf-token'],
  errorConfig: {
    statusCode: 403,
    message: 'Invalid or missing CSRF token',
    code: 'EBADCSRFTOKEN',
  },
});

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/**
 * Rejects mutating requests under /api whose Content-Type is not application/json,
 * with multipart/form-data file upload on POST /api/documents as the single exception.
 *
 * Security design:
 * - Prevents HTML form submissions (`application/x-www-form-urlencoded` or `text/plain`)
 *   from reaching JSON endpoints even if CORS/sameSite were misconfigured.
 */
export function enforceJsonContentType(req, res, next) {
  if (!MUTATING_METHODS.has(req.method)) {
    return next();
  }

  // Single exception: multipart file upload on POST /api/documents.
  // Because this middleware is mounted at /api, req.path is '/documents'.
  if (req.method === 'POST' && req.path === '/documents' && req.is('multipart/form-data')) {
    return next();
  }

  const contentType = req.headers['content-type'];
  const normalizedMediaType =
    typeof contentType === 'string' ? contentType.split(';')[0].trim().toLowerCase() : '';
  const hasBody =
    Number(req.headers['content-length'] || 0) > 0 || Boolean(req.headers['transfer-encoding']);

  // Express's req.is() returns null when there is no request body, so for empty-body
  // POST/DELETE calls (e.g. logout or DELETE endpoints with Content-Type: application/json),
  // allow omitted or application/json headers while still rejecting non-JSON media types.
  if (!hasBody) {
    if (!contentType || normalizedMediaType === 'application/json') {
      return next();
    }
    return res.status(415).json({ error: 'Content-Type must be application/json' });
  }

  if (!req.is('application/json')) {
    return res.status(415).json({ error: 'Content-Type must be application/json' });
  }

  return next();
}
