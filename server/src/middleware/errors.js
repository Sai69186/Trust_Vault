import multer from 'multer';
import { ZodError } from 'zod';
import { writeLog } from '../logger.js';
import { ForbiddenError, NotFoundError } from '../services/permissions.js';

/**
 * Returns JSON 404 for unknown /api routes so API misses never return SPA HTML.
 */
export function notFoundApiHandler(req, res) {
  res.status(404).json({ error: 'Not found' });
}

/**
 * Central Express 5 JSON error handler.
 * Never leaks stack traces, SQL errors, or internal state to clients in production.
 */
export function errorHandler(err, req, res, _next) {
  if (err instanceof NotFoundError) {
    return res.status(404).json({ error: 'Not found' });
  }

  if (err instanceof ForbiddenError) {
    return res.status(403).json({ error: 'Forbidden' });
  }

  // Invalid or missing CSRF token from csrf-sync
  if (err && (err.code === 'EBADCSRFTOKEN' || err.statusCode === 403)) {
    return res.status(403).json({ error: err.message || 'Invalid or missing CSRF token' });
  }

  // Multer file size / multipart upload errors
  if (err instanceof multer.MulterError) {
    if (err.code === 'LIMIT_FILE_SIZE') {
      return res.status(413).json({ error: 'File exceeds maximum allowed upload size' });
    }
    return res.status(400).json({ error: err.message });
  }

  // Zod input validation errors
  if (err instanceof ZodError) {
    const firstIssue = err.issues[0];
    return res.status(400).json({
      error: firstIssue ? firstIssue.message : 'Invalid request input',
    });
  }

  // Expected 4xx application errors
  const status = err?.status || err?.statusCode;
  if (status && status >= 400 && status < 500) {
    return res.status(status).json({ error: err.message || 'Request failed' });
  }

  // Log unexpected server errors to stdout without leaking request bodies, headers, or credentials.
  writeLog('error', 'unhandled_server_error', {
    method: req.method,
    path: String(req.originalUrl || req.path || '/').split('?')[0],
    user_id: req.user?.id ?? null,
    message: err?.message || 'Unknown error',
    ...(process.env.NODE_ENV === 'development' && err?.stack ? { stack: err.stack } : {}),
  });

  return res.status(500).json({ error: 'Internal server error' });
}
