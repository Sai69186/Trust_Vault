import multer from 'multer';
import { ZodError } from 'zod';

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

  // Log unexpected server errors internally; never return stack traces in production.
  if (process.env.NODE_ENV !== 'production') {
    console.error('Unhandled server error:', err);
  } else {
    console.error('Unhandled server error:', err?.message || 'Unknown error');
  }

  return res.status(500).json({ error: 'Internal server error' });
}
