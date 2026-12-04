const SENSITIVE_KEY_RE =
  /pass(word|wd)?|secret|token|csrf|cookie|session|sid|authorization|buffer|content|file_bytes|bytes/i;

/**
 * Recursively strips sensitive keys and binary buffers from structured log metadata
 * so passwords, session IDs, CSRF tokens, headers, and file bytes are never logged.
 */
export function sanitizeLogFields(value, seen = new WeakSet()) {
  if (value === null || value === undefined) {
    return value;
  }

  if (Buffer.isBuffer(value) || ArrayBuffer.isView(value)) {
    return '[REDACTED_BINARY]';
  }

  if (typeof value !== 'object') {
    return value;
  }

  if (value instanceof Date) {
    return value.toISOString();
  }

  if (seen.has(value)) {
    return '[CIRCULAR]';
  }
  seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item) => sanitizeLogFields(item, seen));
  }

  const out = {};
  for (const [key, val] of Object.entries(value)) {
    if (SENSITIVE_KEY_RE.test(key)) {
      out[key] = '[REDACTED]';
    } else {
      out[key] = sanitizeLogFields(val, seen);
    }
  }
  return out;
}

/**
 * Writes structured single-line JSON logs to stdout for Render / container log collectors.
 */
export function writeLog(level, event, fields = {}) {
  const entry = {
    ts: new Date().toISOString(),
    level,
    event,
    ...sanitizeLogFields(fields),
  };
  process.stdout.write(`${JSON.stringify(entry)}\n`);
}

/**
 * Express middleware that logs request completion metadata to stdout without ever reading
 * request bodies, headers, cookies, session IDs, CSRF tokens, or file contents.
 */
export function createRequestLogger({ enabled = true } = {}) {
  if (!enabled) {
    return (_req, _res, next) => next();
  }

  return (req, res, next) => {
    const startMs = performance.now();

    res.on('finish', () => {
      const level = res.statusCode >= 500 ? 'error' : res.statusCode >= 400 ? 'warn' : 'info';
      const safePath = String(req.originalUrl || req.path || '/').split('?')[0];

      writeLog(level, 'http_request', {
        method: req.method,
        path: safePath,
        status: res.statusCode,
        duration_ms: Number((performance.now() - startMs).toFixed(1)),
        user_id: req.user?.id ?? null,
        ip: req.ip ?? null,
      });
    });

    next();
  };
}
