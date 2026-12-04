// CSRF token is cached only in module memory (never localStorage or sessionStorage).
// Authentication itself uses only the server-set httpOnly session cookie (`tv.sid`).
let cachedCsrfToken = null;
let onUnauthorizedHandler = null;

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

export function clearCsrfToken() {
  cachedCsrfToken = null;
}

export function setUnauthorizedHandler(handler) {
  onUnauthorizedHandler = handler;
}

async function getCsrfToken(forceRefresh = false) {
  if (cachedCsrfToken && !forceRefresh) {
    return cachedCsrfToken;
  }

  const res = await fetch('/api/csrf-token', {
    method: 'GET',
    credentials: 'same-origin',
  });

  if (!res.ok) {
    throw new ApiError(res.status, 'Failed to fetch CSRF token');
  }

  const data = await res.json();
  cachedCsrfToken = data.csrfToken;
  return cachedCsrfToken;
}

async function parseErrorResponse(res) {
  const contentType = res.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    const data = await res.json().catch(() => null);
    if (data?.error) {
      return data.error;
    }
  }
  return `Request failed (${res.status})`;
}

/**
 * Single JSON fetch wrapper for API calls.
 * - Always sends `credentials: 'same-origin'` so the httpOnly cookie is included.
 * - For non-GET requests, fetches/attaches `X-CSRF-Token` and refreshes once on 403.
 * - Sends and parses JSON; throws ApiError(status, message) on non-2xx responses.
 */
export async function apiFetch(path, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const isGet = method === 'GET';

  const send = async (forceRefreshCsrf = false) => {
    const headers = new Headers(options.headers || {});
    let body = options.body;

    if (body !== undefined && body !== null && typeof body === 'object') {
      headers.set('Content-Type', 'application/json');
      body = JSON.stringify(body);
    } else if (!isGet && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }

    if (!isGet) {
      const token = await getCsrfToken(forceRefreshCsrf);
      headers.set('X-CSRF-Token', token);
    }

    return fetch(path, {
      ...options,
      method,
      headers,
      body,
      credentials: 'same-origin',
    });
  };

  let res = await send(false);

  // If a non-GET request fails with 403 (e.g. session rotated on login), refresh the
  // CSRF token once and retry.
  if (!isGet && res.status === 403) {
    cachedCsrfToken = null;
    res = await send(true);
  }

  if (!res.ok) {
    if (
      res.status === 401 &&
      path !== '/api/auth/login' &&
      path !== '/api/auth/me' &&
      path !== '/api/auth/session'
    ) {
      cachedCsrfToken = null;
      onUnauthorizedHandler?.();
    }
    throw new ApiError(res.status, await parseErrorResponse(res));
  }

  const contentType = res.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    return res.json();
  }
  return null;
}

/**
 * Separate helper for multipart/form-data file uploads.
 * Does NOT manually set Content-Type (browser sets boundary), while still sending
 * `credentials: 'same-origin'` and `X-CSRF-Token` (with 403 refresh).
 */
export async function apiUpload(path, formData, options = {}) {
  const send = async (forceRefreshCsrf = false) => {
    const headers = new Headers(options.headers || {});
    const token = await getCsrfToken(forceRefreshCsrf);
    headers.set('X-CSRF-Token', token);

    return fetch(path, {
      ...options,
      method: (options.method || 'POST').toUpperCase(),
      headers,
      body: formData,
      credentials: 'same-origin',
    });
  };

  let res = await send(false);

  if (res.status === 403) {
    cachedCsrfToken = null;
    res = await send(true);
  }

  if (!res.ok) {
    if (
      res.status === 401 &&
      path !== '/api/auth/login' &&
      path !== '/api/auth/me' &&
      path !== '/api/auth/session'
    ) {
      cachedCsrfToken = null;
      onUnauthorizedHandler?.();
    }
    throw new ApiError(res.status, await parseErrorResponse(res));
  }

  const contentType = res.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    return res.json();
  }
  return null;
}
