// CSRF token and optional session-bound Bearer JWT are cached only in module memory
// (never localStorage or sessionStorage). Primary authentication uses the httpOnly `tv.sid`
// cookie, with the in-memory session-bound JWT sent as a Bearer fallback for cross-origin setups.
const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/+$/, '');

let cachedCsrfToken = null;
let csrfTokenPromise = null;
let cachedAuthToken = null;
let onUnauthorizedHandler = null;

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

export function apiUrl(path) {
  if (!API_BASE_URL) {
    return path;
  }
  return `${API_BASE_URL}${path.startsWith('/') ? path : `/${path}`}`;
}

export function clearCsrfToken() {
  cachedCsrfToken = null;
  csrfTokenPromise = null;
}

export function setAuthToken(token) {
  cachedAuthToken = typeof token === 'string' && token ? token : null;
}

export function clearAuthToken() {
  cachedAuthToken = null;
}

export function setUnauthorizedHandler(handler) {
  onUnauthorizedHandler = handler;
}

async function getCsrfToken(forceRefresh = false) {
  if (cachedCsrfToken && !forceRefresh) {
    return cachedCsrfToken;
  }

  if (csrfTokenPromise && !forceRefresh) {
    return csrfTokenPromise;
  }

  csrfTokenPromise = (async () => {
    const res = await fetch(apiUrl('/api/csrf-token'), {
      method: 'GET',
      credentials: 'include',
    });

    if (!res.ok) {
      throw new ApiError(res.status, 'Failed to fetch CSRF token');
    }

    const data = await res.json();
    cachedCsrfToken = data.csrfToken;
    return cachedCsrfToken;
  })();

  try {
    return await csrfTokenPromise;
  } finally {
    csrfTokenPromise = null;
  }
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
 * - Always sends `credentials: 'include'` so the httpOnly cookie is included same- and cross-origin.
 * - Attaches in-memory `Authorization: Bearer <token>` when present.
 * - For non-GET requests without a Bearer token (or alongside cookie auth), attaches `X-CSRF-Token`
 *   and refreshes once on 403.
 * - Sends and parses JSON; throws ApiError(status, message) on non-2xx responses.
 */
export async function apiFetch(path, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const isGet = method === 'GET';
  const targetUrl = apiUrl(path);

  const send = async (forceRefreshCsrf = false, forceCsrfHeader = false) => {
    const headers = new Headers(options.headers || {});
    let body = options.body;

    if (body !== undefined && body !== null && typeof body === 'object') {
      headers.set('Content-Type', 'application/json');
      body = JSON.stringify(body);
    } else if (!isGet && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }

    if (cachedAuthToken && !headers.has('Authorization')) {
      headers.set('Authorization', `Bearer ${cachedAuthToken}`);
    }

    if (!isGet && (!cachedAuthToken || forceCsrfHeader)) {
      const token = await getCsrfToken(forceRefreshCsrf);
      headers.set('X-CSRF-Token', token);
    }

    return fetch(targetUrl, {
      ...options,
      method,
      headers,
      body,
      credentials: 'include',
    });
  };

  let res = await send(false, false);

  // If a non-GET request fails with 403 (e.g. session rotated on login), refresh the
  // CSRF token once and retry.
  if (!isGet && res.status === 403) {
    clearCsrfToken();
    res = await send(true, true);
  }

  if (!res.ok) {
    if (
      res.status === 401 &&
      path !== '/api/auth/login' &&
      path !== '/api/auth/me' &&
      path !== '/api/auth/session'
    ) {
      clearCsrfToken();
      clearAuthToken();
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
 * `credentials: 'include'`, optional `Authorization: Bearer <token>`, and `X-CSRF-Token`.
 */
export async function apiUpload(path, formData, options = {}) {
  const targetUrl = apiUrl(path);

  const send = async (forceRefreshCsrf = false, forceCsrfHeader = false) => {
    const headers = new Headers(options.headers || {});
    if (cachedAuthToken && !headers.has('Authorization')) {
      headers.set('Authorization', `Bearer ${cachedAuthToken}`);
    }
    if (!cachedAuthToken || forceCsrfHeader) {
      const token = await getCsrfToken(forceRefreshCsrf);
      headers.set('X-CSRF-Token', token);
    }

    return fetch(targetUrl, {
      ...options,
      method: (options.method || 'POST').toUpperCase(),
      headers,
      body: formData,
      credentials: 'include',
    });
  };

  let res = await send(false, false);

  if (res.status === 403) {
    clearCsrfToken();
    res = await send(true, true);
  }

  if (!res.ok) {
    if (
      res.status === 401 &&
      path !== '/api/auth/login' &&
      path !== '/api/auth/me' &&
      path !== '/api/auth/session'
    ) {
      clearCsrfToken();
      clearAuthToken();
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

function extractFilenameFromDisposition(disposition) {
  if (!disposition) return null;
  const utf8Match = disposition.match(/filename\*=UTF-8''([^;]+)/i);
  if (utf8Match?.[1]) {
    try {
      return decodeURIComponent(utf8Match[1].trim());
    } catch {
      return utf8Match[1].trim();
    }
  }
  const plainMatch = disposition.match(/filename="?([^";]+)"?/i);
  return plainMatch?.[1]?.trim() || null;
}

/**
 * Fetches raw document bytes via fetch() so both httpOnly `tv.sid` cookies AND
 * in-memory `Authorization: Bearer <token>` work even in cross-origin deployments.
 */
export async function fetchDocumentBlob(path) {
  const headers = new Headers();
  if (cachedAuthToken) {
    headers.set('Authorization', `Bearer ${cachedAuthToken}`);
  }

  const res = await fetch(apiUrl(path), {
    method: 'GET',
    headers,
    credentials: 'include',
  });

  if (!res.ok) {
    if (res.status === 401) {
      clearCsrfToken();
      clearAuthToken();
      onUnauthorizedHandler?.();
    }
    throw new ApiError(res.status, await parseErrorResponse(res));
  }

  const blob = await res.blob();
  const contentType = res.headers.get('content-type') || blob.type || 'application/octet-stream';
  const filename = extractFilenameFromDisposition(res.headers.get('content-disposition'));
  return { blob, contentType, filename };
}

export async function triggerDocumentDownload(docId, fallbackTitle = 'document') {
  const { blob, filename } = await fetchDocumentBlob(
    `/api/documents/${encodeURIComponent(docId)}/download`
  );
  const blobUrl = URL.createObjectURL(blob);
  try {
    const link = document.createElement('a');
    link.href = blobUrl;
    link.download = filename || fallbackTitle;
    document.body.appendChild(link);
    link.click();
    link.remove();
  } finally {
    setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
  }
}
