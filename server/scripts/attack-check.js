/**
 * ============================================================================
 * WARNING: ONLY RUN THIS SCRIPT AGAINST YOUR OWN DEPLOYMENT OR LOCAL INSTANCE!
 * Never run automated attack/probing scripts against systems you do not own
 * or have explicit permission to test.
 * ============================================================================
 *
 * Self-check verification script using Node 22 built-in fetch (zero extra deps).
 * Reads BASE_URL and two pre-created test user accounts from environment variables:
 *   BASE_URL, OWNER_USERNAME, OWNER_PASSWORD, ATTACKER_USERNAME, ATTACKER_PASSWORD
 */

import crypto from 'node:crypto';

function requireEnv(name) {
  const value = process.env[name]?.trim();
  if (!value) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return value;
}

function createSessionClient(baseUrl) {
  const cookies = new Map();
  let csrfToken = null;

  function storeSetCookies(headers) {
    const setCookies = typeof headers.getSetCookie === 'function' ? headers.getSetCookie() : [];
    for (const raw of setCookies) {
      const pair = raw.split(';')[0];
      const eqIdx = pair.indexOf('=');
      if (eqIdx > 0) {
        const name = pair.slice(0, eqIdx).trim();
        const val = pair.slice(eqIdx + 1).trim();
        if (!val) {
          cookies.delete(name);
        } else {
          cookies.set(name, val);
        }
      }
    }
  }

  function cookieHeaderValue() {
    return Array.from(cookies.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
  }

  async function rawFetch(method, urlPath, { headers = {}, body } = {}) {
    const reqHeaders = new Headers(headers);
    const cookieStr = cookieHeaderValue();
    if (cookieStr) {
      reqHeaders.set('Cookie', cookieStr);
    }

    const res = await fetch(`${baseUrl}${urlPath}`, {
      method,
      headers: reqHeaders,
      body,
      redirect: 'manual',
    });

    storeSetCookies(res.headers);
    return res;
  }

  async function ensureCsrfToken(forceRefresh = false) {
    if (csrfToken && !forceRefresh) {
      return csrfToken;
    }
    const res = await rawFetch('GET', '/api/csrf-token');
    if (!res.ok) {
      throw new Error(`Failed to fetch CSRF token: HTTP ${res.status}`);
    }
    const data = await res.json();
    csrfToken = data.csrfToken;
    return csrfToken;
  }

  async function request(method, urlPath, { json, formData } = {}) {
    const upper = method.toUpperCase();
    const isMutating = upper !== 'GET' && upper !== 'HEAD' && upper !== 'OPTIONS';

    const sendOnce = async (forceRefreshCsrf) => {
      const headers = {};
      let body;

      if (formData) {
        body = formData;
      } else if (json !== undefined) {
        headers['Content-Type'] = 'application/json';
        body = JSON.stringify(json);
      } else if (isMutating) {
        headers['Content-Type'] = 'application/json';
      }

      if (isMutating) {
        headers['X-CSRF-Token'] = await ensureCsrfToken(forceRefreshCsrf);
      }

      return rawFetch(upper, urlPath, { headers, body });
    };

    let res = await sendOnce(false);
    if (isMutating && res.status === 403) {
      csrfToken = null;
      res = await sendOnce(true);
    }
    return res;
  }

  async function login(username, password) {
    const res = await request('POST', '/api/auth/login', {
      json: { username, password },
    });
    if (!res.ok) {
      const errText = await res.text().catch(() => '');
      throw new Error(`Login failed for ${username}: HTTP ${res.status} ${errText}`);
    }
    // Login rotates the server-side session; clear any pre-login CSRF token.
    csrfToken = null;
    return res.json();
  }

  return { request, login };
}

async function main() {
  const baseUrl = requireEnv('BASE_URL').replace(/\/+$/, '');
  const ownerUsername = requireEnv('OWNER_USERNAME');
  const ownerPassword = requireEnv('OWNER_PASSWORD');
  const attackerUsername = requireEnv('ATTACKER_USERNAME');
  const attackerPassword = requireEnv('ATTACKER_PASSWORD');

  const owner = createSessionClient(baseUrl);
  const attacker = createSessionClient(baseUrl);
  const results = [];

  function record(step, passed, status, expected) {
    results.push({
      step,
      result: passed ? 'PASS' : 'FAIL',
      status,
      expected,
    });
  }

  // 1. Login as owner and upload a small text file
  await owner.login(ownerUsername, ownerPassword);

  const form = new FormData();
  form.append('title', 'Attack Check Probe File');
  form.append(
    'file',
    new Blob(['TrustVault attack-check probe content'], { type: 'text/plain' }),
    'attack-check.txt'
  );

  const uploadRes = await owner.request('POST', '/api/documents', { formData: form });
  if (uploadRes.status !== 201) {
    throw new Error(`Owner upload failed: HTTP ${uploadRes.status}`);
  }
  const uploaded = await uploadRes.json();
  const docId = uploaded.document.id;
  record('1. Owner login + upload', true, uploadRes.status, '201');

  // 2. Login as attacker and probe every unauthorized endpoint on docId
  await attacker.login(attackerUsername, attackerPassword);
  const fakeShareId = crypto.randomUUID();

  const unauthorizedChecks = [
    ['2a. Attacker GET details', 'GET', `/api/documents/${docId}`],
    ['2b. Attacker GET view', 'GET', `/api/documents/${docId}/view`],
    ['2c. Attacker GET download', 'GET', `/api/documents/${docId}/download`],
    ['2d. Attacker GET audit', 'GET', `/api/documents/${docId}/audit`],
    [
      '2e. Attacker POST share',
      'POST',
      `/api/documents/${docId}/shares`,
      { json: { usernameOrEmail: attackerUsername, permission: 'download' } },
    ],
    ['2f. Attacker DELETE share', 'DELETE', `/api/documents/${docId}/shares/${fakeShareId}`],
    ['2g. Attacker DELETE doc', 'DELETE', `/api/documents/${docId}`],
  ];

  for (const [label, method, urlPath, opts] of unauthorizedChecks) {
    const res = await attacker.request(method, urlPath, opts);
    record(label, res.status === 404 || res.status === 403, res.status, '404 (refused)');
  }

  // 3. Owner shares view-only with attacker -> view succeeds (200), download refused (403)
  const shareRes = await owner.request('POST', `/api/documents/${docId}/shares`, {
    json: { usernameOrEmail: attackerUsername, permission: 'view' },
  });
  if (shareRes.status !== 201 && shareRes.status !== 200) {
    throw new Error(`Owner share failed: HTTP ${shareRes.status}`);
  }
  const shareBody = await shareRes.json();
  const shareId = shareBody.id;
  record('3a. Owner shares view', true, shareRes.status, '200/201');

  const viewAllowed = await attacker.request('GET', `/api/documents/${docId}/view`);
  record('3b. Attacker view allowed', viewAllowed.status === 200, viewAllowed.status, '200');

  const dlDenied = await attacker.request('GET', `/api/documents/${docId}/download`);
  record('3c. Attacker download denied', dlDenied.status === 403, dlDenied.status, '403');

  // 4. Owner revokes share -> attacker retries old URLs -> all refused (404)
  const revokeRes = await owner.request('DELETE', `/api/documents/${docId}/shares/${shareId}`);
  record('4a. Owner revokes share', revokeRes.status === 200, revokeRes.status, '200');

  for (const [label, urlPath] of [
    ['4b. Revoked GET details', `/api/documents/${docId}`],
    ['4c. Revoked GET view', `/api/documents/${docId}/view`],
    ['4d. Revoked GET download', `/api/documents/${docId}/download`],
  ]) {
    const res = await attacker.request('GET', urlPath);
    record(label, res.status === 404 || res.status === 403, res.status, '404 (refused)');
  }

  // Cleanup temporary test document
  const cleanupRes = await owner.request('DELETE', `/api/documents/${docId}`);
  record('5. Owner cleanup delete', cleanupRes.status === 200, cleanupRes.status, '200');

  console.table(results);

  const failed = results.filter((r) => r.result === 'FAIL');
  if (failed.length > 0) {
    console.error(`\nFAILED: ${failed.length} security check(s) failed.`);
    process.exitCode = 1;
  } else {
    console.log(`\nALL ${results.length} CHECKS PASSED.`);
  }
}

main().catch((err) => {
  console.error('attack-check error:', err.message);
  process.exit(1);
});
