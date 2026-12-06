import crypto from 'node:crypto';

const DEFAULT_TOKEN_TTL_SECONDS = 60 * 60 * 8; // 8 hours, matching session maxAge

function base64UrlEncode(input) {
  return Buffer.from(input).toString('base64url');
}

function base64UrlDecodeJson(segment) {
  try {
    const raw = Buffer.from(segment, 'base64url').toString('utf8');
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

/**
 * Signs a compact HS256 JWT bound to an active PostgreSQL session ID (`sid`) and user ID (`sub`).
 * Never embeds role or permission claims; authorization always reads fresh from PostgreSQL.
 */
export function signAuthToken(
  { userId, sessionId },
  secret,
  ttlSeconds = DEFAULT_TOKEN_TTL_SECONDS
) {
  if (!userId || !sessionId || !secret) {
    throw new Error('userId, sessionId, and secret are required to sign an auth token');
  }

  const now = Math.floor(Date.now() / 1000);
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = base64UrlEncode(
    JSON.stringify({
      sub: String(userId),
      sid: String(sessionId),
      iat: now,
      exp: now + ttlSeconds,
    })
  );

  const signingInput = `${header}.${payload}`;
  const signature = crypto.createHmac('sha256', secret).update(signingInput).digest('base64url');

  return `${signingInput}.${signature}`;
}

/**
 * Verifies an HS256 JWT signature and expiration using constant-time comparison.
 * Returns `{ sub, sid }` when valid, or `null` if malformed, tampered, or expired.
 */
export function verifyAuthToken(token, secret) {
  if (typeof token !== 'string' || typeof secret !== 'string' || !secret) {
    return null;
  }

  const parts = token.split('.');
  if (parts.length !== 3) {
    return null;
  }

  const [headerSeg, payloadSeg, sigSeg] = parts;
  if (!headerSeg || !payloadSeg || !sigSeg) {
    return null;
  }

  const signingInput = `${headerSeg}.${payloadSeg}`;
  const expectedSig = crypto.createHmac('sha256', secret).update(signingInput).digest();

  let actualSig;
  try {
    actualSig = Buffer.from(sigSeg, 'base64url');
  } catch {
    return null;
  }

  if (actualSig.length !== expectedSig.length || !crypto.timingSafeEqual(actualSig, expectedSig)) {
    return null;
  }

  const header = base64UrlDecodeJson(headerSeg);
  const payload = base64UrlDecodeJson(payloadSeg);
  if (!header || header.alg !== 'HS256' || !payload) {
    return null;
  }

  const now = Math.floor(Date.now() / 1000);
  if (
    typeof payload.sub !== 'string' ||
    !payload.sub ||
    typeof payload.sid !== 'string' ||
    !payload.sid ||
    typeof payload.exp !== 'number' ||
    payload.exp <= now
  ) {
    return null;
  }

  return {
    sub: payload.sub,
    sid: payload.sid,
  };
}
