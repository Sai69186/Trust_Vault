import { findUserById } from '../services/users.js';
import { verifyAuthToken } from '../services/token.js';

function extractBearerToken(req) {
  const authHeader = req.headers?.authorization;
  if (typeof authHeader !== 'string') {
    return null;
  }
  const match = authHeader.match(/^Bearer\s+(\S+)$/i);
  return match ? match[1] : null;
}

function isSessionExpired(sess) {
  const expires = sess?.cookie?.expires;
  if (!expires) {
    return false;
  }
  const expiresAt = new Date(expires).getTime();
  return Number.isFinite(expiresAt) && expiresAt <= Date.now();
}

/**
 * Middleware mounted on all requests: populates `req.user` fresh from PostgreSQL
 * from either the `tv.sid` session cookie OR a session-bound `Authorization: Bearer <jwt>` token.
 *
 * Security Rule 2: Never trusts a role stored in the session, a cookie, JWT, or client state.
 */
export function createLoadUser(pool, config = null) {
  return async function loadUser(req, res, next) {
    req.user = null;
    req.authMethod = null;
    req.authSessionId = null;

    const bearerToken = extractBearerToken(req);
    if (bearerToken && config?.sessionSecret) {
      const decoded = verifyAuthToken(bearerToken, config.sessionSecret);
      if (decoded) {
        const authResult = await pool.query(
          `SELECT s.sess, u.id, u.username, u.role
           FROM session s
           JOIN users u ON u.id = $2
           WHERE s.sid = $1`,
          [decoded.sid, decoded.sub]
        );
        const row = authResult.rows[0];
        const parsedSess = typeof row?.sess === 'string' ? JSON.parse(row.sess) : row?.sess;

        if (
          row &&
          parsedSess &&
          parsedSess.userId === decoded.sub &&
          !isSessionExpired(parsedSess)
        ) {
          req.user = { id: row.id, username: row.username, role: row.role };
          req.authMethod = 'bearer';
          req.authSessionId = decoded.sid;
          return next();
        }
      }
      // If an invalid/revoked Bearer token was explicitly sent, do not silently fall back to cookies.
      return next();
    }

    const sessionUserId = req.session?.userId;
    if (sessionUserId) {
      const user = await findUserById(pool, sessionUserId);
      if (!user) {
        // Account no longer exists in DB; destroy the stale session.
        req.session.destroy(() => {});
        return next();
      }
      req.user = user;
      req.authMethod = 'cookie';
      req.authSessionId = req.sessionID ?? null;
    }

    return next();
  };
}

/**
 * Rejects unauthenticated requests with 401 JSON when req.user is missing.
 */
export function requireAuth(req, res, next) {
  if (!req.user) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  return next();
}

/**
 * Restricts an endpoint to authenticated administrators (freshly loaded from DB).
 */
export function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Forbidden' });
  }
  return next();
}
