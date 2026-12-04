import { findUserById } from '../services/users.js';

/**
 * Middleware mounted on all requests: if session.userId exists, loads
 * { id, username, role } fresh from PostgreSQL into req.user.
 *
 * Security Rule 2: Never trusts a role stored in the session, a cookie, or client state.
 */
export function createLoadUser(pool) {
  return async function loadUser(req, res, next) {
    req.user = null;

    const userId = req.session?.userId;
    if (!userId) {
      return next();
    }

    const user = await findUserById(pool, userId);
    if (!user) {
      // Account no longer exists in DB; destroy the stale session.
      req.session.destroy(() => {});
      return next();
    }

    req.user = user;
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
