import crypto from 'node:crypto';
import express from 'express';
import { z } from 'zod';
import { withTransaction } from '../db.js';
import { resolveSessionCookieOptions } from '../middleware/cors.js';
import { writeAudit } from '../services/audit.js';
import { signAuthToken } from '../services/token.js';
import {
  countRecentLoginFailures,
  createAdminSignupUser,
  createUser,
  findUserByUsername,
  recordLoginAttempt,
  verifyPassword,
} from '../services/users.js';

// Note: Intentionally NOT .strict() — extra fields like `role` sent by a client
// are stripped by Zod and ignored; createUser never inserts a `role` column.
const signupSchema = z.object({
  username: z
    .string()
    .trim()
    .min(3, 'Username must be between 3 and 30 characters')
    .max(30, 'Username must be between 3 and 30 characters')
    .regex(/^[a-zA-Z0-9_]+$/, 'Username may only contain letters, numbers, and underscores'),
  email: z.string().trim().email('Valid email is required').max(255),
  // Cap password at 72 characters because bcrypt silently ignores bytes beyond 72.
  password: z
    .string()
    .min(10, 'Password must be at least 10 characters')
    .max(72, 'Password must be at most 72 characters'),
  accountType: z.enum(['user', 'admin']).optional(),
  adminInviteCode: z.string().max(128).optional(),
});

function verifyAdminInviteCode(provided, configured) {
  if (typeof configured !== 'string' || !configured || typeof provided !== 'string' || !provided) {
    return false;
  }
  const providedDigest = crypto.createHash('sha256').update(provided.trim()).digest();
  const expectedDigest = crypto.createHash('sha256').update(configured.trim()).digest();
  return crypto.timingSafeEqual(providedDigest, expectedDigest);
}

const loginSchema = z.object({
  username: z.string().trim().min(1, 'Username is required').max(30),
  password: z.string().min(1, 'Password is required').max(72),
});

function regenerateSession(req) {
  return new Promise((resolve, reject) => {
    req.session.regenerate((err) => (err ? reject(err) : resolve()));
  });
}

function saveSession(req) {
  return new Promise((resolve, reject) => {
    req.session.save((err) => (err ? reject(err) : resolve()));
  });
}

function destroySession(req) {
  if (!req.session) {
    return Promise.resolve();
  }
  return new Promise((resolve, reject) => {
    req.session.destroy((err) => (err ? reject(err) : resolve()));
  });
}

export function createAuthRouter({ pool, config, requireAuth }) {
  const router = express.Router();

  // Public registration: creates role='user' by default; creating role='admin' via
  // accountType='admin' strictly requires a matching server-configured ADMIN_INVITE_CODE.
  router.post('/signup', async (req, res) => {
    const input = signupSchema.parse(req.body ?? {});
    const wantsAdmin = input.accountType === 'admin';

    if (wantsAdmin && !verifyAdminInviteCode(input.adminInviteCode, config.adminInviteCode)) {
      return res.status(403).json({
        error: config.adminInviteCode
          ? 'Invalid admin invite code'
          : 'Admin signup is disabled; set ADMIN_INVITE_CODE on the server',
      });
    }

    const user = await withTransaction(async (client) => {
      if (wantsAdmin) {
        return createAdminSignupUser(client, {
          username: input.username,
          email: input.email,
          password: input.password,
          bcryptRounds: config.bcryptRounds,
        });
      }
      return createUser(client, {
        username: input.username,
        email: input.email,
        password: input.password,
        bcryptRounds: config.bcryptRounds,
      });
    }, pool);

    return res.status(201).json({
      user: {
        id: user.id,
        username: user.username,
        role: user.role,
      },
    });
  });

  // Login with DB-backed rate limiting (5 failures per username or IP in 15 minutes)
  // and session regeneration to prevent session fixation.
  router.post('/login', async (req, res) => {
    const input = loginSchema.parse(req.body ?? {});
    const clientIp = req.ip || null;

    const outcome = await withTransaction(async (client) => {
      const recentFailures = await countRecentLoginFailures(client, {
        username: input.username,
        ip: clientIp,
      });

      if (recentFailures >= 5) {
        await recordLoginAttempt(client, {
          username: input.username,
          ip: clientIp,
          succeeded: false,
        });
        await writeAudit(client, {
          req,
          actor: null,
          action: 'login_failed',
          details: {
            username_attempted: input.username,
            reason: 'rate_limited',
          },
        });
        return {
          status: 429,
          body: { error: 'Too many login attempts. Please try again later.' },
        };
      }

      const found = await findUserByUsername(client, input.username);
      const valid = await verifyPassword(input.password, found?.password_hash ?? null);

      if (!found || !valid) {
        await recordLoginAttempt(client, {
          username: input.username,
          ip: clientIp,
          succeeded: false,
        });
        await writeAudit(client, {
          req,
          actor: found ? { id: found.id, username: found.username } : null,
          action: 'login_failed',
          details: {
            username_attempted: input.username,
          },
        });
        return {
          status: 401,
          body: { error: 'Invalid username or password' },
        };
      }

      await recordLoginAttempt(client, {
        username: found.username,
        ip: clientIp,
        succeeded: true,
      });
      await writeAudit(client, {
        req,
        actor: { id: found.id, username: found.username },
        action: 'login',
      });

      return {
        status: 200,
        user: {
          id: found.id,
          username: found.username,
          role: found.role,
        },
      };
    }, pool);

    if (outcome.status !== 200) {
      return res.status(outcome.status).json(outcome.body);
    }

    // Regenerate session ID on login to prevent session fixation attacks,
    // and store ONLY userId (never role or permissions) in the session.
    await regenerateSession(req);
    req.session.userId = outcome.user.id;
    await saveSession(req);

    const token = signAuthToken(
      { userId: outcome.user.id, sessionId: req.sessionID },
      config.sessionSecret
    );

    return res.json({ user: outcome.user, token });
  });

  router.post('/logout', requireAuth, async (req, res) => {
    await withTransaction(async (client) => {
      await writeAudit(client, {
        req,
        actor: req.user,
        action: 'logout',
      });
    }, pool);

    const targetSessionId = req.authSessionId;
    await destroySession(req);
    if (targetSessionId && targetSessionId !== req.sessionID) {
      await pool.query('DELETE FROM session WHERE sid = $1', [targetSessionId]);
    }
    res.clearCookie('tv.sid', resolveSessionCookieOptions(req, config));
    return res.json({ ok: true });
  });

  router.get('/me', requireAuth, (req, res) => {
    return res.json({ user: req.user });
  });

  // Public session probe used by the SPA on initial load so logged-out page views
  // do not trigger browser 401 console errors while /api/auth/me remains strictly 401.
  router.get('/session', (req, res) => {
    return res.json({ user: req.user ?? null });
  });

  return router;
}
