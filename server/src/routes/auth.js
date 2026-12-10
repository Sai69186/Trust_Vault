import crypto from 'node:crypto';
import express from 'express';
import { z } from 'zod';
import { withTransaction } from '../db.js';
import { resolveSessionCookieOptions } from '../middleware/cors.js';
import { writeAudit } from '../services/audit.js';
import { signAuthToken } from '../services/token.js';
import {
  countRecentLoginFailures,
  createUser,
  findUserByUsername,
  recordLoginAttempt,
  verifyPassword,
} from '../services/users.js';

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
  role: z.enum(['user', 'admin']).default('user'),
  adminInviteCode: z.string().trim().max(128).optional(),
  autoLogin: z.boolean().optional(),
});

function timingSafeInviteMatch(provided, expected) {
  if (typeof provided !== 'string' || !provided || typeof expected !== 'string' || !expected) {
    return false;
  }
  const providedDigest = crypto.createHash('sha256').update(provided).digest();
  const expectedDigest = crypto.createHash('sha256').update(expected).digest();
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

  // Public registration: defaults to role='user'. Creating an 'admin' requires matching ADMIN_INVITE_CODE.
  // When autoLogin=true (SPA), also initializes the authenticated session & JWT in the same round-trip.
  router.post('/signup', async (req, res) => {
    const input = signupSchema.parse(req.body ?? {});
    const clientIp = req.ip || null;

    if (input.role === 'admin') {
      const expectedCode = config.adminInviteCode;
      if (!expectedCode || !timingSafeInviteMatch(input.adminInviteCode, expectedCode)) {
        await withTransaction(async (client) => {
          await writeAudit(client, {
            req,
            actor: null,
            action: 'access_denied',
            details: {
              attempted: 'admin_signup',
              username_attempted: input.username,
              reason: expectedCode ? 'invalid_invite_code' : 'invite_code_not_configured',
            },
          });
        }, pool);
        return res.status(403).json({
          error: expectedCode
            ? 'Invalid administrator invite code.'
            : 'Administrator registration requires a server invite code.',
        });
      }
    }

    const user = await withTransaction(async (client) => {
      const created = await createUser(client, {
        ...input,
        bcryptRounds: config.bcryptRounds,
      });

      if (input.autoLogin) {
        await Promise.all([
          recordLoginAttempt(client, {
            username: created.username,
            ip: clientIp,
            succeeded: true,
          }),
          writeAudit(client, {
            req,
            actor: { id: created.id, username: created.username },
            action: 'login',
          }),
        ]);
      }

      return created;
    }, pool);

    const safeUser = {
      id: user.id,
      username: user.username,
      role: user.role,
    };

    if (input.autoLogin && req.session) {
      await regenerateSession(req);
      req.session.userId = safeUser.id;
      await saveSession(req);

      const token = signAuthToken(
        { userId: safeUser.id, sessionId: req.sessionID },
        config.sessionSecret
      );

      return res.status(201).json({ user: safeUser, token });
    }

    return res.status(201).json({ user: safeUser });
  });

  // Login with DB-backed rate limiting (5 failures per username or IP in 15 minutes)
  // and session regeneration to prevent session fixation.
  router.post('/login', async (req, res) => {
    const input = loginSchema.parse(req.body ?? {});
    const clientIp = req.ip || null;

    const outcome = await withTransaction(async (client) => {
      const [recentFailures, found] = await Promise.all([
        countRecentLoginFailures(client, {
          username: input.username,
          ip: clientIp,
        }),
        findUserByUsername(client, input.username),
      ]);

      if (recentFailures >= 5) {
        await Promise.all([
          recordLoginAttempt(client, {
            username: input.username,
            ip: clientIp,
            succeeded: false,
          }),
          writeAudit(client, {
            req,
            actor: null,
            action: 'login_failed',
            details: {
              username_attempted: input.username,
              reason: 'rate_limited',
            },
          }),
        ]);
        return {
          status: 429,
          body: { error: 'Too many login attempts. Please try again later.' },
        };
      }

      const valid = await verifyPassword(input.password, found?.password_hash ?? null);

      if (!found || !valid) {
        await Promise.all([
          recordLoginAttempt(client, {
            username: input.username,
            ip: clientIp,
            succeeded: false,
          }),
          writeAudit(client, {
            req,
            actor: found ? { id: found.id, username: found.username } : null,
            action: 'login_failed',
            details: {
              username_attempted: input.username,
            },
          }),
        ]);
        return {
          status: 401,
          body: { error: 'Invalid username or password' },
        };
      }

      await Promise.all([
        recordLoginAttempt(client, {
          username: found.username,
          ip: clientIp,
          succeeded: true,
        }),
        writeAudit(client, {
          req,
          actor: { id: found.id, username: found.username },
          action: 'login',
        }),
      ]);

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

  router.post('/logout', async (req, res) => {
    if (req.user) {
      await withTransaction(async (client) => {
        await writeAudit(client, {
          req,
          actor: req.user,
          action: 'logout',
        });
      }, pool);
    }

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
    if (!req.user) {
      return res.json({ user: null });
    }
    const token =
      req.authSessionId && config.sessionSecret
        ? signAuthToken({ userId: req.user.id, sessionId: req.authSessionId }, config.sessionSecret)
        : null;
    return res.json({ user: req.user, token });
  });

  return router;
}
