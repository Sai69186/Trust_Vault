import express from 'express';
import { z } from 'zod';
import { withTransaction } from '../db.js';
import { writeLog } from '../logger.js';
import { resolveSessionCookieOptions } from '../middleware/cors.js';
import { writeAudit } from '../services/audit.js';
import { sendPasswordResetEmail } from '../services/mailer.js';
import { signAuthToken } from '../services/token.js';
import {
  buildOtpAuthUri,
  decryptTotpSecret,
  encryptTotpSecret,
  generateTotpSecret,
  verifyTotpCode,
} from '../services/totp.js';
import {
  consumePasswordResetToken,
  countRecentLoginFailures,
  createPasswordResetToken,
  createUser,
  disableUserTotp,
  enableUserTotp,
  findUserByEmail,
  findUserByUsername,
  getUserMfaById,
  recordLoginAttempt,
  setUserTotpPendingSecret,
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
});

const loginSchema = z.object({
  username: z.string().trim().min(1, 'Username is required').max(30),
  password: z.string().min(1, 'Password is required').max(72),
  totpCode: z.string().trim().optional(),
});

const totpVerifySchema = z.object({
  code: z
    .string()
    .trim()
    .regex(/^\d{6}$/, 'Enter the 6-digit authenticator code'),
});

const totpDisableSchema = z.object({
  password: z.string().min(1, 'Current password is required').max(72),
  code: z
    .string()
    .trim()
    .regex(/^\d{6}$/, 'Enter the 6-digit authenticator code'),
});

const forgotPasswordSchema = z.object({
  email: z.string().trim().email('Valid email is required').max(255),
});

const resetPasswordSchema = z.object({
  token: z.string().trim().min(20, 'Invalid or missing reset token').max(200),
  newPassword: z
    .string()
    .min(10, 'Password must be at least 10 characters')
    .max(72, 'Password must be at most 72 characters'),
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

  // Public registration: always creates role='user' via DB default.
  router.post('/signup', async (req, res) => {
    const input = signupSchema.parse(req.body ?? {});

    const user = await withTransaction(async (client) => {
      return createUser(client, {
        ...input,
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

      if (found.totp_enabled) {
        if (!input.totpCode) {
          return {
            status: 200,
            mfaRequired: true,
          };
        }
        const plainSecret = decryptTotpSecret(found.totp_secret, config.sessionSecret);
        if (!plainSecret || !verifyTotpCode(plainSecret, input.totpCode)) {
          await recordLoginAttempt(client, {
            username: found.username,
            ip: clientIp,
            succeeded: false,
          });
          await writeAudit(client, {
            req,
            actor: { id: found.id, username: found.username },
            action: 'login_failed',
            details: {
              username_attempted: input.username,
              reason: 'invalid_totp',
            },
          });
          return {
            status: 401,
            body: { error: 'Invalid username, password, or authenticator code' },
          };
        }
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

    if (outcome.mfaRequired) {
      return res.json({ mfaRequired: true });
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

  // 2FA / TOTP Authenticator management for signed-in accounts.
  router.get('/mfa/status', requireAuth, async (req, res) => {
    const mfa = await getUserMfaById(pool, req.user.id);
    return res.json({ enabled: Boolean(mfa?.totp_enabled) });
  });

  router.post('/mfa/setup', requireAuth, async (req, res) => {
    const secret = generateTotpSecret();
    const encryptedSecret = encryptTotpSecret(secret, config.sessionSecret);
    await withTransaction(async (client) => {
      await setUserTotpPendingSecret(client, { userId: req.user.id, encryptedSecret });
    }, pool);

    return res.json({
      secret,
      otpauthUri: buildOtpAuthUri({ secret, username: req.user.username }),
    });
  });

  router.post('/mfa/verify', requireAuth, async (req, res) => {
    const { code } = totpVerifySchema.parse(req.body ?? {});
    const outcome = await withTransaction(async (client) => {
      const mfa = await getUserMfaById(client, req.user.id);
      if (!mfa?.totp_secret) {
        return { ok: false, error: 'Start 2FA setup first before verifying a code' };
      }
      const plainSecret = decryptTotpSecret(mfa.totp_secret, config.sessionSecret);
      if (!plainSecret || !verifyTotpCode(plainSecret, code)) {
        return { ok: false, error: 'Invalid 6-digit authenticator code' };
      }
      await enableUserTotp(client, req.user.id);
      return { ok: true };
    }, pool);

    if (!outcome.ok) {
      return res.status(400).json({ error: outcome.error });
    }
    return res.json({ enabled: true });
  });

  router.post('/mfa/disable', requireAuth, async (req, res) => {
    const { password, code } = totpDisableSchema.parse(req.body ?? {});
    const outcome = await withTransaction(async (client) => {
      const mfa = await getUserMfaById(client, req.user.id);
      const validPassword = await verifyPassword(password, mfa?.password_hash ?? null);
      if (!validPassword) {
        return { status: 401, error: 'Current password is incorrect' };
      }
      if (mfa?.totp_enabled) {
        const plainSecret = decryptTotpSecret(mfa.totp_secret, config.sessionSecret);
        if (!plainSecret || !verifyTotpCode(plainSecret, code)) {
          return { status: 400, error: 'Invalid 6-digit authenticator code' };
        }
      }
      await disableUserTotp(client, req.user.id);
      return { status: 200 };
    }, pool);

    if (outcome.status !== 200) {
      return res.status(outcome.status).json({ error: outcome.error });
    }
    return res.json({ enabled: false });
  });

  // Single-use password reset flow; never leaks email existence or reset tokens in HTTP responses.
  router.post('/forgot-password', async (req, res) => {
    const { email } = forgotPasswordSchema.parse(req.body ?? {});

    const dispatch = await withTransaction(async (client) => {
      const user = await findUserByEmail(client, email);
      if (!user) {
        return null;
      }
      const token = await createPasswordResetToken(client, user.id);
      return { user, token };
    }, pool);

    if (dispatch) {
      const resetUrl = `${config.appBaseUrl}/reset-password?token=${encodeURIComponent(dispatch.token)}`;
      try {
        const mailResult = await sendPasswordResetEmail(config.smtp, {
          to: dispatch.user.email,
          username: dispatch.user.username,
          resetUrl,
        });
        if (!mailResult.sent) {
          writeLog('info', 'password_reset_requested_no_smtp', { user_id: dispatch.user.id });
        }
      } catch (err) {
        writeLog('error', 'password_reset_email_failed', {
          user_id: dispatch.user.id,
          message: err.message,
        });
      }
    }

    return res.json({
      ok: true,
      message: 'If an account with that email exists, password reset instructions have been sent.',
    });
  });

  router.post('/reset-password', async (req, res) => {
    const { token, newPassword } = resetPasswordSchema.parse(req.body ?? {});

    const updatedUser = await withTransaction(async (client) => {
      return consumePasswordResetToken(client, {
        rawToken: token,
        newPassword,
        bcryptRounds: config.bcryptRounds,
      });
    }, pool);

    if (!updatedUser) {
      return res.status(400).json({ error: 'Invalid or expired password reset link' });
    }

    return res.json({ ok: true, message: 'Password updated. Please sign in.' });
  });

  return router;
}
