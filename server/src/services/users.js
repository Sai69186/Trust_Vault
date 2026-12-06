import crypto from 'node:crypto';
import bcrypt from 'bcrypt';

// Fixed bcrypt cost factor of 12 for all password hashes.
export const BCRYPT_COST = 12;

// Precomputed dummy bcrypt hash (cost 12) used when a username does not exist,
// keeping login response timing consistent to mitigate user enumeration.
const DUMMY_PASSWORD_HASH = '$2b$12$C6UzMDM.H6dfI/f/IKcEeO9z0q5Y1f7v2nT6H3J4K5L6M7N8O9P0a';

export function normalizeEmail(email) {
  return String(email).trim().toLowerCase();
}

export async function findUserById(client, userId) {
  const result = await client.query('SELECT id, username, role FROM users WHERE id = $1', [userId]);
  return result.rows[0] ?? null;
}

export async function findUserByUsername(client, username) {
  const result = await client.query(
    `SELECT id, username, email, role, password_hash, totp_enabled, totp_secret
     FROM users
     WHERE username = $1`,
    [String(username).trim()]
  );
  return result.rows[0] ?? null;
}

export async function findUserByEmail(client, email) {
  const result = await client.query(
    `SELECT id, username, email, role
     FROM users
     WHERE LOWER(email) = LOWER($1)
     LIMIT 1`,
    [String(email).trim()]
  );
  return result.rows[0] ?? null;
}

export async function findUserByEmailOrUsername(client, target) {
  const value = String(target).trim();
  const result = await client.query(
    `SELECT id, username, email, role
     FROM users
     WHERE username = $1 OR LOWER(email) = LOWER($1)
     LIMIT 1`,
    [value]
  );
  return result.rows[0] ?? null;
}

export async function getUserMfaById(client, userId) {
  const result = await client.query(
    'SELECT id, username, password_hash, totp_enabled, totp_secret FROM users WHERE id = $1',
    [userId]
  );
  return result.rows[0] ?? null;
}

export async function setUserTotpPendingSecret(client, { userId, encryptedSecret }) {
  await client.query('UPDATE users SET totp_secret = $1, totp_enabled = FALSE WHERE id = $2', [
    encryptedSecret,
    userId,
  ]);
}

export async function enableUserTotp(client, userId) {
  await client.query('UPDATE users SET totp_enabled = TRUE WHERE id = $1', [userId]);
}

export async function disableUserTotp(client, userId) {
  await client.query('UPDATE users SET totp_secret = NULL, totp_enabled = FALSE WHERE id = $1', [
    userId,
  ]);
}

export function hashResetToken(rawToken) {
  return crypto.createHash('sha256').update(String(rawToken)).digest('hex');
}

export async function createPasswordResetToken(client, userId, ttlMinutes = 15) {
  const rawToken = crypto.randomBytes(32).toString('base64url');
  const tokenHash = hashResetToken(rawToken);
  const expiresAt = new Date(Date.now() + ttlMinutes * 60 * 1000);

  // Invalidate any prior unused reset tokens for this user before issuing a new one.
  await client.query(
    'UPDATE password_reset_tokens SET used_at = NOW() WHERE user_id = $1 AND used_at IS NULL',
    [userId]
  );

  await client.query(
    `INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
     VALUES ($1, $2, $3)`,
    [userId, tokenHash, expiresAt]
  );

  return rawToken;
}

export async function consumePasswordResetToken(
  client,
  { rawToken, newPassword, bcryptRounds = BCRYPT_COST }
) {
  const tokenHash = hashResetToken(rawToken);
  const claimed = await client.query(
    `UPDATE password_reset_tokens
     SET used_at = NOW()
     WHERE token_hash = $1 AND used_at IS NULL AND expires_at > NOW()
     RETURNING user_id`,
    [tokenHash]
  );

  const row = claimed.rows[0];
  if (!row) {
    return null;
  }

  const passwordHash = await bcrypt.hash(newPassword, bcryptRounds);
  const userResult = await client.query(
    `UPDATE users
     SET password_hash = $1
     WHERE id = $2
     RETURNING id, username`,
    [passwordHash, row.user_id]
  );

  // Revoke active sessions for the user after password reset.
  await client.query(`DELETE FROM session WHERE sess::jsonb->>'userId' = $1`, [row.user_id]);

  return userResult.rows[0] ?? null;
}

/**
 * Creates a standard user via public signup.
 * Security Rule 8: The INSERT never includes `role` (PostgreSQL DEFAULT 'user' applies),
 * so signup can never create an admin even if `role` is supplied in the request body.
 */
export async function createUser(
  client,
  { username, email, password, bcryptRounds = BCRYPT_COST }
) {
  const normalizedEmail = normalizeEmail(email);
  const passwordHash = await bcrypt.hash(password, bcryptRounds);

  try {
    const result = await client.query(
      `INSERT INTO users (username, email, password_hash)
       VALUES ($1, $2, $3)
       RETURNING id, username, role`,
      [username.trim(), normalizedEmail, passwordHash]
    );
    return result.rows[0];
  } catch (err) {
    if (err.code === '23505') {
      const conflictError = new Error('Username or email already exists');
      conflictError.status = 409;
      throw conflictError;
    }
    throw err;
  }
}

/**
 * Verifies a plaintext password against a stored bcrypt hash.
 * Always executes bcrypt.compare (against a dummy hash if needed) for timing consistency.
 */
export async function verifyPassword(password, passwordHash) {
  if (!passwordHash) {
    await bcrypt.compare(password, DUMMY_PASSWORD_HASH);
    return false;
  }
  return bcrypt.compare(password, passwordHash);
}

/**
 * Counts failed login attempts for this username OR client IP in the last 15 minutes.
 */
export async function countRecentLoginFailures(client, { username, ip }) {
  const result = await client.query(
    `SELECT COUNT(*)::int AS failure_count
     FROM login_attempts
     WHERE succeeded = false
       AND attempted_at > NOW() - INTERVAL '15 minutes'
       AND (
         username = $1
         OR ($2::inet IS NOT NULL AND ip = $2::inet)
       )`,
    [String(username).trim(), ip || null]
  );
  return result.rows[0].failure_count;
}

/**
 * Records every login attempt (success or failure) for rate limiting and forensics.
 */
export async function recordLoginAttempt(client, { username, ip, succeeded }) {
  await client.query(
    `INSERT INTO login_attempts (username, ip, succeeded)
     VALUES ($1, $2::inet, $3)`,
    [username ? String(username).trim() : null, ip || null, Boolean(succeeded)]
  );
}

/**
 * Provisions an administrator account.
 * Security Rule 8: Must ONLY be invoked by server/scripts/create-admin.js, never an API route.
 */
export async function createAdminUser(client, { username, email, password }) {
  const normalizedEmail = normalizeEmail(email);
  const passwordHash = await bcrypt.hash(password, BCRYPT_COST);

  const result = await client.query(
    `INSERT INTO users (username, email, password_hash, role)
     VALUES ($1, $2, $3, 'admin')
     ON CONFLICT (username) DO UPDATE
       SET email = EXCLUDED.email,
           password_hash = EXCLUDED.password_hash,
           role = 'admin'
     RETURNING id, username, email, role, created_at`,
    [username.trim(), normalizedEmail, passwordHash]
  );

  return result.rows[0];
}
