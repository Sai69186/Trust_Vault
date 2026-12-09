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
    `SELECT id, username, email, role, password_hash
     FROM users
     WHERE username = $1`,
    [String(username).trim()]
  );
  return result.rows[0] ?? null;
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
 * Provisions an administrator account from the CLI or invite-code-verified admin signup.
 * Never reachable from public unverified signup (POST /api/auth/signup requires a verified
 * ADMIN_INVITE_CODE match).
 */
export async function createAdminSignupUser(
  client,
  { username, email, password, bcryptRounds = BCRYPT_COST }
) {
  const normalizedEmail = normalizeEmail(email);
  const passwordHash = await bcrypt.hash(password, bcryptRounds);

  try {
    const result = await client.query(
      `INSERT INTO users (username, email, password_hash, role)
       VALUES ($1, $2, $3, 'admin')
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
