import { z } from 'zod';
import { loadConfig } from '../src/config.js';
import { createPool, withTransaction } from '../src/db.js';
import { createAdminUser } from '../src/services/users.js';

/**
 * Security Rule 8:
 * Administrators CANNOT be created via the signup endpoint.
 * They can only be provisioned out-of-band using this CLI script by someone who
 * already has server/environment access (ADMIN_USERNAME, ADMIN_EMAIL, ADMIN_PASSWORD).
 */
const adminEnvSchema = z.object({
  ADMIN_USERNAME: z
    .string({ required_error: 'ADMIN_USERNAME is required' })
    .trim()
    .min(3, 'ADMIN_USERNAME must be between 3 and 30 characters')
    .max(30, 'ADMIN_USERNAME must be between 3 and 30 characters')
    .regex(/^[a-zA-Z0-9_]+$/, 'ADMIN_USERNAME may only contain letters, numbers, and underscores'),
  ADMIN_EMAIL: z
    .string({ required_error: 'ADMIN_EMAIL is required' })
    .trim()
    .min(1, 'ADMIN_EMAIL is required')
    .email('ADMIN_EMAIL must be a valid email address'),
  ADMIN_PASSWORD: z
    .string({ required_error: 'ADMIN_PASSWORD is required' })
    .min(10, 'ADMIN_PASSWORD must be at least 10 characters')
    .max(72, 'ADMIN_PASSWORD must be at most 72 characters'),
});

function parseAdminEnv(env = process.env) {
  const parsed = adminEnvSchema.safeParse({
    ADMIN_USERNAME: env.ADMIN_USERNAME,
    ADMIN_EMAIL: env.ADMIN_EMAIL,
    ADMIN_PASSWORD: env.ADMIN_PASSWORD,
  });

  if (!parsed.success) {
    // Format only field names and validation messages; never echo env values (especially ADMIN_PASSWORD).
    const issues = parsed.error.issues
      .map((issue) => `  - ${issue.path.join('.') || 'env'}: ${issue.message}`)
      .join('\n');
    throw new Error(`Invalid admin environment variables:\n${issues}`);
  }

  return parsed.data;
}

async function main() {
  if (
    process.argv.includes('--if-configured') &&
    !process.env.ADMIN_USERNAME &&
    !process.env.ADMIN_EMAIL &&
    !process.env.ADMIN_PASSWORD
  ) {
    console.log('Admin env vars not set; skipping automatic admin provisioning.');
    return;
  }

  // Load .env (via config.js) and validate core server DB config first.
  const config = loadConfig();
  const adminEnv = parseAdminEnv(process.env);

  const pool = createPool(config);
  try {
    const admin = await withTransaction(async (client) => {
      const created = await createAdminUser(client, {
        username: adminEnv.ADMIN_USERNAME,
        email: adminEnv.ADMIN_EMAIL,
        password: adminEnv.ADMIN_PASSWORD,
      });

      // Out-of-band CLI admin provisioning is intentionally not in audit_log's runtime action CHECK constraint.
      return created;
    }, pool);

    // Never print the plaintext password or password_hash.
    console.log(
      `Admin provisioned: id=${admin.id} username=${admin.username} email=${admin.email} role=${admin.role}`
    );
  } finally {
    await pool.end();
  }
}

main().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
