import { loadConfig } from '../src/config.js';
import { createPool, withTransaction } from '../src/db.js';
import { createPasswordResetToken, findUserByEmailOrUsername } from '../src/services/users.js';

async function main() {
  const target = process.env.RESET_USERNAME_OR_EMAIL || process.argv[2] || '';
  if (!target.trim()) {
    console.error('Usage: RESET_USERNAME_OR_EMAIL=<username-or-email> npm run create-reset-link');
    process.exit(1);
  }

  const config = loadConfig();
  const pool = createPool(config);

  try {
    const result = await withTransaction(async (client) => {
      const user = await findUserByEmailOrUsername(client, target.trim());
      if (!user) {
        return null;
      }
      const token = await createPasswordResetToken(client, user.id);
      return { user, token };
    }, pool);

    if (!result) {
      console.error('User not found.');
      process.exitCode = 1;
      return;
    }

    console.log(
      `Single-use password reset link for ${result.user.username} (expires in 15 minutes):`
    );
    console.log(`${config.appBaseUrl}/reset-password?token=${encodeURIComponent(result.token)}`);
  } finally {
    await pool.end();
  }
}

main().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
