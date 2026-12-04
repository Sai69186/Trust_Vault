import { loadConfig } from '../src/config.js';
import { createPool } from '../src/db.js';
import { verifyAuditChain } from '../src/services/audit.js';

async function main() {
  const config = loadConfig();
  const pool = createPool(config);

  try {
    const result = await verifyAuditChain(pool);
    if (!result.valid) {
      console.error(
        `FAIL: Audit log hash chain broken at row id=${result.brokenAtId} (checked ${result.totalRows} rows)`
      );
      process.exitCode = 1;
      return;
    }

    console.log(`OK: Audit log hash chain verified across ${result.totalRows} rows.`);
  } finally {
    await pool.end();
  }
}

main().catch((err) => {
  console.error('Audit verification failed:', err.message);
  process.exit(1);
});
