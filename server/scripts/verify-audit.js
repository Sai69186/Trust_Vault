import { loadConfig } from '../src/config.js';
import { createPool } from '../src/db.js';
import { verifyChain } from '../src/services/audit.js';
import { setAuditCheckpointConfig } from '../src/services/auditCheckpoint.js';

async function main() {
  const config = loadConfig();
  setAuditCheckpointConfig({
    filePath: config.auditCheckpointPath,
    secret: config.sessionSecret,
  });
  const pool = createPool(config);

  try {
    const result = await verifyChain(pool);
    if (!result.ok) {
      console.error(
        `FAIL: audit_log hash chain broken at id=${result.firstBadId} (checked ${result.checked} rows)${
          result.reason ? ` — ${result.reason}` : ''
        }`
      );
      process.exitCode = 1;
      return;
    }

    console.log(
      `OK: audit_log hash chain verified (${result.checked} rows checked${
        config.auditCheckpointPath ? ', external checkpoints verified' : ''
      }).`
    );
  } finally {
    await pool.end();
  }
}

main().catch((err) => {
  console.error('Audit verification failed:', err.message);
  process.exit(1);
});
