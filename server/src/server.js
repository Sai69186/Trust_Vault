import { loadConfig } from './config.js';
import { createPool } from './db.js';
import { createApp } from './app.js';
import { writeLog } from './logger.js';

let config;
try {
  config = loadConfig();
} catch (err) {
  writeLog('error', 'config_error', { message: err.message });
  process.exit(1);
}

const pool = createPool(config);
const app = createApp({ pool, config });

const server = app.listen(config.port, () => {
  writeLog('info', 'server_started', { port: config.port, env: config.nodeEnv });
});

async function shutdown(signal) {
  writeLog('info', 'server_stopping', { signal });
  server.close(async () => {
    await pool.end();
    process.exit(0);
  });
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
