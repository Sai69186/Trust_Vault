import pg from 'pg';
import { loadConfig } from './config.js';

const { Pool } = pg;

/**
 * Creates a PostgreSQL connection pool.
 * Uses TLS (ssl) in production for managed PostgreSQL services such as Render.
 */
export function createPool(cfg = loadConfig()) {
  const sslDisabled = process.env.DATABASE_SSL === 'false';
  return new Pool({
    connectionString: cfg.databaseUrl,
    ssl: !sslDisabled && cfg.isProduction ? { rejectUnauthorized: false } : false,
  });
}

let defaultPool = null;

/**
 * Lazily initializes and returns the shared application pg Pool.
 */
export function getPool() {
  if (!defaultPool) {
    defaultPool = createPool();
  }
  return defaultPool;
}

/**
 * Runs a parameterized SQL query against the shared pool.
 * Security Rule 9: Every SQL query uses $1, $2 parameters.
 */
export function query(text, params = [], pool = getPool()) {
  return pool.query(text, params);
}

/**
 * Executes `fn(client)` inside a single PostgreSQL transaction (BEGIN / COMMIT / ROLLBACK).
 * Marks `client.inTransaction = true` while the transaction is active so security-critical
 * functions (authorize, writeAuditLog) can assert they are running inside a transaction.
 */
export async function withTransaction(fn, pool = getPool()) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    client.inTransaction = true;
    client.onCommitCallbacks = [];
    const result = await fn(client);
    await client.query('COMMIT');
    for (const cb of client.onCommitCallbacks) {
      await Promise.resolve(cb()).catch(() => {});
    }
    return result;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    delete client.inTransaction;
    delete client.onCommitCallbacks;
    client.release();
  }
}
