import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { z } from 'zod';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const serverEnvPath = path.resolve(__dirname, '../.env');
const rootEnvPath = path.resolve(__dirname, '../../.env');

// Load .env from server/.env or repo root .env in non-test runs when present.
if (process.env.NODE_ENV !== 'test') {
  if (fs.existsSync(serverEnvPath)) {
    dotenv.config({ path: serverEnvPath });
  } else if (fs.existsSync(rootEnvPath)) {
    dotenv.config({ path: rootEnvPath });
  }
}

const LOCAL_DEV_ORIGINS = [
  'http://localhost:5173',
  'http://127.0.0.1:5173',
  'http://localhost:4173',
  'http://127.0.0.1:4173',
  'http://localhost:3000',
  'http://127.0.0.1:3000',
];

function parseOriginList(raw) {
  if (!raw) {
    return [];
  }
  const items = Array.isArray(raw) ? raw : typeof raw === 'string' ? raw.split(',') : [];
  return items.map((entry) => String(entry).trim().replace(/\/+$/, '')).filter(Boolean);
}

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  DATABASE_URL: z.string().trim().min(1, 'DATABASE_URL is required'),
  SESSION_SECRET: z.string().min(32, 'SESSION_SECRET must be at least 32 characters long'),
  MAX_UPLOAD_MB: z.coerce.number().positive().max(100).default(10),
  TRUST_PROXY: z.coerce.number().int().min(0).max(10).default(1),
  COOKIE_SECURE: z
    .enum(['true', 'false', 'auto'])
    .optional()
    .transform((v) => {
      if (v === undefined) return undefined;
      if (v === 'auto') return 'auto';
      return v === 'true';
    }),
  COOKIE_SAMESITE: z.enum(['strict', 'lax', 'none']).optional(),
  CORS_ORIGINS: z.union([z.string(), z.array(z.string())]).optional(),
  CLIENT_URL: z.string().optional(),
  RENDER_EXTERNAL_URL: z.string().optional(),
  BCRYPT_ROUNDS: z.coerce.number().int().min(4).max(15).optional(),
  ADMIN_INVITE_CODE: z.preprocess(
    (v) => (typeof v === 'string' && v.trim() === '' ? undefined : v),
    z.string().trim().min(12, 'ADMIN_INVITE_CODE must be at least 12 characters long').optional()
  ),
});

/**
 * Validates environment variables with Zod and converts them into typed runtime config.
 * Crashes with a clear, human-readable error if any required setting is missing or invalid.
 */
export function loadConfig(overrides = {}) {
  const merged = {
    NODE_ENV: overrides.nodeEnv ?? process.env.NODE_ENV,
    PORT: overrides.port ?? process.env.PORT,
    DATABASE_URL: overrides.databaseUrl ?? process.env.DATABASE_URL,
    SESSION_SECRET: overrides.sessionSecret ?? process.env.SESSION_SECRET,
    MAX_UPLOAD_MB: overrides.maxUploadMb ?? process.env.MAX_UPLOAD_MB,
    TRUST_PROXY: overrides.trustProxy ?? process.env.TRUST_PROXY,
    COOKIE_SECURE:
      overrides.cookieSecure !== undefined
        ? String(overrides.cookieSecure)
        : process.env.COOKIE_SECURE,
    COOKIE_SAMESITE: overrides.cookieSameSite ?? process.env.COOKIE_SAMESITE,
    CORS_ORIGINS: overrides.corsOrigins ?? process.env.CORS_ORIGINS,
    CLIENT_URL: overrides.clientUrl ?? process.env.CLIENT_URL,
    RENDER_EXTERNAL_URL: overrides.renderExternalUrl ?? process.env.RENDER_EXTERNAL_URL,
    BCRYPT_ROUNDS: overrides.bcryptRounds ?? process.env.BCRYPT_ROUNDS,
    ADMIN_INVITE_CODE: overrides.adminInviteCode ?? process.env.ADMIN_INVITE_CODE,
  };

  const parsed = envSchema.safeParse(merged);
  if (!parsed.success) {
    const issues = parsed.error.issues
      .map((i) => `  - ${i.path.join('.') || 'env'}: ${i.message}`)
      .join('\n');
    throw new Error(`Invalid environment configuration:\n${issues}`);
  }

  const env = parsed.data;
  const isProduction = env.NODE_ENV === 'production';

  const corsOrigins = Array.from(
    new Set([
      ...LOCAL_DEV_ORIGINS,
      ...parseOriginList(env.CORS_ORIGINS),
      ...parseOriginList(env.CLIENT_URL),
      ...parseOriginList(env.RENDER_EXTERNAL_URL),
    ])
  );

  return {
    nodeEnv: env.NODE_ENV,
    isProduction,
    port: env.PORT,
    databaseUrl: env.DATABASE_URL,
    sessionSecret: env.SESSION_SECRET,
    maxUploadMb: env.MAX_UPLOAD_MB,
    maxFileSizeBytes: Math.floor(env.MAX_UPLOAD_MB * 1024 * 1024),
    trustProxy: env.TRUST_PROXY,
    cookieSecure: env.COOKIE_SECURE ?? (env.NODE_ENV === 'test' ? false : 'auto'),
    cookieSameSite: env.COOKIE_SAMESITE ?? 'lax',
    cookieSameSiteExplicit: env.COOKIE_SAMESITE !== undefined,
    corsOrigins,
    bcryptRounds: env.BCRYPT_ROUNDS ?? (env.NODE_ENV === 'test' ? 4 : 12),
    adminInviteCode: env.ADMIN_INVITE_CODE ?? null,
  };
}
