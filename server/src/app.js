import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import session from 'express-session';
import connectPgSimple from 'connect-pg-simple';
import helmet from 'helmet';
import { loadConfig } from './config.js';
import { getPool } from './db.js';
import { createCorsMiddleware, resolveSessionCookieOptions } from './middleware/cors.js';
import { createLoadUser, requireAuth } from './middleware/requireAuth.js';
import {
  csrfSynchronisedProtection,
  enforceJsonContentType,
  generateToken,
} from './middleware/csrf.js';
import { errorHandler, notFoundApiHandler } from './middleware/errors.js';
import { createRequestLogger } from './logger.js';
import { createAuthRouter } from './routes/auth.js';
import { createDocumentsRouter } from './routes/documents.js';
import { createAuditRouter } from './routes/audit.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PgSession = connectPgSimple(session);

/**
 * Builds and exports the Express 5 application without calling listen().
 */
export function createApp(options = {}) {
  const config = loadConfig(options.config);
  const pool = options.pool ?? getPool();
  const app = express();

  // Trust reverse proxy hops (Render / Nginx) so req.ip and secure cookies work accurately.
  app.set('trust proxy', config.trustProxy);

  // Safe structured stdout request logging (Render reads stdout); omit verbose per-request
  // output during automated Vitest runs unless explicitly requested.
  app.use(createRequestLogger({ enabled: options.enableLogging ?? config.nodeEnv !== 'test' }));

  // Explicit allowlisted CORS + preflight support for local dev and deployed frontend origins.
  app.use(createCorsMiddleware(config));

  // Strict CSP tailored for a Vite-built React app (no inline scripts).
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'"],
          imgSrc: ["'self'", 'data:'],
          connectSrc: ["'self'", ...config.corsOrigins],
          fontSrc: ["'self'"],
          objectSrc: ["'none'"],
          baseUri: ["'self'"],
          frameAncestors: ["'none'"],
        },
      },
      crossOriginResourcePolicy: { policy: 'cross-origin' },
      frameguard: { action: 'deny' },
      referrerPolicy: { policy: 'no-referrer' },
    })
  );

  // Cap JSON payload size; file uploads use multer memoryStorage on /api/documents.
  app.use(express.json({ limit: '100kb' }));

  // Store sessions in PostgreSQL; authenticate via httpOnly cookie and/or session-bound Bearer JWT.
  // Skip express-session DB reads on read/API endpoints when a Bearer JWT is already supplied.
  const sessionMiddleware = session({
    name: 'tv.sid',
    store: new PgSession({
      pool,
      tableName: 'session',
      createTableIfMissing: false,
    }),
    secret: config.sessionSecret,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: config.cookieSameSite,
      secure: config.cookieSecure,
      maxAge: 1000 * 60 * 60 * 8, // 8 hours
    },
  });

  app.use((req, res, next) => {
    const authHeader = req.headers?.authorization;
    const hasBearer = typeof authHeader === 'string' && /^Bearer\s+\S+$/i.test(authHeader);
    if (
      hasBearer &&
      req.path !== '/api/auth/login' &&
      req.path !== '/api/auth/logout' &&
      req.path !== '/api/csrf-token'
    ) {
      return next();
    }
    return sessionMiddleware(req, res, next);
  });

  // Align session cookie Secure/SameSite flags with request protocol and cross-site context.
  app.use((req, _res, next) => {
    if (req.session?.cookie) {
      const cookieOpts = resolveSessionCookieOptions(req, config);
      if (req.session.cookie.sameSite !== cookieOpts.sameSite) {
        req.session.cookie.sameSite = cookieOpts.sameSite;
      }
      if (req.session.cookie.secure !== cookieOpts.secure) {
        req.session.cookie.secure = cookieOpts.secure;
      }
    }
    next();
  });

  // Attach the app's pool so middleware (e.g. loadDocument) uses the same pool in prod and tests.
  app.use((req, _res, next) => {
    req.db = pool;
    next();
  });

  // Populate req.user fresh from PostgreSQL on every request from cookie session or Bearer JWT.
  app.use(createLoadUser(pool, config));

  // Prevent browser/proxy caching of API metadata, share lists, audit trails, and auth state.
  app.use('/api', (_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store, private');
    next();
  });

  // Enforce JSON Content-Type (except multipart upload) on every mutating /api request,
  // and enforce X-CSRF-Token whenever authentication relies on cookies or anonymous sessions.
  app.use('/api', enforceJsonContentType, (req, res, next) => {
    if (req.authMethod === 'bearer') {
      return next();
    }
    return csrfSynchronisedProtection(req, res, next);
  });

  // Issue a session-bound CSRF token (initializes session cookie when needed).
  app.get('/api/csrf-token', (req, res) => {
    const csrfToken = generateToken(req);
    res.json({ csrfToken });
  });

  app.get('/api/health', async (req, res) => {
    await pool.query('SELECT 1');
    res.json({ status: 'ok' });
  });

  app.use('/api/auth', createAuthRouter({ pool, config, requireAuth }));
  app.use('/api/documents', createDocumentsRouter({ pool, config, requireAuth }));
  app.use('/api', createAuditRouter({ pool, requireAuth }));

  // Any unmatched /api route returns JSON 404 rather than falling through to SPA HTML.
  app.use('/api', notFoundApiHandler);

  // In production, serve the built Vite client from ../client/dist on the same origin.
  if (config.isProduction) {
    const clientDistDir = path.resolve(__dirname, '../../client/dist');
    if (fs.existsSync(clientDistDir)) {
      app.use(express.static(clientDistDir));
      app.get('/{*splat}', (req, res, next) => {
        if (req.path.startsWith('/api')) {
          return next();
        }
        return res.sendFile(path.join(clientDistDir, 'index.html'));
      });
    }
  }

  app.use(errorHandler);

  return app;
}
