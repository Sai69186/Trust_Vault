import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import session from 'express-session';
import connectPgSimple from 'connect-pg-simple';
import helmet from 'helmet';
import { loadConfig } from './config.js';
import { getPool } from './db.js';
import { createLoadUser, requireAuth } from './middleware/requireAuth.js';
import { createLoadDocument } from './middleware/loadDocument.js';
import { csrfSynchronisedProtection, enforceJsonContentType, generateToken } from './middleware/csrf.js';
import { errorHandler, notFoundApiHandler } from './middleware/errors.js';
import { createAuthRouter } from './routes/auth.js';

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

  // Strict CSP tailored for a Vite-built React app (no inline scripts).
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'"],
          imgSrc: ["'self'", 'data:'],
          connectSrc: ["'self'"],
          fontSrc: ["'self'"],
          objectSrc: ["'none'"],
          baseUri: ["'self'"],
          frameAncestors: ["'none'"],
        },
      },
      frameguard: { action: 'deny' },
      referrerPolicy: { policy: 'no-referrer' },
    })
  );

  // Cap JSON payload size; file uploads use multer memoryStorage on /api/documents.
  app.use(express.json({ limit: '100kb' }));

  // Store sessions in PostgreSQL; authenticate strictly via httpOnly, SameSite=Strict cookie.
  app.use(
    session({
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
        sameSite: 'strict',
        secure: config.nodeEnv === 'production',
        maxAge: 1000 * 60 * 60 * 8, // 8 hours
      },
    })
  );

  // Populate req.user fresh from PostgreSQL on every request whenever session.userId exists.
  app.use(createLoadUser(pool));

  // Enforce JSON Content-Type (except multipart upload) and X-CSRF-Token on every
  // mutating request under /api.
  app.use('/api', enforceJsonContentType, csrfSynchronisedProtection);

  // Issue a session-bound CSRF token (initializes session cookie when needed).
  app.get('/api/csrf-token', (req, res) => {
    const csrfToken = generateToken(req);
    res.json({ csrfToken });
  });

  app.get('/api/health', async (req, res) => {
    await pool.query('SELECT 1');
    res.json({ status: 'ok' });
  });

  // Expose createLoadDocument dependency reference for Day 2+ document routes.
  void createLoadDocument;

  app.use('/api/auth', createAuthRouter({ pool, config, requireAuth }));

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
