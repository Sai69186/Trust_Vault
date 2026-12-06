function parseUrlOrigin(value) {
  try {
    return new URL(value);
  } catch {
    return null;
  }
}

export function isAllowedOrigin(origin, req, config) {
  if (!origin) {
    return false;
  }

  const parsedOrigin = parseUrlOrigin(origin);
  if (!parsedOrigin) {
    return false;
  }

  const requestHost = req.get?.('host');
  if (requestHost && parsedOrigin.host === requestHost) {
    return true;
  }

  const normalized = parsedOrigin.origin;
  return Array.isArray(config.corsOrigins) && config.corsOrigins.includes(normalized);
}

export function isCrossSiteRequest(req) {
  const origin = req.headers?.origin;
  if (!origin) {
    return false;
  }
  const parsedOrigin = parseUrlOrigin(origin);
  const requestHost = req.get?.('host');
  if (!parsedOrigin || !requestHost) {
    return false;
  }
  return parsedOrigin.host !== requestHost;
}

/**
 * Computes consistent `tv.sid` cookie options for both HTTPS Render deployments,
 * local HTTP development, and allowed cross-site origins.
 */
export function resolveSessionCookieOptions(req, config) {
  const isHttps = Boolean(req.secure);
  const crossSite = isCrossSiteRequest(req);

  const secure = config.cookieSecure === 'auto' ? isHttps : Boolean(config.cookieSecure);

  let sameSite = config.cookieSameSite || 'lax';
  if (!config.cookieSameSiteExplicit && crossSite && isHttps) {
    sameSite = 'none';
  }

  return {
    httpOnly: true,
    path: '/',
    sameSite,
    secure: sameSite === 'none' ? true : secure,
  };
}

/**
 * Explicit origin-allowlisted CORS middleware supporting credentials (`tv.sid` cookie),
 * `Authorization` Bearer JWTs, `X-CSRF-Token`, and `OPTIONS` preflights.
 */
export function createCorsMiddleware(config) {
  return function corsMiddleware(req, res, next) {
    const origin = req.headers?.origin;
    if (!origin) {
      return next();
    }

    const allowed = isAllowedOrigin(origin, req, config);
    if (allowed) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-CSRF-Token, Authorization');
      res.setHeader('Access-Control-Expose-Headers', 'Content-Disposition');
    }

    if (req.method === 'OPTIONS') {
      if (!allowed) {
        return res.status(403).json({ error: 'CORS origin not allowed' });
      }
      return res.status(204).end();
    }

    return next();
  };
}
